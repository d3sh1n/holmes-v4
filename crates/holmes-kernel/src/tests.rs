use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::cognition::{
    CognitionNote, CognitiveBasis, DeadEnd, Gap, GapStatus, Hypothesis, HypothesisStatus,
    ImplementationAssumption, Intent, IntentAffinity, IntentKind, IntentStatus, Invariant,
    NoteKind, Primitive, ProductModel, ProductModelEntry, ProductModelEntryKind, RequirementSource,
    VersionedObjectRef,
};
use crate::events::{Event, LedgerEntry};
use crate::mind_palace::{EpisodicCard, MindPalaceKind, MindPalaceSearchQuery, MindPalaceStore};
use crate::model::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, BoundaryPolicy,
    CaseOperationalState, CrystallizedTool, DenyRule, ExecutionRecord, ExecutionStatus, Finding,
    FindingClass, FindingCurationPatch, FindingGranularity, FindingInstance, FindingStatus,
    InstanceVerificationStatus, RiskActionClass, RiskTier, SandboxMode, SeverityCandidate,
    TargetSpec, VerificationOutcome, VerificationReceipt, VerificationSpec, WebIntelPolicy,
    WebIntelUsage,
};
use crate::program::AssetProgramStore;
use crate::projection::EventQuery;
use crate::store::CaseStore;
use crate::{Error, unix_millis};

fn open_default_case(dir: &std::path::Path) -> CaseStore {
    let store = CaseStore::new(dir);
    store
        .open_case(
            "case-v4",
            "Verify multi-tenant order refund invariants and binary helper safety",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://app.example.test:8443".into(),
                    notes: Some("primary web api".into()),
                },
                TargetSpec::RepoPath {
                    id: "order-svc".into(),
                    path: "/srv/repos/order-svc".into(),
                    commit: Some("a1b2c3d".into()),
                },
                TargetSpec::BinaryFile {
                    id: "signer-bin".into(),
                    path: "/srv/bins/signer".into(),
                    sha256: None,
                    format: Some("elf64".into()),
                },
                TargetSpec::Cidr {
                    cidr: "10.20.0.0/16".into(),
                    notes: Some("lab subnet".into()),
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store
}

#[test]
fn multi_domain_targets_and_boundary_policy_evaluation() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));
    let state = store.read_arc().unwrap();

    assert_eq!(state.targets.len(), 4);
    assert!(state.is_network_in_scope("app.example.test", Some(8443)));
    assert!(!state.is_network_in_scope("app.example.test", Some(443)));
    assert!(state.is_network_in_scope("10.20.5.9", Some(8080)));
    assert!(!state.is_network_in_scope("10.21.0.1", Some(8080)));
    assert!(!state.is_network_in_scope("evil.external.test", Some(443)));

    // Risk policy defaults & wildcard pattern approval.
    let mut policy = state.policy.clone();
    assert_eq!(
        policy.evaluate_risk(RiskActionClass::LocalAnalysis, None),
        RiskTier::Auto
    );
    assert_eq!(
        policy.evaluate_risk(RiskActionClass::NetworkRead, None),
        RiskTier::Auto
    );
    assert_eq!(
        policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://app.example.test:8443/api/refund")
        ),
        RiskTier::Approve
    );
    assert_eq!(
        policy.evaluate_risk(RiskActionClass::OutOfScopeEgress, None),
        RiskTier::Deny
    );
    policy
        .approved_patterns
        .insert("POST https://app.example.test:8443/api/*".into());
    assert_eq!(
        policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://app.example.test:8443/api/refund")
        ),
        RiskTier::Auto
    );
    assert_eq!(
        policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("DELETE https://app.example.test:8443/admin/users")
        ),
        RiskTier::Approve
    );

    // Invalid targets rejected fail-closed.
    assert!(
        TargetSpec::WebOrigin {
            origin: "https://user:pass@app.test".into(),
            notes: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        TargetSpec::Cidr {
            cidr: "10.0.0.1/33".into(),
            notes: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        BoundaryPolicy {
            sandbox: SandboxMode::Docker {
                image: "   ".into(),
                network_enabled: false,
            },
            ..BoundaryPolicy::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn risk_gate_enforces_operator_only_approval_and_pattern_grant() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));

    let req = ApprovalRequest {
        id: "appr-1".into(),
        execution_id: "exec-1".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("https://app.example.test:8443".into()),
        pattern_key: String::new(),
        summary: "POST /api/refund with concurrent replay".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    let state = store.request_approval(req).unwrap();
    assert_eq!(state.pending_approvals_count(), 1);

    // Lead or Worker CANNOT self-approve a risk gate.
    for role in [ActorRole::Lead, ActorRole::Worker, ActorRole::Strategist] {
        let err = store
            .append_event(
                state.revision,
                role,
                "agent-1",
                Event::ApprovalResolved {
                    request_id: "appr-1".into(),
                    decision: ApprovalDecision::ApprovedOnce,
                    operator_note: None,
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::Denied(_)),
            "expected Denied for {role:?}"
        );
    }

    // Operator grants a pattern -> automatically activates in BoundaryPolicy.
    let state = store
        .resolve_approval(
            state.revision,
            "appr-1",
            ApprovalDecision::ApprovedPattern {
                pattern: "POST https://app.example.test:8443/api/refund*".into(),
            },
            Some("approved against test order only".into()),
        )
        .unwrap();
    assert_eq!(state.pending_approvals_count(), 0);
    assert_eq!(
        state.policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://app.example.test:8443/api/refund?id=42")
        ),
        RiskTier::Auto
    );

    // Resolving a second time is rejected.
    assert!(
        store
            .resolve_approval(
                state.revision,
                "appr-1",
                ApprovalDecision::ApprovedOnce,
                None
            )
            .is_err()
    );
}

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
        artifact_hashes: [verify_art.hash.clone()].into(),
        verified_at_ms: unix_millis(),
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
        artifact_hashes: [verify_art.hash.clone()].into(),
        verified_at_ms: unix_millis(),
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
fn business_logic_cognition_stale_references_and_calibration() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));
    let target = "https://app.example.test:8443".to_string();

    // 1. Define ProductModel v1.
    store
        .upsert_product_model(
            ActorRole::Lead,
            "lead-1",
            ProductModel {
                id: "pm-order".into(),
                target: target.clone(),
                version: 1,
                entries: vec![
                    ProductModelEntry {
                        id: "e-order".into(),
                        kind: ProductModelEntryKind::Entity,
                        statement: "Order with status paid|refunding|refunded".into(),
                        basis: CognitiveBasis::Observed,
                        artifact_hashes: BTreeSet::new(),
                    },
                    ProductModelEntry {
                        id: "tb-async".into(),
                        kind: ProductModelEntryKind::TrustBoundary,
                        statement: "HTTP gateway enqueues refund job to async MQ worker".into(),
                        basis: CognitiveBasis::Observed,
                        artifact_hashes: BTreeSet::new(),
                    },
                ],
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // 2. CalibratedExpectation requires an Operator-confirmed calibration note.
    let uncalibrated_inv = Invariant {
        id: "inv-once".into(),
        target: target.clone(),
        version: 1,
        product_model_ref: VersionedObjectRef {
            object_id: "pm-order".into(),
            version: 1,
        },
        subjects: vec!["e-order".into()],
        statement: "A paid order may be refunded at most once".into(),
        conditions: vec!["order.status == paid".into()],
        requirement_source: RequirementSource::CalibratedExpectation {
            note_id: "cal-1".into(),
        },
        artifact_hashes: BTreeSet::new(),
        updated_at_revision: 0,
    };
    assert!(
        store
            .upsert_invariant(ActorRole::Lead, "lead-1", uncalibrated_inv.clone())
            .is_err()
    );

    // Operator confirms calibration note -> now CalibratedExpectation succeeds.
    store
        .record_note(
            ActorRole::Operator,
            "operator",
            CognitionNote {
                id: "cal-1".into(),
                kind: NoteKind::IntentCalibration,
                target: Some(target.clone()),
                content: "Confirmed: single-refund-per-order is a hard financial invariant".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: Some(true),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_invariant(ActorRole::Lead, "lead-1", uncalibrated_inv)
        .unwrap();

    // 3. Record ImplementationAssumption v1 + active Hypothesis referencing v1.
    store
        .upsert_assumption(
            ActorRole::Lead,
            "lead-1",
            ImplementationAssumption {
                id: "asm-lock".into(),
                target: target.clone(),
                version: 1,
                invariant_ref: VersionedObjectRef {
                    object_id: "inv-once".into(),
                    version: 1,
                },
                statement: "Async MQ consumer omits per-order idempotency lock".into(),
                basis: CognitiveBasis::Inferred,
                artifact_hashes: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_hypothesis(
            ActorRole::Lead,
            "lead-1",
            Hypothesis {
                id: "h-race".into(),
                target: target.clone(),
                title: "Concurrent /api/refund double-enqueues payout".into(),
                mechanism: "TOCTOU between HTTP status check and MQ publish".into(),
                conditions: vec!["Two simultaneous POST /api/refund calls".into()],
                status: HypothesisStatus::Active,
                competing_hypothesis_ids: ["h-idempotent".into()].into(),
                expected_observations: vec!["Wallet balance increases by 2x order amount".into()],
                falsification_conditions: vec!["Wallet balance increases by exactly 1x".into()],
                product_model_ref: Some(VersionedObjectRef {
                    object_id: "pm-order".into(),
                    version: 1,
                }),
                invariant_ref: Some(VersionedObjectRef {
                    object_id: "inv-once".into(),
                    version: 1,
                }),
                assumption_ref: Some(VersionedObjectRef {
                    object_id: "asm-lock".into(),
                    version: 1,
                }),
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    assert!(store.read_arc().unwrap().stale_references().is_empty());

    // 4. Revise ProductModel v1 -> v2 (discovered Redis lock on HTTP entry!).
    let state = store
        .upsert_product_model(
            ActorRole::Lead,
            "lead-1",
            ProductModel {
                id: "pm-order".into(),
                target: target.clone(),
                version: 2,
                entries: vec![
                    ProductModelEntry {
                        id: "e-order".into(),
                        kind: ProductModelEntryKind::Entity,
                        statement: "Order with status paid|refunding|refunded".into(),
                        basis: CognitiveBasis::Observed,
                        artifact_hashes: BTreeSet::new(),
                    },
                    ProductModelEntry {
                        id: "tb-redis-lock".into(),
                        kind: ProductModelEntryKind::TrustBoundary,
                        statement: "HTTP gateway holds Redis mutex per order_id on /api/refund"
                            .into(),
                        basis: CognitiveBasis::Observed,
                        artifact_hashes: BTreeSet::new(),
                    },
                ],
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // Downstream Invariant v1 and Hypothesis h-race are AUTOMATICALLY flagged stale!
    let stale = state.stale_references();
    assert_eq!(stale.len(), 2);
    assert!(stale.iter().any(|s| s.owner_kind == "invariant"
        && s.owner_id == "inv-once"
        && s.current_version == 2));
    assert!(
        stale.iter().any(|s| s.owner_kind == "hypothesis"
            && s.owner_id == "h-race"
            && s.current_version == 2)
    );
}

#[test]
fn dual_frequency_blackboard_sticky_affinity_primitive_gap_and_scoped_lens() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));
    let web_target = "https://app.example.test:8443".to_string();
    let bin_target = "binary:signer-bin".to_string();

    let ssrf_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/json",
            "ssrf_probe.json",
            br#"{"status":200,"body":"internal-admin-ok"}"#,
        )
        .unwrap();
    let helper_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/x-python",
            "tools/sign_req.py",
            b"def sign(payload): return payload\n",
        )
        .unwrap();

    // Register a crystallized workspace helper tool (rejects path traversal).
    assert!(
        store
            .register_crystallized_tool(
                ActorRole::Worker,
                "worker-re",
                CrystallizedTool {
                    id: "tool-bad".into(),
                    name: "escape".into(),
                    description: "bad path".into(),
                    target: None,
                    entrypoint: "../etc/passwd".into(),
                    content_hash: helper_art.hash.clone(),
                    usage: "none".into(),
                    created_by: "worker-re".into(),
                    created_at_ms: unix_millis(),
                    verified: false,
                    source_intent_id: None,
                    usage_count: 0,
                },
            )
            .is_err()
    );
    store
        .register_crystallized_tool(
            ActorRole::Worker,
            "worker-re",
            CrystallizedTool {
                id: "tool-signer".into(),
                name: "custom_signer".into(),
                description: "Reimplements custom HMAC header extracted from signer-bin".into(),
                target: None,
                entrypoint: "sign_req.py".into(),
                content_hash: helper_art.hash.clone(),
                usage: "python3 workspace/tools/sign_req.py <body.json>".into(),
                created_by: "worker-re".into(),
                created_at_ms: unix_millis(),
                verified: true,
                source_intent_id: None,
                usage_count: 0,
            },
        )
        .unwrap();

    // Forward Primitive + Backward Gap + DeadEnd + OperatorHint.
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-web",
            Primitive {
                id: "prim-ssrf".into(),
                kind: "internal_ssrf".into(),
                target: web_target.clone(),
                summary: "Webhook fetcher reaches 127.0.0.1:9090".into(),
                conditions: vec!["Authenticated user".into()],
                artifact_hashes: [ssrf_art.hash.clone()].into(),
                reusable_tool_id: Some("tool-signer".into()),
                verified: true,
                recorded_at_revision: 0,
                ..Primitive::default()
            },
        )
        .unwrap();
    store
        .upsert_gap(
            ActorRole::Strategist,
            "strategist-1",
            Gap {
                id: "gap-rce".into(),
                target: bin_target.clone(),
                target_invariant_id: None,
                description: "Need internal unauthenticated endpoint or command sink on :9090"
                    .into(),
                required_capability: "internal_exec_endpoint".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: ["prim-ssrf".into()].into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_dead_end(
            ActorRole::Worker,
            "worker-web",
            DeadEnd {
                fingerprint: "waf:sqli:/api/search".into(),
                target: web_target.clone(),
                reason: "Strict parameterized query confirmed in repo + WAF blocks SQL keywords"
                    .into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_note(
            ActorRole::Operator,
            "operator",
            CognitionNote {
                id: "hint-1".into(),
                kind: NoteKind::OperatorHint,
                target: Some(bin_target.clone()),
                content: "Check TLV length integer overflow in parse_packet()".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();

    // Intents: one stateless gap-filling Chain intent + one sticky DeepDive intent.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-chain".into(),
                title: "Chain SSRF to internal :9090 admin".into(),
                description: "Probe 127.0.0.1:9090 endpoints via prim-ssrf".into(),
                kind: IntentKind::Chain,
                affinity: IntentAffinity::Stateless,
                target: Some(web_target.clone()),
                priority: 90,
                status: IntentStatus::Open,
                source_primitive_ids: ["prim-ssrf".into()].into(),
                fills_gap_ids: ["gap-rce".into()].into(),
                hypothesis_id: None,
                claimed_by: None,
                lease_expires_at_ms: None,
                merged_into: None,
                prune_reason: None,
                updated_at_revision: 0,
                ..Intent::default()
            },
        )
        .unwrap();
    let state = store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-re-sticky".into(),
                title: "Reverse signer-bin TLV parser".into(),
                description: "Keep hot disassembly state in worker-re".into(),
                kind: IntentKind::DeepDive,
                affinity: IntentAffinity::Sticky {
                    worker_id: "worker-re".into(),
                },
                target: Some(bin_target.clone()),
                priority: 50,
                status: IntentStatus::Open,
                source_primitive_ids: BTreeSet::new(),
                fills_gap_ids: BTreeSet::new(),
                hypothesis_id: None,
                claimed_by: None,
                lease_expires_at_ms: None,
                merged_into: None,
                prune_reason: None,
                updated_at_revision: 0,
                ..Intent::default()
            },
        )
        .unwrap();

    // Sticky affinity: worker-web cannot claim worker-re's sticky intent.
    assert!(
        store
            .claim_intent(state.revision, "int-re-sticky", "worker-web", 60_000)
            .is_err()
    );
    // Verified bridged Chain intent (`prim-ssrf` verified=true) preempts Phase2 non-chain work (#106),
    // while within the same phase/non-chain tier, worker-re sees its sticky intent ranked ahead of
    // higher-priority stateless pool work (`50` vs `90`).
    let claimable_re = state.next_claimable_intents("worker-re", unix_millis(), 10);
    assert_eq!(claimable_re[0].id, "int-chain");
    assert_eq!(claimable_re[1].id, "int-re-sticky");

    let mut intra_phase = (*state).clone();
    intra_phase.intents.insert(
        "int-stateless-dd".into(),
        Intent {
            id: "int-stateless-dd".into(),
            title: "Stateless binary deep dive".into(),
            description: "Analyze symbols".into(),
            kind: IntentKind::DeepDive,
            affinity: IntentAffinity::Stateless,
            target: Some(bin_target.clone()),
            priority: 90,
            status: IntentStatus::Open,
            ..Intent::default()
        },
    );
    let intra_ranked: Vec<&str> = intra_phase
        .next_claimable_intents("worker-re", unix_millis(), 10)
        .into_iter()
        .filter(|i| i.kind != IntentKind::Chain)
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(intra_ranked, vec!["int-re-sticky", "int-stateless-dd"]);

    // Atomic CAS claim prevents double-claim on int-chain.
    let rev = state.revision;
    let claimed = store
        .claim_intent(rev, "int-chain", "worker-web", 60_000)
        .unwrap();
    assert_eq!(claimed.intents["int-chain"].status, IntentStatus::Claimed);
    // Stale revision fails with Conflict; current revision fails with Denied (active lease).
    assert!(matches!(
        store.claim_intent(rev, "int-chain", "worker-re", 60_000),
        Err(Error::Conflict { .. })
    ));
    assert!(matches!(
        store.claim_intent(claimed.revision, "int-chain", "worker-re", 60_000),
        Err(Error::Denied(_))
    ));

    // ScopedContextLens focuses strictly on bin_target while keeping cross-target verified primitives + global tools!
    let lens = store.scoped_lens(&bin_target).unwrap();
    assert_eq!(lens.open_gaps.len(), 1);
    assert_eq!(lens.operator_hints.len(), 1);
    assert!(
        lens.dead_ends.is_empty(),
        "web dead-end filtered out of binary lens"
    );
    assert_eq!(
        lens.relevant_primitives.len(),
        1,
        "verified cross-target primitive stays visible for chaining"
    );
    assert_eq!(
        lens.available_tools.len(),
        1,
        "global crystallized tool visible"
    );

    // Attack graph links targets, primitives, and gaps.
    let graph = store.attack_graph().unwrap();
    assert!(graph.nodes.iter().any(|n| n.id == "prim:prim-ssrf"));
    assert!(graph.nodes.iter().any(|n| n.id == "gap:gap-rce"));
    assert!(
        graph.edges.iter().any(|e| e.from == "prim:prim-ssrf"
            && e.to == "gap:gap-rce"
            && e.relation == "bridges")
    );
}

#[test]
fn mind_palace_acl_ttl_revocation_and_case_import() {
    let temp = tempfile::tempdir().unwrap();
    let mp_dir = temp.path().join("mind-palace");
    let mp = MindPalaceStore::new(&mp_dir);

    let card = EpisodicCard {
        id: "card-async-race".into(),
        title: "HTTP entry check without async worker state CAS".into(),
        class: FindingClass::BusinessLogicFlaw,
        mechanism:
            "Queue producer checks mutable status non-atomically; consumer lacks idempotency key"
                .into(),
        invariant_pattern: "Single state-consuming payout per order".into(),
        signals: vec!["202 Accepted + background job ID".into()],
        verification_hint: "Send 2 concurrent state-mutating requests and diff downstream balance"
            .into(),
        tags: ["race".into(), "async".into(), "finance".into()].into(),
        source_case_id: "case-source".into(),
        published_at_ms: unix_millis(),
    };
    mp.publish(
        MindPalaceKind::EpisodicCard,
        card,
        None,
        ["case-v4".into()].into(),
        30,
    )
    .unwrap();

    // Unauthorized Case sees zero hits.
    let denied_search = mp
        .search_for_case("case-stranger", &MindPalaceSearchQuery::default())
        .unwrap();
    assert!(denied_search.hits.is_empty());
    assert!(
        mp.resolve_card_for_case("case-stranger", "card-async-race")
            .is_err()
    );

    // Authorized Case links Mind Palace, searches by tag, and imports card as a prior.
    let store = open_default_case(&temp.path().join("case"));
    let rev = store.read_arc().unwrap().revision;
    store.link_mind_palace(rev, &mp_dir).unwrap();
    let hits = mp
        .search_for_case(
            "case-v4",
            &MindPalaceSearchQuery {
                tag: Some("race".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(hits.hits.len(), 1);
    let state = store
        .import_mind_palace_card(ActorRole::Lead, "lead-1", "card-async-race")
        .unwrap();
    assert!(state.imported_cards.contains_key("card-async-race"));

    // Revocation immediately blocks further reads and prune cleans disk.
    mp.revoke("card-async-race").unwrap();
    assert!(
        mp.search_for_case("case-v4", &MindPalaceSearchQuery::default())
            .unwrap()
            .hits
            .is_empty()
    );
    assert_eq!(mp.prune().unwrap(), 1);
}

#[test]
fn ledger_integrity_tamper_detection_cache_tail_replay_and_queries() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));

    let art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/plain",
            "nmap.txt",
            b"80/tcp open http\n8443/tcp open https\n",
        )
        .unwrap();
    assert_eq!(
        store.read_artifact(&art.hash).unwrap(),
        b"80/tcp open http\n8443/tcp open https\n"
    );

    store
        .record_execution(ExecutionRecord {
            id: "exec-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "shell_exec".into(),
            target: Some("10.20.0.0/16".into()),
            args_preview: "nmap -sT 10.20.0.10".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [art.hash.clone()].into(),
            started_at_ms: unix_millis(),
            finished_at_ms: Some(unix_millis()),
            intent_id: None,
            error: None,
            endpoint: None,
            intel_usage: None,
        })
        .unwrap();

    // Overview + EventQuery filters exercise incremental tail-replay cache cleanly.
    let overview = store.overview().unwrap();
    assert_eq!(overview.revision, 3);
    assert_eq!(overview.executions_count, 1);
    assert_eq!(overview.artifacts_count, 1);
    assert_eq!(
        overview.latest_event.as_ref().unwrap().event_type,
        "execution_recorded"
    );

    let page = store
        .query_events(&EventQuery {
            has_artifacts_only: true,
            newest_first: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total_matching, 2);
    assert_eq!(page.events[0].event_type, "execution_recorded");
    assert_eq!(page.events[1].event_type, "artifact_registered");

    // Lifecycle fence: stopped Case rejects mutations until Operator reopens.
    let rev = overview.revision;
    let paused = store
        .append_event(
            rev,
            ActorRole::Operator,
            "operator",
            Event::CasePaused {
                reason: "reviewing".into(),
            },
        )
        .unwrap();
    assert_eq!(paused.operational_state, CaseOperationalState::Paused);
    let stopped = store
        .append_event(
            paused.revision,
            ActorRole::Operator,
            "operator",
            Event::CaseStopped {
                reason: "done".into(),
            },
        )
        .unwrap();
    assert_eq!(stopped.operational_state, CaseOperationalState::Stopped);
    assert!(
        store
            .record_execution(ExecutionRecord {
                id: "exec-blocked".into(),
                actor: ActorRole::Runtime,
                actor_id: "runtime-broker".into(),
                tool: "shell_exec".into(),
                target: None,
                args_preview: "id".into(),
                status: ExecutionStatus::Succeeded,
                exit_code: Some(0),
                artifact_hashes: BTreeSet::new(),
                started_at_ms: unix_millis(),
                finished_at_ms: Some(unix_millis()),
                intent_id: None,
                error: None,
                endpoint: None,
                intel_usage: None,
            })
            .is_err()
    );
    let reopened = store
        .append_event(
            stopped.revision,
            ActorRole::Operator,
            "operator",
            Event::CaseReopened {
                reason: "follow-up".into(),
            },
        )
        .unwrap();
    assert_eq!(reopened.operational_state, CaseOperationalState::Active);

    // Tampering with artifact bytes on disk fails closed.
    let art_path = store.artifacts_dir().join(&art.hash);
    fs::write(&art_path, b"TAMPERED").unwrap();
    assert!(store.read_artifact(&art.hash).is_err());

    // Tampering with events.jsonl fails closed with Error::Corrupt.
    let tampered = fs::read_to_string(store.ledger_path())
        .unwrap()
        .replace("nmap -sT 10.20.0.10", "nmap -sT 10.20.0.99");
    fs::write(store.ledger_path(), tampered).unwrap();
    assert!(matches!(store.read_arc(), Err(Error::Corrupt { .. })));

    // Verify `VerificationSpec::StaticCodeProof` & `HttpReplay` & `BrowserCheck` validation.
    assert!(
        VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: "https://app.example.test:8443/api/refund".into(),
            headers: BTreeMap::new(),
            body: Some("{}".into()),
            expect_status: Some(200),
            expect_body_contains: None,
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        }
        .validate()
        .is_ok()
    );
    assert!(
        VerificationSpec::StaticCodeProof {
            repo_target_id: "order-svc".into(),
            commit: Some("a1b2c3d".into()),
            file_path: "src/refund.rs".into(),
            start_line: 42,
            end_line: 68,
            dataflow_summary: "Missing SELECT FOR UPDATE before enqueue".into(),
            harness_command: Some("cargo test refund_race".into()),
        }
        .validate()
        .is_ok()
    );
}

#[cfg(unix)]
#[test]
fn symlink_ledger_and_artifact_are_rejected_fail_closed() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));
    let art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/plain",
            "sample.txt",
            b"real-bytes",
        )
        .unwrap();

    // Replace artifact file with a symlink -> read_artifact must fail closed.
    let decoy = temp.path().join("decoy.txt");
    fs::write(&decoy, b"real-bytes").unwrap();
    let art_path = store.artifacts_dir().join(&art.hash);
    fs::remove_file(&art_path).unwrap();
    symlink(&decoy, &art_path).unwrap();
    assert!(store.read_artifact(&art.hash).is_err());

    // Replace events.jsonl with a symlink -> read_arc must fail closed.
    let ledger_backup = temp.path().join("ledger_backup.jsonl");
    fs::copy(store.ledger_path(), &ledger_backup).unwrap();
    fs::remove_file(store.ledger_path()).unwrap();
    symlink(&ledger_backup, store.ledger_path()).unwrap();
    assert!(store.read_arc().is_err());
}

#[test]
fn scoped_lens_normalizes_targets_ipv6_scope_and_worker_lease_lifecycle() {
    // 1. IPv6 bracket normalization in TargetSpec::matches_network.
    let ipv6_target = TargetSpec::HostPort {
        host: "::1".into(),
        port: Some(8080),
        protocol: Some("http".into()),
    };
    assert!(ipv6_target.matches_network("[::1]", Some(8080)));
    assert!(ipv6_target.matches_network("::1", Some(8080)));
    assert!(!ipv6_target.matches_network("[::1]", Some(9090)));

    // 2. ScopedContextLens normalizes http://host <-> host:80 <-> bare host AND multi-port host consolidation.
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-norm"));
    store
        .open_case(
            "case-norm",
            "Verify target normalization and lease renewal",
            vec![
                TargetSpec::HostPort {
                    host: "10.0.178.80".into(),
                    port: Some(80),
                    protocol: Some("http".into()),
                },
                TargetSpec::HostPort {
                    host: "10.0.178.80".into(),
                    port: Some(389),
                    protocol: Some("ldap".into()),
                },
                TargetSpec::HostPort {
                    host: "10.0.178.99".into(),
                    port: Some(80),
                    protocol: Some("http".into()),
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();

    store
        .upsert_product_model(
            ActorRole::Lead,
            "lead-1",
            ProductModel {
                id: "pm-web".into(),
                target: "http://10.0.178.80/".into(),
                version: 1,
                entries: vec![ProductModelEntry {
                    id: "op-login".into(),
                    kind: ProductModelEntryKind::Operation,
                    statement: "POST /login issues JWT".into(),
                    basis: CognitiveBasis::Observed,
                    artifact_hashes: BTreeSet::new(),
                }],
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_dead_end(
            ActorRole::Lead,
            "lead-1",
            DeadEnd {
                fingerprint: "de-sqli-login".into(),
                target: "10.0.178.80".into(),
                reason: "Parameterized query".into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_dead_end(
            ActorRole::Lead,
            "lead-1",
            DeadEnd {
                fingerprint: "de-ldap-anon".into(),
                target: "10.0.178.80:389".into(),
                reason: "Anonymous LDAP bind disabled".into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_dead_end(
            ActorRole::Lead,
            "lead-1",
            DeadEnd {
                fingerprint: "de-other-host".into(),
                target: "10.0.178.99:80".into(),
                reason: "Unrelated host".into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();

    let lens = store.scoped_lens("10.0.178.80:80").unwrap();
    assert_eq!(lens.product_models.len(), 1);
    assert_eq!(lens.dead_ends.len(), 2);
    assert!(
        !lens
            .dead_ends
            .iter()
            .any(|d| d.fingerprint == "de-other-host")
    );

    let wildcard_lens = store.scoped_lens("*").unwrap();
    assert_eq!(wildcard_lens.dead_ends.len(), 3);

    // 3. Lease renewal, IntentUpserted lease preservation, and owner-checked finish_or_reopen.
    let st = store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-lease-1".into(),
                title: "Deep dive auth".into(),
                description: "Inspect JWT signing".into(),
                kind: IntentKind::DeepDive,
                affinity: IntentAffinity::Stateless,
                target: Some("10.0.178.80:80".into()),
                priority: 80,
                status: IntentStatus::Open,
                source_primitive_ids: BTreeSet::new(),
                fills_gap_ids: BTreeSet::new(),
                hypothesis_id: None,
                claimed_by: None,
                lease_expires_at_ms: None,
                merged_into: None,
                prune_reason: None,
                updated_at_revision: 0,
                ..Intent::default()
            },
        )
        .unwrap();
    let claimed = store
        .claim_intent(st.revision, "int-lease-1", "worker-1", 60_000)
        .unwrap();
    let orig_exp = claimed.intents["int-lease-1"].lease_expires_at_ms.unwrap();

    // Upserting priority while Claimed with None lease fields must preserve active worker lease!
    let mut reprioritized = claimed.intents["int-lease-1"].clone();
    reprioritized.priority = 95;
    reprioritized.claimed_by = None;
    reprioritized.lease_expires_at_ms = None;
    let after_upsert = store
        .upsert_intent(ActorRole::Strategist, "strategist-1", reprioritized)
        .unwrap();
    assert_eq!(
        after_upsert.intents["int-lease-1"].claimed_by.as_deref(),
        Some("worker-1")
    );
    assert_eq!(
        after_upsert.intents["int-lease-1"].lease_expires_at_ms,
        Some(orig_exp)
    );

    // Renewing lease extends expiry cleanly for the owner, survives cache eviction / full replay,
    // and fails for another worker!
    let renewed = store
        .renew_intent_lease("int-lease-1", "worker-1", 300_000)
        .unwrap();
    let renewed_exp = renewed.intents["int-lease-1"].lease_expires_at_ms.unwrap();
    assert!(renewed_exp > orig_exp);
    crate::cache::invalidate(&store.ledger_path());
    let replayed = store.read_arc().unwrap();
    assert_eq!(
        replayed.intents["int-lease-1"].lease_expires_at_ms,
        Some(renewed_exp)
    );
    assert!(
        store
            .renew_intent_lease("int-lease-1", "worker-2", 300_000)
            .is_err()
    );

    // Non-owner cannot release; owner reopening transitions back to Open cleanly!
    assert!(
        store
            .finish_or_reopen_intent("worker-2", "int-lease-1", IntentStatus::Completed)
            .unwrap()
            .is_none()
    );
    let reopened = store
        .finish_or_reopen_intent("worker-1", "int-lease-1", IntentStatus::Open)
        .unwrap()
        .unwrap();
    assert_eq!(reopened.intents["int-lease-1"].status, IntentStatus::Open);
    assert!(reopened.intents["int-lease-1"].claimed_by.is_none());
}

#[test]
fn runtime_expire_approval_stays_fail_closed_and_direct_cache_append_stays_consistent() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case-exp"));
    let req = ApprovalRequest {
        id: "appr-timeout-1".into(),
        execution_id: "exec-t1".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("https://app.example.test:8443".into()),
        pattern_key: String::new(),
        summary: "POST /api/transfer".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    let st = store.request_approval(req).unwrap();
    assert_eq!(st.pending_approvals_count(), 1);

    // Runtime MUST NOT be allowed to approve!
    assert!(
        store
            .append_latest(
                ActorRole::Runtime,
                "approval-hub",
                Event::ApprovalResolved {
                    request_id: "appr-timeout-1".into(),
                    decision: ApprovalDecision::ApprovedOnce,
                    operator_note: None,
                },
            )
            .is_err()
    );

    // Runtime fail-closed auto-denial cleanly clears zombie pending count.
    let expired = store
        .expire_approval("appr-timeout-1", "approval request timed out")
        .unwrap();
    assert_eq!(expired.pending_approvals_count(), 0);

    // Direct post-append cache update keeps event queries and full replay 100% consistent.
    let page = store.query_events(&EventQuery::default()).unwrap();
    assert_eq!(page.total_matching, expired.revision as usize);
}

#[test]
fn organization_wildcard_exclusions_osint_hosts_and_auto_promotion_guard() {
    use crate::{AssetConfidence, AssetPromotionStatus, DiscoveredAsset};

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-src-kernel"));
    let policy = BoundaryPolicy::default();
    assert!(!policy.auto_promote_high_confidence_assets);
    assert!(policy.is_osint_host("crt.sh"));
    assert!(policy.is_osint_host("dns.google"));
    assert!(!policy.is_osint_host("evil.attacker.invalid"));

    let st = store
        .open_case(
            "case-src-kernel",
            "SRC wildcard & org policy test",
            vec![
                TargetSpec::Organization {
                    id: "demo-src".into(),
                    name: "示例科技有限公司".into(),
                    aliases: vec!["DemoCloud".into()],
                    icp_or_asn: Some("AS65001".into()),
                    notes: None,
                },
                TargetSpec::DomainWildcard {
                    pattern: "*.demo.test".into(),
                    exclude_hosts: vec!["pay.demo.test".into(), "*.thirdparty.demo.test".into()],
                    notes: None,
                },
            ],
            policy,
        )
        .unwrap();

    // Wildcard matches apex and normal subdomains, but strictly rejects exclusions.
    assert!(st.is_network_in_scope("demo.test", Some(443)));
    assert!(st.is_network_in_scope("api.demo.test", Some(443)));
    assert!(!st.is_network_in_scope("pay.demo.test", Some(443)));
    assert!(!st.is_network_in_scope("cdn.thirdparty.demo.test", Some(443)));
    assert!(!st.is_network_in_scope("otherdemo.test", Some(443)));

    // Local filesystem targets MUST NEVER auto-promote via OSINT even with High confidence.
    let after_local = store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-1",
            DiscoveredAsset {
                id: "asset-local-1".into(),
                source_target_key: "org:demo-src".into(),
                target: TargetSpec::RepoPath {
                    id: "leaked".into(),
                    path: "/etc".into(),
                    commit: None,
                },
                confidence: AssetConfidence::High,
                attribution_evidence: "Should never auto-mount local paths".into(),
                source: "osint".into(),
                artifact_hashes: BTreeSet::new(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-1".into(),
                discovered_at_revision: 0,
                decision_reason: None,
            },
        )
        .unwrap();
    assert_eq!(
        after_local.discovered_assets["asset-local-1"].status,
        AssetPromotionStatus::Pending
    );
    assert!(!after_local.targets.contains_key("repo:leaked"));
}

#[test]
fn legacy_ledger_raw_hash_forward_compat_and_verification_spec_aliases() {
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("legacy-case-1");
    fs::create_dir_all(case_dir.join("logs")).unwrap();
    fs::create_dir_all(case_dir.join("artifacts")).unwrap();
    fs::create_dir_all(case_dir.join("workspace")).unwrap();

    // Simulate a legacy CaseOpened event written BEFORE `osint_allowed_hosts` and
    // `auto_promote_high_confidence_assets` were added to `BoundaryPolicy`.
    let legacy_event_json = r#"{"type":"case_opened","case_id":"legacy-case-1","objective":"Legacy hash test","targets":[{"kind":"web_origin","origin":"https://legacy.example.test","notes":null}],"policy":{"risk_rules":{"local_analysis":"auto","network_read":"auto"},"approved_patterns":[],"sandbox":{"mode":"local_workspace"},"allow_loopback_targets":true,"max_concurrent_workers":2,"rate_limit_ms":null}}"#;
    let prev_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    let ts_ms: u64 = 1_700_000_000_000;

    let raw_ev = serde_json::value::RawValue::from_string(legacy_event_json.to_string()).unwrap();
    let hash_bytes = serde_json::to_vec(&(
        1u64,
        ts_ms,
        prev_hash,
        ActorRole::Operator,
        "operator",
        &raw_ev,
    ))
    .unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-v4-ledger-entry\0");
    hasher.update(&hash_bytes);
    let entry_hash = hasher.finalize().to_hex().to_string();

    let line = format!(
        r#"{{"revision":1,"timestamp_ms":{ts_ms},"prev_hash":"{prev_hash}","hash":"{entry_hash}","actor":"operator","actor_id":"operator","event":{legacy_event_json}}}"#
    );
    fs::write(case_dir.join("events.jsonl"), format!("{line}\n")).unwrap();

    // 1. Replaying the legacy ledger succeeds with forward-compatible RawValue hash check!
    let store = CaseStore::new(&case_dir);
    let state = store.read_arc().unwrap();
    assert_eq!(state.revision, 1);
    assert_eq!(state.case_id, "legacy-case-1");
    assert!(!state.policy.auto_promote_high_confidence_assets);

    // 2. Any 1-byte tamper in events.jsonl STILL fails closed!
    let tampered_dir = temp.path().join("legacy-case-tampered");
    fs::create_dir_all(&tampered_dir).unwrap();
    let tampered = line.replace("Legacy hash test", "Legacy hash Xest");
    fs::write(tampered_dir.join("events.jsonl"), format!("{tampered}\n")).unwrap();
    let store_tampered = CaseStore::new(&tampered_dir);
    assert!(store_tampered.read_arc().is_err());

    // 3. Tolerant serde aliases on VerificationSpec accept LLM-emitted `expected_*` keys.
    let http_spec: VerificationSpec = serde_json::from_str(
        r#"{"kind":"http_replay","method":"GET","url":"http://127.0.0.1:8080/api","expected_status":200,"expected_body_contains":"admin_secret"}"#,
    )
    .unwrap();
    match http_spec {
        VerificationSpec::HttpReplay {
            expect_status,
            expect_body_contains,
            ..
        } => {
            assert_eq!(expect_status, Some(200));
            assert_eq!(expect_body_contains.as_deref(), Some("admin_secret"));
        }
        other => panic!("unexpected spec: {other:?}"),
    }

    let cmd_spec: VerificationSpec = serde_json::from_str(
        r#"{"kind":"command_poc","command":"python3","args":["poc.py"],"expected_exit_code":0,"expected_stdout_contains":"PWNED"}"#,
    )
    .unwrap();
    match cmd_spec {
        VerificationSpec::CommandPoC {
            expect_exit_code,
            expect_stdout_contains,
            ..
        } => {
            assert_eq!(expect_exit_code, Some(0));
            assert_eq!(expect_stdout_contains.as_deref(), Some("PWNED"));
        }
        other => panic!("unexpected spec: {other:?}"),
    }
}

#[test]
fn reactive_dag_gating_auto_gap_bridging_parked_wakeup_and_best_first_scoring() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case-reactive-graph"));
    let target = "https://app.example.test:8443".to_string();

    // 1. Create Step-1 (login) and Step-2 (admin export depending on Step-1).
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-step1-login".into(),
                title: "Register & obtain session token".into(),
                description: "Probe /api/register".into(),
                target: Some(target.clone()),
                priority: 60,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-step2-export".into(),
                title: "Test authenticated /api/export IDOR".into(),
                description: "Requires step1 session".into(),
                target: Some(target.clone()),
                priority: 95, // Higher raw priority, BUT gated by depends_on_intent_ids!
                depends_on_intent_ids: ["int-step1-login".into()].into(),
                ..Intent::default()
            },
        )
        .unwrap();

    // Step-2 MUST NOT be claimable before Step-1 completes!
    let st_init = store.read_arc().unwrap();
    let ready_now = st_init.next_claimable_intents("worker-1", unix_millis(), 5);
    assert_eq!(ready_now.len(), 1);
    assert_eq!(ready_now[0].id, "int-step1-login");

    // 2. Park an intent waiting on `auth_session` AND record an unbridged Gap on `/api/admin/audit`.
    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-2",
            Intent {
                id: "int-parked-billing".into(),
                title: "Re-test /api/billing/invoices with session".into(),
                description: "Returned 401 without cookie".into(),
                target: Some(target.clone()),
                priority: 70,
                status: IntentStatus::Parked,
                required_capabilities: ["auth_session".into()].into(),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_gap(
            ActorRole::Worker,
            "worker-2",
            Gap {
                id: "gap-admin-audit".into(),
                target: target.clone(),
                target_invariant_id: None,
                description: "Endpoint /api/admin/audit returned 401 Unauthorized".into(),
                required_capability: "authenticated_cookie".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // 3. Record an `auth_session` Primitive -> Reactive Graph Propagation fires!
    let sess_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/json",
            "login_200.json",
            br#"{"set_cookies":["sid=xyz987"]}"#,
        )
        .unwrap();
    let after_prim = store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-login-cookie".into(),
                kind: "login_session".into(),
                target: target.clone(),
                summary: "Valid user session cookie sid=xyz987 from /api/register".into(),
                conditions: Vec::new(),
                artifact_hashes: [sess_art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..Primitive::default()
            },
        )
        .unwrap();

    // Verify:
    // (a) `gap-admin-audit` automatically transitioned to `Bridged`!
    assert_eq!(
        after_prim.gaps["gap-admin-audit"].status,
        GapStatus::Bridged
    );
    assert!(
        after_prim.gaps["gap-admin-audit"]
            .bridged_by_primitive_ids
            .contains("prim-login-cookie")
    );
    // (b) `int-parked-billing` automatically woke from `Parked` -> `Open` and attached `prim-login-cookie`!
    assert_eq!(
        after_prim.intents["int-parked-billing"].status,
        IntentStatus::Open
    );
    assert!(
        after_prim.intents["int-parked-billing"]
            .source_primitive_ids
            .contains("prim-login-cookie")
    );
    // (c) An `int-autochain-*` Chain intent was automatically synthesized for `gap-admin-audit`
    //     and ranks #1 in Best-First Graph Search!
    let ranked = after_prim.next_claimable_intents("worker-1", unix_millis(), 10);
    assert!(ranked[0].id.starts_with("int-autochain-gap-admin-audit"));
    assert_eq!(ranked[0].kind, IntentKind::Chain);
}

#[test]
fn target_auto_normalization_and_default_web_port_sibling_scope() {
    // 1. Misclassified Organization targets auto-normalize to DomainWildcard / WebOrigin / Cidr / HostPort.
    let wc = TargetSpec::Organization {
        id: "org-1".into(),
        name: "*.ExampleCorp.test".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: Some("wildcard typed in default org field".into()),
    }
    .normalize_user_input();
    assert!(matches!(
        &wc,
        TargetSpec::DomainWildcard { pattern, .. } if pattern == "*.examplecorp.test"
    ));
    assert!(wc.matches_network("www.examplecorp.test", Some(443)));

    let url_org = TargetSpec::Organization {
        id: "org-2".into(),
        name: "https://posuat.examplecorp.test/portal/login?redirect=/".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: None,
    }
    .normalize_user_input();
    assert!(matches!(
        &url_org,
        TargetSpec::WebOrigin { origin, .. } if origin == "https://posuat.examplecorp.test"
    ));
    // Default HTTPS WebOrigin permits both :443 and :80 sibling connectivity probes on the exact host,
    // while blocking arbitrary non-standard ports like :8443.
    assert!(url_org.matches_network("posuat.examplecorp.test", Some(443)));
    assert!(url_org.matches_network("posuat.examplecorp.test", Some(80)));
    assert!(!url_org.matches_network("posuat.examplecorp.test", Some(8443)));

    // Explicit custom port WebOrigin stays strictly locked to that port.
    let custom_port_origin = TargetSpec::WebOrigin {
        origin: "https://posuat.examplecorp.test:8443".into(),
        notes: None,
    };
    assert!(custom_port_origin.matches_network("posuat.examplecorp.test", Some(8443)));
    assert!(!custom_port_origin.matches_network("posuat.examplecorp.test", Some(443)));
    assert!(!custom_port_origin.matches_network("posuat.examplecorp.test", Some(80)));

    // Legacy Organization entry on disk whose name is `*.domain` still matches network scope,
    // whereas real company names remain OSINT-only (`false`).
    let legacy_org_wc = TargetSpec::Organization {
        id: "legacy".into(),
        name: "*.legacycorp.test".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: None,
    };
    assert!(legacy_org_wc.matches_network("shop.legacycorp.test", Some(443)));
    let real_org = TargetSpec::Organization {
        id: "acme".into(),
        name: "Acme Holdings Ltd.".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: None,
    };
    assert!(!real_org.matches_network("acme.com", Some(443)));
}

// ---------------------------------------------------------------------------
// Slice P4-S0-ENFORCE: operator deny rules
// ---------------------------------------------------------------------------

#[test]
fn deny_rules_match_validate_and_stay_compatible_with_old_ledgers() {
    use crate::model::{DenyRule, normalize_deny_rule, path_pattern_matches};

    // Ledgers written before the field existed replay unchanged: absent on disk => empty.
    let default = BoundaryPolicy::default();
    assert!(default.deny_rules.is_empty());
    let as_json = serde_json::to_value(&default).unwrap();
    assert!(
        as_json.get("deny_rules").is_none(),
        "empty rules are not written, so new ledgers keep the old shape"
    );
    let replayed: BoundaryPolicy = serde_json::from_value(as_json).unwrap();
    assert!(replayed.deny_rules.is_empty());
    // A rule stored before `source` / `active` existed defaults to active.
    let legacy_rule: DenyRule = serde_json::from_value(serde_json::json!({
        "id": "ban-legacy",
        "label": "/legacy",
        "path_pattern": "/legacy",
        "reason": "r",
        "created_at_ms": 1
    }))
    .unwrap();
    assert!(legacy_rule.active);
    assert_eq!(legacy_rule.source, "");

    // Segment-aware matching: a rule never bleeds into a longer sibling.
    assert!(path_pattern_matches("/sso/sendsms", "/sso/sendsms"));
    assert!(path_pattern_matches("/sso/sendsms", "/sso/sendsms/"));
    assert!(path_pattern_matches("/sso/sendsms", "/sso/sendsms/repeat"));
    assert!(!path_pattern_matches("/sso/sendsms", "/sso/sendsmsv2"));
    assert!(path_pattern_matches("/admin*", "/admin/users"));
    assert!(path_pattern_matches("/*", "/anything"));
    assert!(!path_pattern_matches("", "/anything"));

    let rule = |host: Option<&str>, path: &str| DenyRule {
        id: format!("ban-{}", path.trim_start_matches('/').replace('/', "-")),
        label: path.into(),
        host: host.map(ToOwned::to_owned),
        path_pattern: path.into(),
        reason: "operator ban".into(),
        source: "chat".into(),
        created_at_ms: 1,
        active: true,
    };
    let mut policy = BoundaryPolicy {
        deny_rules: vec![
            rule(None, "/sso/sendSms"),
            rule(Some("admin.example.com"), "/console"),
            DenyRule {
                id: "ban-blocked-host".into(),
                ..rule(Some("blocked.example.com"), "/*")
            },
        ],
        ..BoundaryPolicy::default()
    };
    policy.validate().unwrap();
    // Matching normalizes case, trailing slashes and bracketed hosts.
    assert_eq!(
        policy.denied_by("127.0.0.1", "/SSO/SendSms/").unwrap().id,
        "ban-sso-sendSms"
    );
    assert_eq!(
        policy
            .denied_by("admin.example.com.", "/console/deep")
            .unwrap()
            .id,
        "ban-console"
    );
    assert!(
        policy.denied_by("other.example.com", "/console").is_none(),
        "a host-scoped rule stays on its host"
    );
    assert!(
        policy.denied_by("127.0.0.1", "/sso/sendSmsV2").is_none(),
        "a longer sibling path is allowed"
    );
    // Host-wide rules are the only ones a CONNECT tunnel can see.
    assert!(policy.denies_host("blocked.example.com").is_some());
    assert!(policy.denies_host("127.0.0.1").is_none());
    // Free-form command text: any-host rules only.
    assert_eq!(
        policy
            .deny_rule_mentioned_in("curl https://x.test/SSO/SENDSMS")
            .unwrap()
            .id,
        "ban-sso-sendSms"
    );
    assert!(
        policy
            .deny_rule_mentioned_in("curl https://x.test/console")
            .is_none()
    );
    // A lifted rule stops matching.
    policy.deny_rules[0].active = false;
    policy.validate().unwrap();
    assert!(policy.denied_by("127.0.0.1", "/sso/sendSms").is_none());
    assert!(policy.deny_rule_mentioned_in("curl /sso/sendSms").is_none());

    // Rules are normalized before they are stored ...
    let normalized = normalize_deny_rule(rule(Some("Admin.EXAMPLE.com."), "/Console/"));
    assert_eq!(normalized.host.as_deref(), Some("admin.example.com"));
    assert_eq!(normalized.path_pattern, "/console");
    // ... and malformed rules are rejected.
    for bad in ["sso/sendSms", "/a**b", "/a?x=1", "/a b"] {
        let p = BoundaryPolicy {
            deny_rules: vec![rule(None, bad)],
            ..BoundaryPolicy::default()
        };
        assert!(p.validate().is_err(), "{bad} must be rejected");
    }
    let dup = BoundaryPolicy {
        deny_rules: vec![
            DenyRule {
                id: "ban-x".into(),
                ..rule(None, "/a")
            },
            DenyRule {
                id: "ban-x".into(),
                ..rule(None, "/b")
            },
        ],
        ..BoundaryPolicy::default()
    };
    assert!(dup.validate().is_err(), "rule ids must be unique");
}

#[test]
fn deny_rule_lifecycle_never_resurrects_a_lifted_ban_from_old_chat() {
    use crate::model::DenyRule;
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case-deny-lifecycle"));
    let chat_rule = |ts: u64| DenyRule {
        id: "ban-sms".into(),
        label: "/sso/sendSms".into(),
        host: None,
        path_pattern: "/SSO/SendSms/".into(),
        reason: "Operator: stop".into(),
        source: "chat".into(),
        created_at_ms: ts,
        active: true,
    };

    // A ban message at t=100 registers the rule, normalized.
    let rev = store.read_arc().unwrap().revision;
    let st = store
        .add_deny_rule_from_chat(rev, chat_rule(100))
        .unwrap()
        .expect("first ban message registers a rule");
    let rule = &st.policy.deny_rules[0];
    assert_eq!(rule.path_pattern, "/sso/sendsms");
    assert!(rule.active);
    assert!(
        st.policy
            .denied_by("10.0.0.1", "/sso/sendSms/repeat")
            .is_some(),
        "every actor and every host"
    );
    // Only an operator may change the policy.
    let rev = st.revision;
    let operator_only = store
        .append_event(
            rev,
            ActorRole::Lead,
            "lead-1",
            Event::PolicyUpdated {
                policy: BoundaryPolicy::default(),
                reason: "model tries to clear its bans".into(),
            },
        )
        .map(|_| ());
    assert!(matches!(operator_only, Err(Error::Denied(_))));

    // The operator lifts it; the rule stays as inactive history.
    let rev = store.read_arc().unwrap().revision;
    let st = store.lift_deny_rule(rev, "ban-sms").unwrap();
    assert_eq!(st.policy.deny_rules.len(), 1);
    assert!(!st.policy.deny_rules[0].active);
    assert!(st.policy.denied_by("10.0.0.1", "/sso/sendSms").is_none());

    // Re-scanning the OLD message must not bring the ban back ...
    let rev = st.revision;
    assert!(
        store
            .add_deny_rule_from_chat(rev, chat_rule(100))
            .unwrap()
            .is_none()
    );
    assert!(!store.read_arc().unwrap().policy.deny_rules[0].active);
    // ... but a NEW ban message re-activates it in place.
    let st = store
        .add_deny_rule_from_chat(rev, chat_rule(200))
        .unwrap()
        .expect("a fresh ban message re-activates the rule");
    let rule = &st.policy.deny_rules[0];
    assert_eq!(st.policy.deny_rules.len(), 1);
    assert!(rule.active);
    assert_eq!(rule.created_at_ms, 200);

    // An explicit operator ban (console/API) re-activates it as well and is stamped `api`.
    let rev = st.revision;
    let st = store.lift_deny_rule(rev, "ban-sms").unwrap();
    let st = store
        .add_deny_rule(
            st.revision,
            DenyRule {
                source: "api".into(),
                ..chat_rule(300)
            },
        )
        .unwrap();
    let rule = &st.policy.deny_rules[0];
    assert!(rule.active);
    assert_eq!(rule.source, "api");

    // Lifting is idempotent-safe: unknown ids and double lifts are errors, not silent no-ops.
    let rev = st.revision;
    let st = store.lift_deny_rule(rev, "ban-sms").unwrap();
    assert!(store.lift_deny_rule(st.revision, "ban-sms").is_err());
    assert!(store.lift_deny_rule(st.revision, "nope").is_err());
}

use crate::{
    EndpointCoverageFilter, EndpointObservation, EndpointSignal, endpoint_path_template,
    endpoint_vector, graphql_root_field, is_static_asset_path,
};

// ---------------------------------------------------------------------------
// P4-ENDPOINT-LEDGER: deterministic fold, templates, vectors, projections
// ---------------------------------------------------------------------------

fn ledger_obs(
    method: &str,
    path: &str,
    role: &str,
    status: Option<u16>,
    signal: EndpointSignal,
    on_wire: bool,
) -> EndpointObservation {
    // `path` may carry a query for convenience; a real observation never does.
    let raw_target = path;
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    EndpointObservation {
        method: method.into(),
        origin: "http://127.0.0.1:8080".into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::extract_operation(method, raw_target, None),
        role: role.into(),
        vector: endpoint_vector(path, query, None),
        status,
        signal,
        content_type: None,
        body_len: 10,
        actor: ActorRole::Worker,
        execution_id: None,
        artifact_hash: None,
        intent_id: Some("int-1".into()),
        on_wire,
        observed_at_ms: 1,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
    }
}

fn ledger_exec(store: &CaseStore, id: u32, observation: EndpointObservation) {
    store
        .record_execution(ExecutionRecord {
            id: format!("exec-{id}"),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: None,
            args_preview: format!("{} {}", observation.method, observation.path),
            status: ExecutionStatus::Succeeded,
            exit_code: observation.status.map(|s| s as i32),
            artifact_hashes: BTreeSet::new(),
            started_at_ms: 0,
            finished_at_ms: Some(1),
            intent_id: None,
            error: None,
            endpoint: Some(observation),
            intel_usage: None,
        })
        .unwrap();
}

#[test]
fn endpoint_ledger_folds_observations_by_template_vector_and_role() {
    // Path templating: object identifiers collapse, words and versions stay.
    assert_eq!(
        endpoint_path_template("/api/v1/orders/1002/items/3"),
        "/api/v1/orders/{id}/items/{id}"
    );
    assert_eq!(
        endpoint_path_template("/api/v1/orders/me"),
        "/api/v1/orders/me"
    );
    assert_eq!(
        endpoint_path_template("/api/v1/users/550e8400-e29b-41d4-a716-446655440000"),
        "/api/v1/users/{id}"
    );
    assert_eq!(
        endpoint_path_template("/api/v1/sum/deadbeef1"),
        "/api/v1/sum/{id}"
    );
    // A file name is not an identifier, however many hex characters it holds.
    assert_eq!(
        endpoint_path_template("/static/js/app.a1b2c3d4.js"),
        "/static/js/app.a1b2c3d4.js"
    );
    assert_eq!(endpoint_path_template("/graphql"), "/graphql");
    assert!(is_static_asset_path("/static/js/app.js") && is_static_asset_path("/a/b.png"));
    assert!(!is_static_asset_path("/api/config.json"));
    assert!(!is_static_asset_path("/robots.txt"));
    assert!(!is_static_asset_path("/api.v2/users"));

    // Vectors: GraphQL by operation, REST by id-bearing parameter.
    assert_eq!(
        graphql_root_field(r#"{"query":"{ allOrders { id } }"}"#).as_deref(),
        Some("allOrders")
    );
    assert_eq!(
        graphql_root_field(
            r#"{"operationName":"Export","query":"query Export { batchExport { rows } }"}"#
        )
        .as_deref(),
        Some("Export")
    );
    assert_eq!(
        graphql_root_field(r#"{"query":"mutation Rename { renameOrder(id: 1) { ok } }"}"#)
            .as_deref(),
        Some("mutation renameOrder")
    );
    assert_eq!(graphql_root_field("not json"), None);
    assert_eq!(
        endpoint_vector("/graphql", "", Some(r#"{"query":"{ allOrders { id } }"}"#)),
        "op:allOrders"
    );
    assert_eq!(
        endpoint_vector("/api/users", "page=2&userId=5", None),
        "param:userId"
    );
    assert_eq!(endpoint_vector("/api/users", "page=2&q=x", None), "");

    // Signal classification.
    assert_eq!(
        EndpointSignal::classify(Some(200), false, false),
        EndpointSignal::Allowed
    );
    assert_eq!(
        EndpointSignal::classify(Some(200), false, true),
        EndpointSignal::Soft404
    );
    assert_eq!(
        EndpointSignal::classify(Some(403), true, false),
        EndpointSignal::WafBlock
    );
    assert_eq!(
        EndpointSignal::classify(Some(401), false, false),
        EndpointSignal::AuthWall
    );
    assert_eq!(
        EndpointSignal::classify(Some(404), false, false),
        EndpointSignal::NotFound
    );
    assert_eq!(
        EndpointSignal::classify(None, false, false),
        EndpointSignal::TransportError
    );

    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(temp.path());
    let o = "http://127.0.0.1:8080";

    // Three requests to two order ids fold into ONE endpoint; roles are the children.
    ledger_exec(
        &store,
        1,
        ledger_obs(
            "GET",
            "/api/v1/orders/1002",
            "user_a",
            Some(200),
            EndpointSignal::Allowed,
            true,
        ),
    );
    ledger_exec(
        &store,
        2,
        ledger_obs(
            "GET",
            "/api/v1/orders/1003",
            "user_b",
            Some(200),
            EndpointSignal::Allowed,
            true,
        ),
    );
    ledger_exec(
        &store,
        3,
        ledger_obs(
            "GET",
            "/api/v1/orders/1004",
            "none",
            Some(401),
            EndpointSignal::AuthWall,
            true,
        ),
    );
    ledger_exec(
        &store,
        4,
        ledger_obs(
            "GET",
            "/api/v1/profile",
            "user_a",
            Some(200),
            EndpointSignal::Allowed,
            true,
        ),
    );
    let mut gql = ledger_obs(
        "POST",
        "/graphql",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    gql.vector = endpoint_vector("/graphql", "", Some(r#"{"query":"{ allOrders { id } }"}"#));
    ledger_exec(&store, 5, gql);
    ledger_exec(
        &store,
        6,
        ledger_obs(
            "GET",
            "/api/items?userId=5",
            "user_a",
            Some(200),
            EndpointSignal::Allowed,
            true,
        ),
    );
    ledger_exec(
        &store,
        7,
        ledger_obs(
            "GET",
            "/static/js/app.abc123.js",
            "none",
            Some(200),
            EndpointSignal::Allowed,
            true,
        ),
    );
    ledger_exec(
        &store,
        8,
        ledger_obs(
            "GET",
            "/api/v1/sso/sendSms",
            "none",
            None,
            EndpointSignal::Denied,
            true,
        ),
    );

    let state = store.read_arc().unwrap();
    let orders = &state.endpoints[&format!("{o}/api/v1/orders/{{id}}")];
    assert!(orders.probed());
    assert_eq!(orders.methods.len(), 1);
    let get = &orders.methods["GET"];
    assert_eq!(get.request_count, 3);
    assert_eq!(get.statuses, vec![200, 401]);
    let roles = &get.vectors[""].roles;
    assert_eq!(roles.len(), 3);
    assert_eq!(roles["user_a"].status, Some(200));
    assert!(roles["user_a"].on_wire && roles["user_a"].request_count == 1);
    assert_eq!(roles["none"].signal, EndpointSignal::AuthWall);
    assert_eq!(orders.intent_ids, BTreeSet::from(["int-1".to_string()]));
    // Two authenticated identities were compared here: not a single-identity gap.
    assert!(orders.single_role_vectors().is_empty());

    let profile = &state.endpoints[&format!("{o}/api/v1/profile")];
    assert_eq!(
        profile.single_role_vectors(),
        vec![("GET".to_string(), "".to_string(), "user_a".to_string())]
    );
    let items = &state.endpoints[&format!("{o}/api/items")];
    assert!(items.methods["GET"].vectors.contains_key("param:userId"));
    let graphql = &state.endpoints[&format!("{o}/graphql")];
    assert!(graphql.methods["POST"].vectors.contains_key("op:allOrders"));
    // Static assets never enter; a refusal is still an observation.
    assert!(!state.endpoints.keys().any(|k| k.ends_with(".js")));
    let sms = &state.endpoints[&format!("{o}/api/v1/sso/sendSms")];
    assert_eq!(sms.denied_attempts, 1);
    assert_eq!(
        sms.methods["GET"].vectors[""].roles["none"].signal,
        EndpointSignal::Denied
    );
    assert_eq!(sms.methods["GET"].vectors[""].roles["none"].status, None);

    // Script receipts are self-reported until the runtime sees the endpoint itself.
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                observations: vec![ledger_obs(
                    "GET",
                    "/api/v1/export",
                    "user_a",
                    Some(200),
                    EndpointSignal::Allowed,
                    false,
                )],
                source: "script".into(),
            },
        )
        .unwrap();
    let export_key = format!("{o}/api/v1/export");
    let state = store.read_arc().unwrap();
    let export_node = &state.endpoints[&export_key];
    assert!(export_node.self_reported_only());
    assert_eq!(
        export_node.provenance,
        BTreeSet::from(["script".to_string()])
    );
    assert_eq!(export_node.single_role_vectors().len(), 1);
    ledger_exec(
        &store,
        9,
        ledger_obs(
            "GET",
            "/api/v1/export",
            "user_a",
            Some(200),
            EndpointSignal::Allowed,
            true,
        ),
    );
    let state = store.read_arc().unwrap();
    let export_node = &state.endpoints[&export_key];
    assert!(!export_node.self_reported_only());
    assert_eq!(
        export_node.provenance,
        BTreeSet::from(["runtime".to_string(), "script".to_string()])
    );
    assert_eq!(
        export_node.methods["GET"].vectors[""].roles["user_a"].request_count,
        2
    );

    // Routes known from a bundle enter as "discovered", which is not "probed".
    let mut discovered = ledger_obs(
        "*",
        "/api/v1/admin/config",
        "none",
        None,
        EndpointSignal::Discovered,
        false,
    );
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                observations: vec![discovered.clone()],
                source: "discovered".into(),
            },
        )
        .unwrap();
    let config_key = format!("{o}/api/v1/admin/config");
    let state = store.read_arc().unwrap();
    assert!(!state.endpoints[&config_key].probed());
    drop(state);
    // The "*" placeholder cannot carry a status, and an empty batch is not an event.
    discovered.status = Some(200);
    assert!(
        store
            .append_latest(
                ActorRole::Worker,
                "worker-1",
                Event::EndpointsObserved {
                    observations: vec![discovered],
                    source: "discovered".into(),
                },
            )
            .is_err()
    );
    assert!(
        store
            .append_latest(
                ActorRole::Worker,
                "worker-1",
                Event::EndpointsObserved {
                    observations: vec![],
                    source: "script".into(),
                },
            )
            .is_err()
    );
    // A malformed observation never reaches the ledger.
    let mut malformed = ledger_obs(
        "GET",
        "/x",
        "none",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    malformed.path = "no-leading-slash".into();
    assert!(
        store
            .append_latest(
                ActorRole::Worker,
                "worker-1",
                Event::EndpointsObserved {
                    observations: vec![malformed],
                    source: "script".into(),
                },
            )
            .is_err()
    );
    let revision_before = store.read_arc().unwrap().revision;
    ledger_exec(
        &store,
        10,
        ledger_obs(
            "GET",
            "/api/v1/admin/config",
            "none",
            Some(200),
            EndpointSignal::Allowed,
            true,
        ),
    );
    assert_eq!(store.read_arc().unwrap().revision, revision_before + 1);
    let state = store.read_arc().unwrap();
    assert!(state.endpoints[&config_key].probed());
    // Once every known route has been requested the brief has nothing left to list.
    assert!(
        !state
            .endpoint_coverage_brief(None)
            .contains("Never requested")
    );
    drop(state);
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                observations: vec![ledger_obs(
                    "*",
                    "/api/v1/never-probed",
                    "none",
                    None,
                    EndpointSignal::Discovered,
                    false,
                )],
                source: "discovered".into(),
            },
        )
        .unwrap();
    let state = store.read_arc().unwrap();

    // Planner brief and console view.
    let brief = state.endpoint_coverage_brief(None);
    assert!(brief.starts_with("[ENDPOINT COVERAGE — "), "{brief}");
    assert!(brief.contains("Never requested"), "{brief}");
    assert!(brief.contains("Single identity only"), "{brief}");
    assert!(brief.contains("/api/v1/profile [user_a]"), "{brief}");
    assert!(
        state
            .endpoint_coverage_brief(Some("other.example.test"))
            .is_empty()
    );
    let all = state.endpoint_coverage_view(&EndpointCoverageFilter::default());
    assert_eq!(all.total, state.endpoints.len());
    assert!(all.unprobed >= 1);
    let single = state.endpoint_coverage_view(&EndpointCoverageFilter {
        single_role_only: true,
        ..EndpointCoverageFilter::default()
    });
    assert!(
        single
            .endpoints
            .iter()
            .all(|n| !n.single_role_vectors().is_empty())
    );
    assert!(single.endpoints.len() >= 2);
    let limited = state.endpoint_coverage_view(&EndpointCoverageFilter {
        limit: 2,
        ..EndpointCoverageFilter::default()
    });
    assert_eq!(limited.endpoints.len(), 2);
    assert_eq!(
        store.overview().unwrap().endpoints_tracked,
        state.endpoints.len()
    );
    let page = store
        .query_events(&EventQuery {
            event_types: Some(BTreeSet::from(["endpoints_observed".to_string()])),
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(page.events.len(), 3);
    assert!(page.events[0].summary.contains("endpoint observation(s)"));

    // Ledgers written before endpoint coverage existed stay replayable: the field is
    // simply absent, and the ledger is not part of the serialized Case payload.
    let old_record: Event = serde_json::from_value(serde_json::json!({
        "type": "execution_recorded",
        "record": {
            "id": "exec-old", "actor": "worker", "actor_id": "w", "tool": "http_request",
            "args_preview": "GET /", "status": "succeeded", "artifact_hashes": [], "started_at_ms": 0
        }
    }))
    .unwrap();
    match old_record {
        Event::ExecutionRecorded { record } => assert!(record.endpoint.is_none()),
        other => panic!("unexpected {other:?}"),
    }
    let json = serde_json::to_value(&*state).unwrap();
    assert!(json.get("endpoints").is_none());
    let restored: crate::CaseState = serde_json::from_value(json).unwrap();
    assert!(restored.endpoints.is_empty());
}

#[test]
fn intent_lineage_fields_validate_persist_across_upserts_and_replay_old_ledgers() {
    // Validation: no self-parent, no malformed parent id, capsule must be a real hash.
    let mut child = Intent {
        id: "int-child".into(),
        title: "Child".into(),
        description: "continues the parent".into(),
        ..Intent::default()
    };
    child.parent_intent_id = Some("int-child".into());
    assert!(child.validate().is_err());
    child.parent_intent_id = Some("bad id".into());
    assert!(child.validate().is_err());
    child.parent_intent_id = Some("int-parent".into());
    assert!(child.validate().is_ok());
    child.lineage_capsule_hash = Some("short".into());
    assert!(child.validate().is_err());
    child.lineage_capsule_hash = Some("b".repeat(64));
    assert!(child.validate().is_ok());

    // Ledgers written before lineage existed deserialize with both fields absent, and
    // an intent that carries neither does not grow the keys on the way out.
    let old: Intent = serde_json::from_value(serde_json::json!({
        "id": "int-old", "title": "t", "description": "d", "kind": "explore", "status": "open",
        "priority": 50, "source_primitive_ids": [], "fills_gap_ids": [], "attempt_count": 0,
        "escalation_tier": 0, "updated_at_revision": 0
    }))
    .unwrap();
    assert!(old.parent_intent_id.is_none() && old.lineage_capsule_hash.is_none());
    let json = serde_json::to_value(&old).unwrap();
    assert!(json.get("parent_intent_id").is_none() && json.get("lineage_capsule_hash").is_none());

    // The fold keeps lineage across upserts that omit it, and replaces it when stated.
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(temp.path());
    child.status = IntentStatus::Open;
    store
        .upsert_intent(ActorRole::Strategist, "strategist-1", child.clone())
        .unwrap();
    let mut again = child.clone();
    again.parent_intent_id = None;
    again.lineage_capsule_hash = Some("c".repeat(64));
    store
        .upsert_intent(ActorRole::Worker, "worker-1", again)
        .unwrap();
    let state = store.read_arc().unwrap();
    let stored = &state.intents["int-child"];
    assert_eq!(stored.parent_intent_id.as_deref(), Some("int-parent"));
    let capsule_hash = "c".repeat(64);
    assert_eq!(
        stored.lineage_capsule_hash.as_deref(),
        Some(capsule_hash.as_str())
    );
    let json = serde_json::to_value(stored).unwrap();
    assert_eq!(json["parent_intent_id"], "int-parent");
    assert_eq!(json["lineage_capsule_hash"], "c".repeat(64));
    let revision = state.revision;
    drop(state);
    // A malformed lineage is refused at append time and writes nothing.
    for bad_parent in ["bad id", "int-child"] {
        let mut bad = child.clone();
        bad.parent_intent_id = Some(bad_parent.into());
        assert!(
            store
                .upsert_intent(ActorRole::Strategist, "strategist-1", bad)
                .is_err()
        );
    }
    let mut bad_hash = child.clone();
    bad_hash.lineage_capsule_hash = Some("nope".into());
    assert!(
        store
            .upsert_intent(ActorRole::Strategist, "strategist-1", bad_hash)
            .is_err()
    );
    let state = store.read_arc().unwrap();
    assert_eq!(state.revision, revision);
    // A parent need not have finished (or even exist yet) for the child to be recorded.
    let mut orphan = child.clone();
    orphan.id = "int-orphan".into();
    orphan.parent_intent_id = Some("int-not-yet-created".into());
    assert!(
        store
            .upsert_intent(ActorRole::Strategist, "strategist-1", orphan)
            .is_ok()
    );
}

#[test]
fn dot_only_ids_apex_suffixes_verified_merge_guard_and_attempt_count_preservation() {
    use crate::FindingCurationPatch;
    use crate::program::{AssetProgramStore, extract_apex_domain};

    assert!(!crate::valid_id("."));
    assert!(!crate::valid_id(".."));
    assert!(!crate::valid_id("..."));
    assert!(crate::valid_id("prog-1.v2"));

    let temp = tempfile::tempdir().unwrap();
    let pstore = AssetProgramStore::new(temp.path().join("programs"));
    for bad in [".", "..", ".hidden"] {
        assert!(pstore.program_dir(bad).is_err(), "accepted '{bad}'");
    }

    assert_eq!(extract_apex_domain("portal.acme.com.au"), "acme.com.au");
    assert_eq!(extract_apex_domain("portal.other.com.au"), "other.com.au");
    assert_eq!(extract_apex_domain("api.shop.co.nz"), "shop.co.nz");
    assert_eq!(extract_apex_domain("erp.corp.com.br"), "corp.com.br");
    assert_eq!(extract_apex_domain("app1.vercel.app"), "app1.vercel.app");
    assert_eq!(extract_apex_domain("app2.vercel.app"), "app2.vercel.app");

    let store = open_default_case(&temp.path().join("case"));
    let art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "ev", b"body")
        .unwrap();
    let make_finding = |id: &str| Finding {
        id: id.into(),
        title: format!("Title {id}"),
        class: FindingClass::BrokenAccessControl,
        severity_candidate: SeverityCandidate::High,
        cwe: None,
        target: "http://127.0.0.1:8080".into(),
        summary: "summary".into(),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art.hash.clone()].into(),
        verification: VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: "http://127.0.0.1:8080/api/orders/1".into(),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("body".into()),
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
        granularity: crate::model::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
    };
    store
        .propose_finding(ActorRole::Worker, "worker-1", make_finding("f-verified"))
        .unwrap();
    store
        .propose_finding(ActorRole::Worker, "worker-1", make_finding("f-candidate"))
        .unwrap();
    store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-1".into(),
                finding_id: "f-verified".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: None,
                outcome: VerificationOutcome::Verified,
                summary: "replayed ok".into(),
                repair_hint: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 1,
            },
        )
        .unwrap();

    // Non-operator cannot downgrade/hide a Verified finding inside an unverified Candidate.
    let bad_merge = store.curate_finding(
        ActorRole::Curator,
        "curator-1",
        FindingCurationPatch {
            finding_id: "f-verified".into(),
            merged_into: Some("f-candidate".into()),
            archive_reason: Some("dup".into()),
            ..Default::default()
        },
    );
    assert!(bad_merge.is_err());

    // Merging Candidate into Verified succeeds.
    store
        .curate_finding(
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "f-candidate".into(),
                merged_into: Some("f-verified".into()),
                archive_reason: Some("dup".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["f-verified"].status,
        FindingStatus::Verified
    );

    // IntentUpserted preserves attempt_count when omitted (0).
    let mut it = Intent {
        id: "int-attempts".into(),
        title: "Check attempts".into(),
        description: "desc".into(),
        status: IntentStatus::Open,
        attempt_count: 3,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Worker, "w1", it.clone())
        .unwrap();
    it.attempt_count = 0;
    it.priority = 200;
    store
        .upsert_intent(ActorRole::Strategist, "s1", it)
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().intents["int-attempts"].attempt_count,
        3
    );

    // Operator-removed targets and Rejected assets stay in `suppressed_target_keys`.
    let t_extra = TargetSpec::WebOrigin {
        origin: "https://sub.acme.com.au".into(),
        notes: None,
    };
    let rev = store.read_arc().unwrap().revision;
    store
        .update_targets(rev, vec![t_extra.clone()], Vec::new(), "add extra")
        .unwrap();
    let rev = store.read_arc().unwrap().revision;
    store
        .update_targets(
            rev,
            Vec::new(),
            vec![t_extra.canonical_key()],
            "operator removed sub",
        )
        .unwrap();
    assert!(
        store
            .read_arc()
            .unwrap()
            .suppressed_target_keys
            .contains(&t_extra.canonical_key())
    );
}

#[test]
fn wave1_kernel_bans_program_narrowing_receipt_binding_and_ledger_guards() {
    use crate::program::{AssetProgramStore, derive_program_seed_from_case};
    use crate::{
        AssetConfidence, AssetPromotionStatus, CaseState, DenyRule, DiscoveredAsset,
        EndpointObservation, EndpointSignal, FindingCurationPatch,
    };
    let dir = tempfile::tempdir().unwrap();

    // 1. #27 & #49: Percent-encoded, double-slash, dot-segment, and matrix-param ban bypasses blocked;
    //    exclude_hosts with port rejected; DenyRule host port normalized.
    let bad_wc = TargetSpec::DomainWildcard {
        pattern: "*.acme.test".into(),
        exclude_hosts: vec!["pay.acme.test:8443".into()],
        notes: None,
    };
    assert!(bad_wc.validate().is_err());

    let store = CaseStore::new(dir.path().join("case-w1"));
    let t_https = TargetSpec::WebOrigin {
        origin: "https://app.acme.test".into(),
        notes: None,
    };
    let s0 = store
        .open_case(
            "case-w1",
            "Wave 1 kernel audit",
            vec![t_https.clone()],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let s1 = store
        .add_deny_rule(
            s0.revision,
            DenyRule {
                id: "ban-sms".into(),
                label: "/sso/sendSms".into(),
                host: Some("https://app.acme.test:8443/ignored".into()),
                path_pattern: "/sso/sendSms".into(),
                reason: "operator ban".into(),
                source: "api".into(),
                created_at_ms: 1,
                active: true,
            },
        )
        .unwrap();
    assert_eq!(
        s1.policy.deny_rules[0].host.as_deref(),
        Some("app.acme.test")
    );
    for variant in [
        "/sso/sendSms",
        "/sso/%73endSms",
        "/sso/%2573endSms",
        "/sso//sendSms",
        "/sso/./sendSms",
        "/sso/v1/../sendSms",
        "/sso/sendSms;jsessionid=xyz",
        "/sso%2fsendSms",
    ] {
        assert!(
            s1.policy.denied_by("app.acme.test", variant).is_some(),
            "variant `{variant}` must be blocked by `/sso/sendSms` ban!"
        );
    }

    // 2. #55.1: Missing trailing newline on `events.jsonl` healed cleanly on next append.
    {
        let raw = std::fs::read(store.ledger_path()).unwrap();
        assert_eq!(*raw.last().unwrap(), b'\n');
        std::fs::write(store.ledger_path(), &raw[..raw.len() - 1]).unwrap();
        crate::cache::invalidate(&store.ledger_path());
    }
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"hello")
        .unwrap();
    crate::cache::invalidate(&store.ledger_path());
    let replayed = store.read_arc().unwrap();
    assert!(replayed.artifacts.contains_key(&art.hash));

    // 3. #47.2 & #44.3: Unrelated prose words (`design`, `requires login`) do NOT wake Parked intents,
    //    and `parked_by_guard` intents stay Parked even when matching primitives arrive!
    let mut parked_auth = Intent {
        id: "int-need-auth".into(),
        title: "Need auth".into(),
        description: "Test profile".into(),
        target: Some("https://app.acme.test".into()),
        status: IntentStatus::Parked,
        required_capabilities: ["auth_session".to_string()].into(),
        ..Intent::default()
    };
    let mut guard_parked = Intent {
        id: "int-guard-parked".into(),
        title: "Guard parked".into(),
        description: "StallGuard".into(),
        target: Some("https://app.acme.test".into()),
        status: IntentStatus::Parked,
        parked_by_guard: true,
        required_capabilities: ["auth_session".to_string()].into(),
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Strategist, "s1", parked_auth.clone())
        .unwrap();
    store
        .upsert_intent(ActorRole::Strategist, "s1", guard_parked.clone())
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-xss".into(),
                kind: "reflected_xss".into(),
                target: "https://app.acme.test".into(),
                summary: "Reflected XSS in design page requires login".into(),
                conditions: Vec::new(),
                artifact_hashes: [art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: false,
                recorded_at_revision: 0,
                ..Primitive::default()
            },
        )
        .unwrap();
    let st = store.read_arc().unwrap();
    assert_eq!(st.intents["int-need-auth"].status, IntentStatus::Parked);
    assert!(!crate::capability_matches(
        "ui_design_leak",
        "request_signer"
    ));
    assert!(!crate::capability_matches(
        "forced_redirect_resource",
        "code_execution"
    ));

    // Sibling http://app.acme.test (`#55.6`) DOES match `https://app.acme.test` for `auth_session`,
    // while `parked_by_guard` stays Parked!
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-real-auth".into(),
                kind: "auth_session".into(),
                target: "http://app.acme.test".into(),
                summary: "Valid session token".into(),
                conditions: Vec::new(),
                artifact_hashes: [art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..Primitive::default()
            },
        )
        .unwrap();
    let st = store.read_arc().unwrap();
    assert_eq!(st.intents["int-need-auth"].status, IntentStatus::Open);
    assert_eq!(st.intents["int-guard-parked"].status, IntentStatus::Parked);
    let _ = (&mut parked_auth, &mut guard_parked);

    // 4. #47.1 & #47.3: OperatorHint note protected from Worker overwrite; stale `verification_hash` ignored.
    store
        .append_latest(
            ActorRole::Operator,
            "operator",
            Event::CognitionNoteRecorded {
                note: CognitionNote {
                    id: "hint-op-1".into(),
                    kind: NoteKind::OperatorHint,
                    target: None,
                    content: "Focus on orders".into(),
                    calibrated_confirmed: None,
                    artifact_hashes: BTreeSet::new(),
                    recorded_at_revision: 0,
                },
            },
        )
        .unwrap();
    assert!(
        store
            .append_latest(
                ActorRole::Worker,
                "worker-1",
                Event::CognitionNoteRecorded {
                    note: CognitionNote {
                        id: "hint-op-1".into(),
                        kind: NoteKind::Learning,
                        target: None,
                        content: "Hijacked!".into(),
                        calibrated_confirmed: None,
                        artifact_hashes: BTreeSet::new(),
                        recorded_at_revision: 0,
                    },
                },
            )
            .is_err()
    );

    let spec_s1 = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://app.acme.test/api/orders/1".into(),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("secret_1".into()),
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
    let s1_hash = spec_s1.canonical_hash();
    let mut spec_s2 = spec_s1.clone();
    if let VerificationSpec::HttpReplay {
        ref mut expect_body_contains,
        ..
    } = spec_s2
    {
        *expect_body_contains = Some("mutated_unverified_2".into());
    }
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-race-spec".into(),
                title: "IDOR".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: "https://app.acme.test".into(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: spec_s1,
                verifications: Vec::new(),
                signoff: None,
                proposed_at_revision: 0,
                granularity: crate::model::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();
    store
        .curate_finding(
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "f-race-spec".into(),
                verification: Some(spec_s2.clone()),
                title: None,
                class: None,
                severity_candidate: None,
                cwe: None,
                target: None,
                summary: None,
                impact: None,
                remediation: None,
                add_artifact_hashes: BTreeSet::new(),
                add_primitive_ids: BTreeSet::new(),
                archive_reason: None,
                merged_into: None,
                granularity: None,
                root_cause_key: None,
                appends_to: None,
            },
        )
        .unwrap();
    // Stale receipt for S1 arrives after Curator changed spec to S2 -> must NOT promote to Verified!
    store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-stale".into(),
                finding_id: "f-race-spec".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(s1_hash),
                outcome: VerificationOutcome::Verified,
                summary: "replayed S1".into(),
                repair_hint: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 2,
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["f-race-spec"].status,
        FindingStatus::Candidate
    );

    // 5. #55.4: Denied observation does not clobber existing 200 Allowed or hide single-role gap.
    store
        .append_latest(
            ActorRole::Runtime,
            "runtime",
            Event::EndpointsObserved {
                source: "test".into(),
                observations: vec![
                    EndpointObservation {
                        origin: "https://app.acme.test".into(),
                        method: "GET".into(),
                        path: "/api/v1/account".into(),
                        path_template: "/api/v1/account".into(),
                        operation: EndpointObservation::default_operation(),
                        vector: String::new(),
                        role: "user_a".into(),
                        status: Some(200),
                        signal: EndpointSignal::Allowed,
                        content_type: Some("application/json".into()),
                        on_wire: true,
                        body_len: 120,
                        actor: ActorRole::Worker,
                        execution_id: None,
                        artifact_hash: None,
                        intent_id: None,
                        observed_at_ms: 10,
                        req_header_names: BTreeSet::new(),
                        req_body_keys: BTreeSet::new(),
                        response_envelope_deny_hint: false,
                    },
                    EndpointObservation {
                        origin: "https://app.acme.test".into(),
                        method: "GET".into(),
                        path: "/api/v1/account".into(),
                        path_template: "/api/v1/account".into(),
                        operation: EndpointObservation::default_operation(),
                        vector: String::new(),
                        role: "user_a".into(),
                        status: None,
                        signal: EndpointSignal::Denied,
                        content_type: None,
                        on_wire: false,
                        body_len: 0,
                        actor: ActorRole::Worker,
                        execution_id: None,
                        artifact_hash: None,
                        intent_id: None,
                        observed_at_ms: 11,
                        req_header_names: BTreeSet::new(),
                        req_body_keys: BTreeSet::new(),
                        response_envelope_deny_hint: false,
                    },
                    EndpointObservation {
                        origin: "https://app.acme.test".into(),
                        method: "GET".into(),
                        path: "/api/v1/account".into(),
                        path_template: "/api/v1/account".into(),
                        operation: EndpointObservation::default_operation(),
                        vector: String::new(),
                        role: "user_b".into(),
                        status: None,
                        signal: EndpointSignal::Denied,
                        content_type: None,
                        on_wire: false,
                        body_len: 0,
                        actor: ActorRole::Worker,
                        execution_id: None,
                        artifact_hash: None,
                        intent_id: None,
                        observed_at_ms: 12,
                        req_header_names: BTreeSet::new(),
                        req_body_keys: BTreeSet::new(),
                        response_envelope_deny_hint: false,
                    },
                ],
            },
        )
        .unwrap();
    let st = store.read_arc().unwrap();
    let acct = &st.endpoints["https://app.acme.test/api/v1/account"];
    assert!(acct.probed());
    assert_eq!(acct.methods["GET"].last_status, Some(200));
    assert_eq!(
        acct.methods["GET"].vectors[""].roles["user_a"].status,
        Some(200)
    );
    assert_eq!(
        acct.single_role_vectors(),
        vec![("GET".into(), "".into(), "user_a".into())]
    );

    // 6. #26, #3, #52.4: Program narrowing survives `sync_from_case`, `create_new` rejects duplicates,
    //    and distinct CLI Organizations derive distinct program IDs!
    let prog_store = AssetProgramStore::new(dir.path().join("programs"));
    let t_beta = TargetSpec::WebOrigin {
        origin: "https://beta.acme.test".into(),
        notes: None,
    };
    prog_store
        .create_new(
            "acme-prog",
            "Acme",
            "",
            vec![t_https.clone(), t_beta.clone()],
            None,
            None,
            None,
        )
        .unwrap();
    assert!(
        prog_store
            .create_new(
                "acme-prog",
                "Other",
                "",
                vec![t_https.clone()],
                None,
                None,
                None,
            )
            .is_err()
    );
    prog_store
        .update_targets("acme-prog", Vec::new(), vec![t_beta.canonical_key()])
        .unwrap();
    store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-1",
            DiscoveredAsset {
                id: "asset-3p".into(),
                source_target_key: t_https.canonical_key(),
                target: TargetSpec::WebOrigin {
                    origin: "https://thirdparty.acme.test".into(),
                    notes: None,
                },
                source: "ct".into(),
                confidence: AssetConfidence::Medium,
                attribution_evidence: "seen".into(),
                artifact_hashes: BTreeSet::new(),
                status: AssetPromotionStatus::Pending,
                discovered_by: String::new(),
                discovered_at_revision: 0,
                decision_reason: None,
            },
        )
        .unwrap();
    store
        .update_targets_latest(vec![t_beta.clone()], Vec::new(), "add beta locally")
        .unwrap();
    prog_store
        .sync_from_case("acme-prog", &store.read_arc().unwrap())
        .unwrap();
    let after_sync = prog_store.load("acme-prog").unwrap();
    assert!(
        !after_sync.targets.contains_key(&t_beta.canonical_key()),
        "removed program target must NOT be resurrected by child sync!"
    );
    prog_store
        .decide_discovered_asset("acme-prog", "asset-3p", false, "out of scope")
        .unwrap();
    let after_resync = prog_store
        .sync_from_case("acme-prog", &store.read_arc().unwrap())
        .unwrap();
    assert_eq!(
        after_resync.discovered_assets["asset-3p"].status,
        AssetPromotionStatus::Rejected
    );

    let mut c1 = CaseState::default();
    c1.targets.insert(
        "org:org-1".into(),
        TargetSpec::Organization {
            id: "org-1".into(),
            name: "Alpha Corp".into(),
            aliases: Vec::new(),
            icp_or_asn: None,
            notes: None,
        },
    );
    let mut c2 = CaseState::default();
    c2.targets.insert(
        "org:org-1".into(),
        TargetSpec::Organization {
            id: "org-1".into(),
            name: "Beta Holdings".into(),
            aliases: Vec::new(),
            icp_or_asn: None,
            notes: None,
        },
    );
    assert_ne!(
        derive_program_seed_from_case(&c1).0,
        derive_program_seed_from_case(&c2).0
    );
}

#[test]
fn wave1_round2_replay_compat_wildcard_wakeup_ban_variants_and_program_stickiness() {
    let temp = tempfile::tempdir().unwrap();

    // 1. #57: Historical ledger replay compatibility for pre-`f248dfe` (`7230ae3`) entries:
    //    - Case A: `DenyRule.host = "uat.acme.com:8443"`
    //    - Case B: `DomainWildcard.exclude_hosts = ["pay.acme.com:8443"]`
    //    - Case C: `HostPort.host = "[::1]"` + legacy `[STALLGUARD]` Parked intent
    let write_legacy_ledger = |dir: &std::path::Path, events: Vec<(ActorRole, &str, Event)>| {
        std::fs::create_dir_all(dir).unwrap();
        let mut prev_hash = LedgerEntry::GENESIS_PREV_HASH.to_string();
        let mut lines = String::new();
        for (idx, (actor, actor_id, event)) in events.into_iter().enumerate() {
            let rev = (idx + 1) as u64;
            let ts = 1_700_000_000_000 + rev * 1000;
            let hash =
                LedgerEntry::compute_hash(rev, ts, &prev_hash, actor, actor_id, &event).unwrap();
            let entry = LedgerEntry {
                revision: rev,
                timestamp_ms: ts,
                prev_hash: prev_hash.clone(),
                hash: hash.clone(),
                actor,
                actor_id: actor_id.to_string(),
                event,
            };
            prev_hash = hash;
            lines.push_str(&serde_json::to_string(&entry).unwrap());
            lines.push('\n');
        }
        std::fs::write(dir.join("events.jsonl"), lines).unwrap();
    };

    let mut legacy_pol = BoundaryPolicy::default();
    legacy_pol.deny_rules.push(DenyRule {
        id: "ban-port-host".into(),
        label: "uat.acme.com:8443/sso/sendSms".into(),
        host: Some("uat.acme.com:8443".into()),
        path_pattern: "/sso/sendSms".into(),
        reason: "legacy ban with port".into(),
        source: "api".into(),
        created_at_ms: 1_700_000_000_000,
        active: true,
    });
    write_legacy_ledger(
        &temp.path().join("case-compat-a"),
        vec![
            (
                ActorRole::Operator,
                "op",
                Event::CaseOpened {
                    case_id: "compat-a".into(),
                    objective: "legacy host:port ban".into(),
                    targets: vec![TargetSpec::WebOrigin {
                        origin: "https://uat.acme.com:8443".into(),
                        notes: None,
                    }],
                    policy: BoundaryPolicy::default(),
                    program_id: None,
                    program_name: None,
                    focus_targets: Vec::new(),
                },
            ),
            (
                ActorRole::Operator,
                "op",
                Event::PolicyUpdated {
                    policy: legacy_pol,
                    reason: "add legacy ban".into(),
                },
            ),
        ],
    );
    write_legacy_ledger(
        &temp.path().join("case-compat-b"),
        vec![(
            ActorRole::Operator,
            "op",
            Event::CaseOpened {
                case_id: "compat-b".into(),
                objective: "legacy exclude_hosts with port".into(),
                targets: vec![TargetSpec::DomainWildcard {
                    pattern: "*.acme.com".into(),
                    exclude_hosts: vec!["pay.acme.com:8443".into()],
                    notes: None,
                }],
                policy: BoundaryPolicy::default(),
                program_id: None,
                program_name: None,
                focus_targets: Vec::new(),
            },
        )],
    );
    // Write `case-compat-c` with an authentic pre-upgrade `IntentUpserted` line lacking `"parked_by_guard"` (#74.2).
    {
        let c_dir = temp.path().join("case-compat-c");
        std::fs::create_dir_all(&c_dir).unwrap();
        let mut prev_hash = LedgerEntry::GENESIS_PREV_HASH.to_string();
        let ev1 = Event::CaseOpened {
            case_id: "compat-c".into(),
            objective: "legacy bracketed IPv6 HostPort".into(),
            targets: vec![TargetSpec::HostPort {
                host: "[::1]".into(),
                port: Some(8080),
                protocol: None,
            }],
            policy: BoundaryPolicy::default(),
            program_id: None,
            program_name: None,
            focus_targets: Vec::new(),
        };
        let ts1 = 1_700_000_001_000u64;
        let h1 =
            LedgerEntry::compute_hash(1, ts1, &prev_hash, ActorRole::Operator, "op", &ev1).unwrap();
        let line1 = serde_json::to_string(&LedgerEntry {
            revision: 1,
            timestamp_ms: ts1,
            prev_hash: prev_hash.clone(),
            hash: h1.clone(),
            actor: ActorRole::Operator,
            actor_id: "op".into(),
            event: ev1,
        })
        .unwrap();
        prev_hash = h1;

        let ev2 = Event::IntentUpserted {
            intent: Intent {
                id: "int-legacy-stall".into(),
                title: "legacy stall parked".into(),
                description: "legacy stall description".into(),
                status: IntentStatus::Parked,
                outcome_summary: Some("[STALLGUARD] parked after 3 zero-yield attempts".into()),
                ..Intent::default()
            },
        };
        let mut ev2_val = serde_json::to_value(&ev2).unwrap();
        if let Some(obj) = ev2_val.get_mut("intent").and_then(|v| v.as_object_mut()) {
            obj.remove("parked_by_guard");
        }
        let ts2 = 1_700_000_002_000u64;
        let payload2 = serde_json::to_vec(&(
            2u64,
            ts2,
            prev_hash.as_str(),
            ActorRole::Strategist,
            "strat",
            &ev2_val,
        ))
        .unwrap();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-ledger-entry\0");
        hasher.update(&payload2);
        let h2 = hasher.finalize().to_hex().to_string();
        let line2 = serde_json::to_string(&serde_json::json!({
            "revision": 2,
            "timestamp_ms": ts2,
            "prev_hash": prev_hash,
            "hash": h2,
            "actor": ActorRole::Strategist,
            "actor_id": "strat",
            "event": ev2_val,
        }))
        .unwrap();
        std::fs::write(c_dir.join("events.jsonl"), format!("{line1}\n{line2}\n")).unwrap();
    }

    let store_a = CaseStore::new(temp.path().join("case-compat-a"));
    let state_a = store_a.read_arc().unwrap();
    assert!(
        state_a
            .policy
            .denied_by("uat.acme.com", "/sso/sendSms")
            .is_some(),
        "normalized legacy host:port ban must actively block uat.acme.com/sso/sendSms"
    );

    let store_b = CaseStore::new(temp.path().join("case-compat-b"));
    let state_b = store_b.read_arc().unwrap();
    assert!(
        state_b
            .targets
            .values()
            .any(|t: &TargetSpec| t.excludes_host("pay.acme.com")),
        "normalized legacy exclude_hosts must exclude pay.acme.com"
    );

    let store_c = CaseStore::new(temp.path().join("case-compat-c"));
    let state_c = store_c.read_arc().unwrap();
    assert!(state_c.targets.contains_key("::1:8080"));
    assert!(
        state_c.intents["int-legacy-stall"].parked_by_guard,
        "legacy [STALLGUARD] Parked intent must migrate parked_by_guard=true on replay"
    );

    // 2. #69.5: `%00` NUL suffix, IIS `%u0073` Unicode escape, and rule-side `%73` encoding!
    let mut enc_pol = BoundaryPolicy::default();
    enc_pol.deny_rules.push(DenyRule {
        id: "ban-enc".into(),
        label: "/sso/%73endSms".into(),
        host: None,
        path_pattern: "/sso/%73endSms".into(),
        reason: "encoded rule".into(),
        source: "api".into(),
        created_at_ms: 1,
        active: true,
    });
    assert!(enc_pol.denied_by("uat.acme.com", "/sso/sendSms").is_some());
    assert!(
        enc_pol
            .denied_by("uat.acme.com", "/sso/sendSms%00")
            .is_some()
    );
    assert!(
        enc_pol
            .denied_by("uat.acme.com", "/sso/%u0073endSms")
            .is_some()
    );

    // 3. #58: Wildcard + WebOrigin Scope: Primitive with target `*.acme.test` wakes Parked intent on `https://app.acme.test`!
    let wc_store = CaseStore::new(temp.path().join("case-wc-wake"));
    wc_store
        .open_case(
            "wc-wake",
            "wildcard auth wakeup",
            vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.acme.test".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://app.acme.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let rev = wc_store.read_arc().unwrap().revision;
    let st = wc_store
        .append_event(
            rev,
            ActorRole::Strategist,
            "strat-1",
            Event::IntentUpserted {
                intent: Intent {
                    id: "int-auth-orders".into(),
                    title: "Probe /api/orders IDOR".into(),
                    description: "Probe authenticated orders endpoint".into(),
                    target: Some("https://app.acme.test".into()),
                    status: IntentStatus::Parked,
                    required_capabilities: ["auth_session".to_string()].into(),
                    ..Intent::default()
                },
            },
        )
        .unwrap();
    assert_eq!(st.intents["int-auth-orders"].status, IntentStatus::Parked);
    let auth_art = wc_store
        .store_artifact(
            ActorRole::Operator,
            "operator",
            "application/json",
            "auth-vault",
            b"[{\"role\":\"user_a\"}]",
        )
        .unwrap();
    let st = wc_store
        .append_event(
            wc_store.read_arc().unwrap().revision,
            ActorRole::Operator,
            "operator",
            Event::PrimitiveRecorded {
                primitive: Primitive {
                    id: "prim-auth-user-a".into(),
                    kind: "auth_session".into(),
                    target: "*.acme.test".into(),
                    summary: "Saved user_a session".into(),
                    conditions: Vec::new(),
                    reusable_tool_id: None,
                    verified: true,
                    recorded_at_revision: 0,
                    artifact_hashes: [auth_art.hash].into(),
                    ..Primitive::default()
                },
            },
        )
        .unwrap();
    assert_eq!(
        st.intents["int-auth-orders"].status,
        IntentStatus::Open,
        "wildcard primitive must wake concrete web_origin intent"
    );
    assert!(st.is_intent_dag_ready(&st.intents["int-auth-orders"]));
    assert_eq!(
        st.next_claimable_intents("worker-1", unix_millis(), 5)
            .len(),
        1
    );

    // 4. #41.2: Non-HTTP shell command pattern rejected on live write!
    let mut bad_pol = BoundaryPolicy::default();
    bad_pol
        .approved_patterns
        .insert("shell_exec: rm -rf *".into());
    assert!(bad_pol.validate().is_err());

    // 5. #70.4 & #72: Failed create_new leaves no `.lock` dir; AWS regional S3 apex distinct; Mind Palace tombstone preserved!
    let pstore = AssetProgramStore::new(temp.path().join("programs"));
    assert!(
        pstore
            .create_new("bad-prog", "Bad", "", Vec::new(), None, None, None)
            .is_err()
    );
    assert!(
        !temp.path().join("programs").join("bad-prog").exists(),
        "failed create_new must not leave an empty .lock directory"
    );
    assert_ne!(
        crate::program::extract_apex_domain("bucket-a.s3.us-west-2.amazonaws.com"),
        crate::program::extract_apex_domain("bucket-b.s3.us-west-2.amazonaws.com")
    );

    let palace = MindPalaceStore::new(temp.path().join("palace"));
    palace
        .publish(
            MindPalaceKind::EpisodicCard,
            EpisodicCard {
                id: "card-revoked-1".into(),
                title: "Test Card".into(),
                class: FindingClass::BrokenAccessControl,
                mechanism: "Tenant header unchecked".into(),
                invariant_pattern: "Enforce tenant ownership".into(),
                signals: Vec::new(),
                verification_hint: "Compare user A vs B".into(),
                tags: BTreeSet::new(),
                source_case_id: "manual".into(),
                published_at_ms: 1,
            },
            None,
            BTreeSet::new(),
            30,
        )
        .unwrap();
    palace.revoke("card-revoked-1").unwrap();
    palace
        .publish(
            MindPalaceKind::EpisodicCard,
            EpisodicCard {
                id: "card-other-2".into(),
                title: "Second Card".into(),
                class: FindingClass::Injection,
                mechanism: "Boolean SQLi".into(),
                invariant_pattern: "Bind parameters".into(),
                signals: Vec::new(),
                verification_hint: "1=1 vs 1=2".into(),
                tags: BTreeSet::new(),
                source_case_id: "manual".into(),
                published_at_ms: 2,
            },
            None,
            BTreeSet::new(),
            30,
        )
        .unwrap();
    assert!(
        palace
            .publish(
                MindPalaceKind::EpisodicCard,
                EpisodicCard {
                    id: "card-revoked-1".into(),
                    title: "Resurrected".into(),
                    class: FindingClass::BrokenAccessControl,
                    mechanism: "Resurrect attempt".into(),
                    invariant_pattern: "Inv".into(),
                    signals: Vec::new(),
                    verification_hint: "Hint".into(),
                    tags: BTreeSet::new(),
                    source_case_id: "manual".into(),
                    published_at_ms: 3,
                },
                None,
                BTreeSet::new(),
                30,
            )
            .is_err(),
        "revoked tombstone must survive subsequent publishes of other cards"
    );
}

#[test]
fn wave1_round3_live_replay_equivalence_mind_palace_cap_and_program_bak() {
    let temp = tempfile::tempdir().unwrap();

    // 1. #74.1 & #74.2: Live `apply` and `apply_replay` fold identically for active foreign leases
    //    and explicit `parked_by_guard = false` with `[STALLGUARD]` text!
    let store = CaseStore::new(temp.path().join("case-live-eq"));
    store
        .open_case(
            "live-eq",
            "verify live vs replay equivalence",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://app.acme.test".into(),
                    notes: None,
                },
                TargetSpec::HostPort {
                    host: "::1".into(),
                    port: Some(8080),
                    protocol: None,
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Strategist,
            "strat-1",
            Event::IntentUpserted {
                intent: Intent {
                    id: "int-inflight".into(),
                    title: "Probe /api/orders".into(),
                    description: "desc".into(),
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            },
        )
        .unwrap();
    let future_lease = unix_millis() + 300_000;
    store
        .append_latest(
            ActorRole::Worker,
            "worker-alpha",
            Event::IntentClaimed {
                intent_id: "int-inflight".into(),
                worker_id: "worker-alpha".into(),
                lease_expires_at_ms: future_lease,
            },
        )
        .unwrap();
    // Strategist reprioritizes with default `status = Open` while `worker-alpha` holds an active lease.
    store
        .append_latest(
            ActorRole::Strategist,
            "strat-1",
            Event::IntentUpserted {
                intent: Intent {
                    id: "int-inflight".into(),
                    title: "Probe /api/orders (reprioritized)".into(),
                    description: "desc".into(),
                    priority: 95,
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            },
        )
        .unwrap();
    // Worker writes an explicit `parked_by_guard: false` intent copying `[STALLGUARD]` in summary.
    let live_state = store
        .append_latest(
            ActorRole::Worker,
            "worker-alpha",
            Event::IntentUpserted {
                intent: Intent {
                    id: "int-not-guard".into(),
                    title: "Auth gated".into(),
                    description: "desc".into(),
                    status: IntentStatus::Parked,
                    parked_by_guard: false,
                    outcome_summary: Some("[STALLGUARD] copied marker by model".into()),
                    ..Intent::default()
                },
            },
        )
        .unwrap();
    assert_eq!(
        live_state.intents["int-inflight"].status,
        IntentStatus::Claimed
    );
    assert_eq!(
        live_state.intents["int-inflight"].claimed_by.as_deref(),
        Some("worker-alpha")
    );
    assert!(!live_state.intents["int-not-guard"].parked_by_guard);

    // Force a fresh replay into a brand-new directory copy so cache doesn't short-circuit!
    let copy_dir = temp.path().join("case-live-eq-replayed");
    std::fs::create_dir_all(&copy_dir).unwrap();
    std::fs::copy(
        temp.path().join("case-live-eq").join("events.jsonl"),
        copy_dir.join("events.jsonl"),
    )
    .unwrap();
    let replayed = CaseStore::new(&copy_dir).read_arc().unwrap();
    assert_eq!(
        *replayed, *live_state,
        "full replay must produce state 100% identical to live folding"
    );

    // #74.3: Bracketed IPv6 `remove_keys: ["[::1]:8080"]` removes normalized `::1:8080`.
    let after_rm = store
        .append_latest(
            ActorRole::Operator,
            "op",
            Event::TargetsUpdated {
                add: Vec::new(),
                remove_keys: vec!["[::1]:8080".into()],
                reason: "remove legacy bracketed ipv6".into(),
            },
        )
        .unwrap();
    assert!(!after_rm.targets.contains_key("::1:8080"));

    // 2. #75: Mind Palace 1024 active + revoke 1 + publish 1 + publish 1 more never bricks index!
    let palace = MindPalaceStore::new(temp.path().join("palace-cap"));
    for i in 0..1024usize {
        palace
            .publish(
                MindPalaceKind::EpisodicCard,
                EpisodicCard {
                    id: format!("cap-{i:05}"),
                    title: format!("Card {i}"),
                    class: FindingClass::BrokenAccessControl,
                    mechanism: "Tenant check missing".into(),
                    invariant_pattern: "Bind tenant".into(),
                    signals: Vec::new(),
                    verification_hint: "Compare A vs B".into(),
                    tags: BTreeSet::new(),
                    source_case_id: "manual".into(),
                    published_at_ms: i as u64 + 1,
                },
                None,
                BTreeSet::new(),
                30,
            )
            .unwrap();
    }
    assert!(
        palace
            .publish(
                MindPalaceKind::EpisodicCard,
                EpisodicCard {
                    id: "cap-overflow".into(),
                    title: "Overflow".into(),
                    class: FindingClass::Injection,
                    mechanism: "m".into(),
                    invariant_pattern: "i".into(),
                    signals: Vec::new(),
                    verification_hint: "h".into(),
                    tags: BTreeSet::new(),
                    source_case_id: "manual".into(),
                    published_at_ms: 2000,
                },
                None,
                BTreeSet::new(),
                30,
            )
            .is_err()
    );
    palace.revoke("cap-00000").unwrap();
    // Publishing 1024th active card must evict the oldest tombstone so total stays <= 1024!
    palace
        .publish(
            MindPalaceKind::EpisodicCard,
            EpisodicCard {
                id: "cap-01024".into(),
                title: "Replacement Active".into(),
                class: FindingClass::Injection,
                mechanism: "m".into(),
                invariant_pattern: "i".into(),
                signals: Vec::new(),
                verification_hint: "h".into(),
                tags: BTreeSet::new(),
                source_case_id: "manual".into(),
                published_at_ms: 2001,
            },
            None,
            BTreeSet::new(),
            30,
        )
        .unwrap();
    let search_res = palace
        .search_for_case("any-case", &MindPalaceSearchQuery::default())
        .unwrap();
    assert!(!search_res.hits.is_empty());
    assert!(palace.prune().is_ok());

    // 3. #74.3: Corrupt `program.json` creates at most ONE `.corrupt.bak`, and non-existent ops leave zero `.lock`!
    let pstore = AssetProgramStore::new(temp.path().join("progs"));
    let broken_dir = temp.path().join("progs").join("broken-prog");
    std::fs::create_dir_all(&broken_dir).unwrap();
    std::fs::write(broken_dir.join("program.json"), b"{not valid json").unwrap();
    let _ = pstore.list().unwrap();
    let _ = pstore.list().unwrap();
    let baks: Vec<_> = std::fs::read_dir(&broken_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".corrupt"))
        .collect();
    assert_eq!(baks.len(), 1);
    assert!(
        pstore
            .write_shared_file("ghost-prog", "RECON_STATE.md", "hi")
            .is_err()
    );
    assert!(!temp.path().join("progs").join("ghost-prog").exists());
}

#[test]
fn issue_85_method_aware_endpoint_coverage_survives_get_404_and_template_normalization() {
    // 1. Frontend template placeholders unify onto the same `{id}` path template as concrete UUIDs.
    assert_eq!(
        endpoint_path_template("/v1/projects/:projectId"),
        "/v1/projects/{id}"
    );
    assert_eq!(
        endpoint_path_template("/v1/projects/{projectId}"),
        "/v1/projects/{id}"
    );
    assert_eq!(
        endpoint_path_template("/v1/projects/${id}"),
        "/v1/projects/{id}"
    );
    assert_eq!(
        endpoint_path_template("/v1/projects/3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2"),
        "/v1/projects/{id}"
    );

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-85-methods",
            "method coverage test",
            vec![TargetSpec::WebOrigin {
                origin: "http://127.0.0.1:3333".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    // 2. Discovered concrete write methods (`DELETE`, `PATCH`) must NOT count as probed or increment request_count.
    let make_discovered = |method: &str, path: &str| EndpointObservation {
        method: method.into(),
        origin: "http://127.0.0.1:3333".into(),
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
        intent_id: Some("int-seed".into()),
        on_wire: false,
        observed_at_ms: 100,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
    };
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                source: "discovered".into(),
                observations: vec![
                    make_discovered("DELETE", "/v1/projects/{id}"),
                    make_discovered("PATCH", "/v1/projects/:projectId"),
                ],
            },
        )
        .unwrap();

    let key = "http://127.0.0.1:3333/v1/projects/{id}";
    let st = store.read_arc().unwrap();
    let node = &st.endpoints[key];
    assert!(!node.probed(), "discovered concrete methods are not probed");
    assert!(node.unprobed());
    assert_eq!(node.methods["DELETE"].request_count, 0);
    assert_eq!(node.unprobed_methods(), vec!["DELETE", "PATCH"]);

    // 3. Probing `GET /v1/projects/<uuid>` -> 404 marks `GET` probed, but NEVER hides unprobed `DELETE`/`PATCH`.
    let get_404 = EndpointObservation {
        method: "GET".into(),
        origin: "http://127.0.0.1:3333".into(),
        path: "/v1/projects/3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2".into(),
        path_template: endpoint_path_template("/v1/projects/3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2"),
        operation: EndpointObservation::default_operation(),
        role: "user_a".into(),
        vector: String::new(),
        status: Some(404),
        signal: EndpointSignal::NotFound,
        content_type: Some("application/json".into()),
        body_len: 23,
        actor: ActorRole::Worker,
        execution_id: Some("exec-get-404".into()),
        artifact_hash: None,
        intent_id: Some("int-idor".into()),
        on_wire: true,
        observed_at_ms: 200,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
    };
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![get_404],
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    let node = &st.endpoints[key];
    assert!(node.probed());
    assert!(node.method_probed("GET"));
    assert!(!node.method_probed("DELETE"));
    assert!(!node.method_probed("PATCH"));
    assert_eq!(node.unprobed_methods(), vec!["DELETE", "PATCH"]);

    let brief = st.endpoint_coverage_brief(None);
    assert!(
        brief.contains("Unprobed discovered methods") && brief.contains("DELETE /v1/projects/{id}"),
        "brief must expose unprobed DELETE after GET 404: {brief}"
    );
    let view = st.endpoint_coverage_view(&EndpointCoverageFilter {
        unprobed_methods_only: true,
        ..EndpointCoverageFilter::default()
    });
    assert_eq!(view.unprobed_methods, 1);
    assert_eq!(view.endpoints.len(), 1);

    // 4. Executing real `DELETE` clears `DELETE` from `unprobed_methods()`, and a later duplicate
    //    `Discovered` observation must never clobber the real 200 outcome.
    let del_200 = EndpointObservation {
        method: "DELETE".into(),
        origin: "http://127.0.0.1:3333".into(),
        path: "/v1/projects/3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2".into(),
        path_template: "/v1/projects/{id}".into(),
        operation: EndpointObservation::default_operation(),
        role: "user_b".into(),
        vector: String::new(),
        status: Some(200),
        signal: EndpointSignal::Allowed,
        content_type: Some("application/json".into()),
        body_len: 12,
        actor: ActorRole::Worker,
        execution_id: Some("exec-del-200".into()),
        artifact_hash: None,
        intent_id: Some("int-idor".into()),
        on_wire: true,
        observed_at_ms: 300,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
    };
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![del_200],
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Worker,
            "worker-2",
            Event::EndpointsObserved {
                source: "discovered".into(),
                observations: vec![make_discovered("DELETE", "/v1/projects/{id}")],
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    let node = &st.endpoints[key];
    assert!(node.method_probed("DELETE"));
    assert_eq!(node.methods["DELETE"].request_count, 1);
    assert_eq!(node.methods["DELETE"].last_status, Some(200));
    assert_eq!(node.unprobed_methods(), vec!["PATCH"]);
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
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 10,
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
                    artifact_hashes: [ver_art.hash.clone()].into(),
                    verified_at_ms: 11,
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
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 12,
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
fn issue_87_object_id_slot_shape_and_cross_origin_coverage_aggregation() {
    use crate::model::{
        EndpointCoverageNode, EndpointObservation, EndpointSignal, ResolvedObjectIdSlot,
        endpoint_path_template, resolve_url_object_id_slot, rewrite_url_object_id,
        sentinel_matches_id_shape, synthesize_sentinel_for_id,
    };
    use crate::projection::EndpointCoverageFilter;

    // 1. Slot resolution across path index, negative index, template, and query parameter.
    let u = "https://api.acme.test/v1/orgs/37ca6f98-90b9-47d9-86c4-4a49c3da1c32/members?projectId=65f1a2b3c4d5e6f708192a3b&limit=10";
    let (s_path, orig_uuid) = resolve_url_object_id_slot(u, "path:2").unwrap();
    assert_eq!(s_path, ResolvedObjectIdSlot::PathSegment(2));
    assert_eq!(orig_uuid, "37ca6f98-90b9-47d9-86c4-4a49c3da1c32");

    let (s_tpl, _) = resolve_url_object_id_slot(u, "/v1/orgs/{id}/members").unwrap();
    assert_eq!(s_tpl, ResolvedObjectIdSlot::PathSegment(2));

    let (s_query, orig_oid) = resolve_url_object_id_slot(u, "query:projectId").unwrap();
    assert_eq!(
        s_query,
        ResolvedObjectIdSlot::QueryParam("projectId".into())
    );
    assert_eq!(orig_oid, "65f1a2b3c4d5e6f708192a3b");

    // 2. Strict shape matching + per-run random sentinel synthesis across UUID, INT4, 24-hex ObjectId, ULID, and prefixed IDs.
    let entropy = [
        0x5a, 0x19, 0xc3, 0x77, 0x42, 0x8e, 0x11, 0xd0, 0x3b, 0x9f, 0x64, 0x2c, 0xe8, 0x05, 0x71,
        0xae,
    ];
    for sample in [
        "37ca6f98-90b9-47d9-86c4-4a49c3da1c32",
        "42",
        "65f1a2b3c4d5e6f708192a3b",
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "org_37ca6f9890b947d986c44a49",
    ] {
        let syn = synthesize_sentinel_for_id(sample, &entropy);
        assert_ne!(syn, sample);
        assert!(
            sentinel_matches_id_shape(sample, &syn),
            "synthesized sentinel '{syn}' must match shape of '{sample}'"
        );
    }
    assert!(
        !sentinel_matches_id_shape("37ca6f98-90b9-47d9-86c4-4a49c3da1c32", "not-a-uuid"),
        "malformed sentinel must be rejected so type validators cannot cause false Verified"
    );
    assert!(
        !sentinel_matches_id_shape("42", "99999999999999"),
        "INT4 original must reject overflowing BIGINT sentinel"
    );
    let rewritten_q = rewrite_url_object_id(u, &s_query, "65f1a2b3c4d5e6f708192a99").unwrap();
    assert!(rewritten_q.contains("projectId=65f1a2b3c4d5e6f708192a99"));
    assert!(rewritten_q.contains("limit=10"));

    // 3. Cross-origin EndpointCoverageView & brief aggregation (#87 Acceptance Test 4).
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path());
    let fe = "http://127.0.0.1:18080";
    let api = "http://127.0.0.1:3333";
    store
        .open_case(
            "case-87-cov",
            "cross-origin coverage dedup test",
            vec![
                TargetSpec::WebOrigin {
                    origin: fe.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: api.into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();

    let mk_obs = |orig: &str,
                  method: &str,
                  path: &str,
                  status: Option<u16>,
                  sig: EndpointSignal,
                  on_wire: bool| {
        EndpointObservation {
            method: method.into(),
            origin: orig.into(),
            path: path.into(),
            path_template: endpoint_path_template(path),
            operation: EndpointObservation::default_operation(),
            role: if on_wire {
                "user_a".into()
            } else {
                "none".into()
            },
            vector: String::new(),
            status,
            signal: sig,
            content_type: None,
            body_len: 0,
            actor: ActorRole::Worker,
            execution_id: None,
            artifact_hash: None,
            intent_id: None,
            on_wire,
            observed_at_ms: 1,
            req_header_names: BTreeSet::new(),
            req_body_keys: BTreeSet::new(),
            response_envelope_deny_hint: false,
        }
    };
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![
                    mk_obs(
                        fe,
                        "DELETE",
                        "/v1/projects/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                    mk_obs(
                        api,
                        "DELETE",
                        "/v1/projects/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                    mk_obs(
                        fe,
                        EndpointCoverageNode::DISCOVERED_METHOD,
                        "/v1/projects/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                ],
                source: "discovered".into(),
            },
        )
        .unwrap();

    let st1 = store.read_arc().unwrap();
    let view1 = st1.endpoint_coverage_view(&EndpointCoverageFilter::default());
    assert_eq!(
        view1.total, 1,
        "shared template across FE + API must aggregate into 1 row"
    );
    assert_eq!(view1.unprobed, 1);
    assert_eq!(view1.unprobed_methods, 1);
    assert_eq!(
        view1.endpoints[0].origins,
        vec![fe.to_string(), api.to_string()]
    );

    // Probe DELETE /v1/projects/<id> on companion API origin -> clears unprobed across both!
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![mk_obs(
                    api,
                    "DELETE",
                    "/v1/projects/3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2",
                    Some(403),
                    EndpointSignal::AuthWall,
                    true,
                )],
                source: "runtime".into(),
            },
        )
        .unwrap();

    let st2 = store.read_arc().unwrap();
    let view2 = st2.endpoint_coverage_view(&EndpointCoverageFilter::default());
    assert_eq!(view2.total, 1);
    assert_eq!(
        view2.unprobed, 0,
        "companion probe must clear unprobed count"
    );
    assert_eq!(
        view2.unprobed_methods, 0,
        "companion probe must clear unprobed_methods count"
    );
    assert!(
        !st2.endpoint_coverage_brief(None)
            .contains("Never requested")
    );
    assert!(
        !st2.endpoint_coverage_brief(Some(fe))
            .contains("/v1/projects/{id}"),
        "frontend-focused brief must not nag about ghost contract already probed on companion API"
    );
}

#[test]
fn issue_88_kernel_http_sequence_validation_needs_repair_folding_and_legacy_event_compat() {
    use crate::{
        FindingGranularity, FindingInstance, HttpSequenceStep, InstanceVerificationStatus,
    };

    let dir = tempfile::tempdir().unwrap();
    let case_dir = dir.path().join("case-88-kernel");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-88-kernel",
            "Issue 88 Kernel Spec",
            vec![TargetSpec::WebOrigin {
                origin: "http://127.0.0.1:18888".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // 1. HttpSequence step bounds (2..=4) + {{var}} template URL handling.
    let step = |method: &str, url: &str| HttpSequenceStep {
        method: method.into(),
        url: url.into(),
        auth_profile: Some("user_a".into()),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: None,
        expect_body_not_contains: None,
        expect_header_contains: None,
        extract_json_pointers: BTreeMap::new(),
    };
    assert!(
        VerificationSpec::HttpSequence {
            steps: vec![step("GET", "http://127.0.0.1:18888/v1/a")],
        }
        .validate()
        .is_err(),
        "1-step HttpSequence must fail validation"
    );
    assert!(
        VerificationSpec::HttpSequence {
            steps: (0..5)
                .map(|i| step("GET", &format!("http://127.0.0.1:18888/v1/{i}")))
                .collect(),
        }
        .validate()
        .is_err(),
        "5-step HttpSequence must fail validation"
    );

    let mut s0 = step("POST", "http://127.0.0.1:18888/v1/projects");
    s0.extract_json_pointers
        .insert("proj_id".into(), "/id".into());
    let mut s1 = step("DELETE", "http://127.0.0.1:18888/v1/projects/{{proj_id}}");
    s1.auth_profile = Some("user_b".into());
    s1.expect_status = Some(204);
    let mut s2 = step(
        "GET",
        "http://127.0.0.1:18888/v1/projects/{{step0.proj_id}}",
    );
    s2.expect_status = Some(404);
    let valid_seq = VerificationSpec::HttpSequence {
        steps: vec![s0, s1, s2],
    };
    assert!(valid_seq.validate().is_ok());
    assert_eq!(
        crate::sanitize_sequence_template_url(
            "http://127.0.0.1:18888/v1/projects/{{proj_id}}/items/{{step0.sub}}"
        ),
        "http://127.0.0.1:18888/v1/projects/placeholder/items/placeholder"
    );

    // 2. Legacy pre-#88 JSON deserialization without new fields (`repair_hint`, `expect_header_contains`, `auth_profile`).
    let legacy_replay: VerificationSpec = serde_json::from_str(
        r#"{"kind":"http_replay","method":"GET","url":"http://127.0.0.1:18888/v1/me","expect_status":200}"#,
    )
    .unwrap();
    assert!(legacy_replay.validate().is_ok());

    let legacy_browser: VerificationSpec = serde_json::from_str(
        r#"{"kind":"browser_check","start_url":"http://127.0.0.1:18888/app","steps":["wait 200"],"expect_dom_or_cookie":"ADMIN_OK"}"#,
    )
    .unwrap();
    assert!(legacy_browser.validate().is_ok());

    let legacy_receipt: VerificationReceipt = serde_json::from_str(
        r#"{"id":"vr-1","finding_id":"f-1","verifier_id":"v-legacy","outcome":"verified","summary":"ok","artifact_hashes":["0000000000000000000000000000000000000000000000000000000000000001"],"verified_at_ms":1000}"#,
    )
    .unwrap();
    assert!(legacy_receipt.repair_hint.is_none());

    // 3. NeedsRepair folding: Candidate stays Candidate; instance status becomes NeedsRepair; disk replay is lossless.
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/vnd.holmes.http-exchange+json",
            "wire",
            br#"{"request":{"method":"POST","url":"http://127.0.0.1:18888/v1/join"},"response":{"status":200,"body":"{}"}}"#,
        )
        .unwrap();
    let spec_hash = valid_seq.canonical_hash();
    store
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-88-repair".into(),
                title: "Single-use invite cross-org join".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-285".into()),
                target: "http://127.0.0.1:18888".into(),
                summary: "Join flow bypass".into(),
                impact: "Unauthorized org access".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: valid_seq.clone(),
                status: FindingStatus::Candidate,
                proposed_by: "w1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: vec![FindingInstance {
                    id: "inst-0".into(),
                    location: "POST http://127.0.0.1:18888/v1/join".into(),
                    symptom: "409 on static replay".into(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: Some(valid_seq),
                    status: InstanceVerificationStatus::Unverified,
                    severity_candidate: None,
                    proposed_by: "w1".into(),
                    proposed_at_revision: 0,
                    proposed_at_ms: 0,
                    verifications: Vec::new(),
                }],
            },
        )
        .unwrap();

    let receipt = VerificationReceipt {
        id: "vr-88-1".into(),
        finding_id: "f-88-repair".into(),
        verifier_id: "verifier-88".into(),
        verifier_model: Some("blind-judge-test".into()),
        verification_hash: Some(spec_hash),
        outcome: VerificationOutcome::NeedsRepair,
        summary: "Original wire capture proved 200 join; static replay hit 409".into(),
        repair_hint: Some("Create fresh invite in Step 0 of http_sequence".into()),
        artifact_hashes: [art.hash.clone()].into(),
        verified_at_ms: unix_millis(),
    };
    store
        .verify_finding(ActorRole::Verifier, "verifier-88", receipt.clone())
        .unwrap();
    let st_after_repair = store
        .verify_finding_instance(
            ActorRole::Verifier,
            "verifier-88",
            "f-88-repair",
            "inst-0",
            receipt,
        )
        .unwrap();
    let f = &st_after_repair.findings["f-88-repair"];
    assert_eq!(
        f.status,
        FindingStatus::Candidate,
        "NeedsRepair must NEVER promote Candidate to Verified"
    );
    assert_eq!(
        f.instances[0].status,
        InstanceVerificationStatus::NeedsRepair
    );
    assert_eq!(
        f.verifications.last().unwrap().repair_hint.as_deref(),
        Some("Create fresh invite in Step 0 of http_sequence")
    );

    // Reload from events.jsonl to prove deterministic disk replay of HttpSequence + NeedsRepair!
    let reopened = CaseStore::new(&case_dir);
    let st_reopened = reopened.read_arc().unwrap();
    assert_eq!(
        st_reopened.findings["f-88-repair"].instances[0].status,
        InstanceVerificationStatus::NeedsRepair
    );
    assert_eq!(
        st_reopened.findings["f-88-repair"]
            .verifications
            .last()
            .unwrap()
            .repair_hint
            .as_deref(),
        Some("Create fresh invite in Step 0 of http_sequence")
    );
}

#[test]
fn issue_89_multi_host_discovery_isolation_soft404_guard_and_raw_query_rewrite() {
    use crate::projection::EndpointCoverageFilter;
    use crate::{
        EndpointCoverageNode, EndpointObservation, EndpointSignal, ResolvedObjectIdSlot,
        endpoint_path_template, is_weak_structural_bac_needle, resolve_url_object_id_slot,
        rewrite_url_object_id,
    };

    // 1. Raw query byte preservation (`#89.4`): `%20`, `~`, `%2F`, and trailing empty `&e=` stay byte-identical!
    let raw_u = "https://api.acme.test/v1/items?orgId=37ca6f98-90b9-47d9-86c4-4a49c3da1c32&sig=a%20b%2Fc~d&e=#frag";
    let (slot, orig_id) = resolve_url_object_id_slot(raw_u, "query:orgId").unwrap();
    assert_eq!(slot, ResolvedObjectIdSlot::QueryParam("orgId".into()));
    assert_eq!(orig_id, "37ca6f98-90b9-47d9-86c4-4a49c3da1c32");
    let rewritten =
        rewrite_url_object_id(raw_u, &slot, "11111111-2222-4333-8444-555555555555").unwrap();
    assert_eq!(
        rewritten,
        "https://api.acme.test/v1/items?orgId=11111111-2222-4333-8444-555555555555&sig=a%20b%2Fc~d&e=#frag"
    );

    // Unquoted bare generic keys (`"email"`, `"id"`) AND quoted (`"\"email\""`) are flagged as weak BAC needles (`#89.5b`).
    assert!(is_weak_structural_bac_needle("email"));
    assert!(is_weak_structural_bac_needle("\"email\""));
    assert!(!is_weak_structural_bac_needle("ceo@acme.test"));

    // 2. Unrelated hosts (`app1` & `app2`) never hide each other's unprobed `Discovered` endpoints,
    //    and a `Soft404` SPA fallback never clears another origin's `Discovered` node (`#89.1`).
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-89-kernel"));
    let app1 = "https://app1.alpha.test";
    let app2 = "https://app2.bravo.test";
    let comp_fe = "http://127.0.0.1:13000";
    let comp_api = "http://127.0.0.1:13333";
    store
        .open_case(
            "case-89-kernel",
            "Issue 89 Multi-host isolation & Soft404 guard",
            vec![
                TargetSpec::WebOrigin {
                    origin: app1.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: app2.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: comp_fe.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: comp_api.into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();

    let mk_obs = |orig: &str,
                  method: &str,
                  path: &str,
                  status: Option<u16>,
                  sig: EndpointSignal,
                  on_wire: bool| {
        EndpointObservation {
            method: method.into(),
            origin: orig.into(),
            path: path.into(),
            path_template: endpoint_path_template(path),
            operation: EndpointObservation::default_operation(),
            role: if on_wire {
                "user_a".into()
            } else {
                "none".into()
            },
            vector: String::new(),
            status,
            signal: sig,
            content_type: None,
            body_len: 0,
            actor: ActorRole::Worker,
            execution_id: None,
            artifact_hash: None,
            intent_id: None,
            on_wire,
            observed_at_ms: 1,
            req_header_names: BTreeSet::new(),
            req_body_keys: BTreeSet::new(),
            response_envelope_deny_hint: false,
        }
    };

    // Separate discovery batches for `app1` and `app2`
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![
                    mk_obs(
                        app1,
                        EndpointCoverageNode::DISCOVERED_METHOD,
                        "/api/me",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                    mk_obs(
                        app1,
                        EndpointCoverageNode::DISCOVERED_METHOD,
                        "/api/orders/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                ],
                source: "discovered".into(),
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![
                    mk_obs(
                        app2,
                        EndpointCoverageNode::DISCOVERED_METHOD,
                        "/api/me",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                    mk_obs(
                        app2,
                        EndpointCoverageNode::DISCOVERED_METHOD,
                        "/api/orders/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                ],
                source: "discovered".into(),
            },
        )
        .unwrap();

    // Also register a shared companion discovery batch across `comp_fe` + `comp_api`
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![
                    mk_obs(
                        comp_fe,
                        "DELETE",
                        "/v1/items/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                    mk_obs(
                        comp_api,
                        "DELETE",
                        "/v1/items/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                ],
                source: "discovered".into(),
            },
        )
        .unwrap();

    // Probe `app1 /api/me` (200 Allowed), `app1 /api/orders/1` (200 Soft404), AND `comp_fe /v1/items/1` (200 Soft404)!
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![
                    mk_obs(
                        app1,
                        "GET",
                        "/api/me",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                    ),
                    mk_obs(
                        app1,
                        "GET",
                        "/api/orders/1",
                        Some(200),
                        EndpointSignal::Soft404,
                        true,
                    ),
                    mk_obs(
                        comp_fe,
                        "DELETE",
                        "/v1/items/1",
                        Some(200),
                        EndpointSignal::Soft404,
                        true,
                    ),
                ],
                source: "runtime".into(),
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();

    // (a) `app2` still surfaces BOTH `/api/me` and `/api/orders/{id}` as unprobed in `focus=app2` AND global unprobed filter!
    let view_app2 = st.endpoint_coverage_view(&EndpointCoverageFilter {
        origin: Some(app2.into()),
        unprobed_only: true,
        ..Default::default()
    });
    assert_eq!(
        view_app2.endpoints.len(),
        2,
        "Unrelated host app2 must retain both unprobed Discovered endpoints after probing app1! Got: {:?}",
        view_app2.endpoints
    );
    let brief_app2 = st.endpoint_coverage_brief(Some(app2));
    assert!(
        brief_app2.contains("/api/me") && brief_app2.contains("/api/orders/{id}"),
        "app2 coverage brief must still list /api/me and /api/orders/{{id}}! Brief: {brief_app2}"
    );

    // (b) `Soft404` on `comp_fe` MUST NOT clear `comp_api`'s `DELETE /v1/items/{id}`!
    let view_comp_api = st.endpoint_coverage_view(&EndpointCoverageFilter {
        origin: Some(comp_api.into()),
        unprobed_methods_only: true,
        ..Default::default()
    });
    assert_eq!(
        view_comp_api.endpoints.len(),
        1,
        "Soft404 on companion FE must NOT clear companion API's Discovered DELETE method! Got: {:?}",
        view_comp_api.endpoints
    );
    let global_unprobed = st.endpoint_coverage_view(&EndpointCoverageFilter {
        unprobed_only: true,
        ..Default::default()
    });
    assert!(
        global_unprobed
            .endpoints
            .iter()
            .any(|e| e.origin == app2 && e.path_template == "/api/me")
            && global_unprobed
                .endpoints
                .iter()
                .any(|e| e.origin == comp_api && e.path_template == "/v1/items/{id}"),
        "Global unprobed view must retain both app2 /api/me and comp_api /v1/items/{{id}}! Got: {:?}",
        global_unprobed.endpoints
    );
}

// ---------------------------------------------------------------------------
// #90: native web vulnerability-intel retrieval
// ---------------------------------------------------------------------------

/// `#90`: the linked AssetProgram's display names are ledger state, so the web-intel leak
/// guard can refuse them without reading the program store.
#[test]
fn issue_90_program_display_names_travel_with_the_case() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("case");
    let store = CaseStore::new(&dir);
    let target = TargetSpec::WebOrigin {
        origin: "https://app.acme-bank.test".into(),
        notes: None,
    };
    store
        .open_case_in_program(
            "names-90",
            "o",
            vec![target.clone()],
            BoundaryPolicy::default(),
            Some("acme-bank".into()),
            Some("  Acme Bank 外网  ".into()),
            vec!["app.acme-bank.test".into()],
        )
        .unwrap();
    let state = store.read_arc().unwrap();
    assert_eq!(state.program_id.as_deref(), Some("acme-bank"));
    assert_eq!(state.program_names, ["Acme Bank 外网".into()].into());

    // A name without a program is refused.
    let other = temp.path().join("other");
    assert!(
        CaseStore::new(&other)
            .open_case_in_program(
                "orphan-90",
                "o",
                vec![target.clone()],
                BoundaryPolicy::default(),
                None,
                Some("Acme".into()),
                Vec::new(),
            )
            .is_err()
    );
    drop(state);

    // A rename is linked again under the same id: the new name is added and the old one
    // stays refused. The focus targets of the Case are left alone.
    store
        .link_program(
            ActorRole::Runtime,
            "program-sync",
            "acme-bank",
            Some("ACME Bank 2027".into()),
            Vec::new(),
        )
        .unwrap();
    let state = store.read_arc().unwrap();
    assert_eq!(state.program_id.as_deref(), Some("acme-bank"));
    assert_eq!(
        state.program_names,
        ["ACME Bank 2027".into(), "Acme Bank 外网".into()].into()
    );
    assert_eq!(state.focus_targets, vec!["app.acme-bank.test".to_string()]);
    drop(state);

    // It reaches a stopped Case as well, and a blank name records nothing.
    store
        .append_latest(
            ActorRole::Operator,
            "operator",
            Event::CaseStopped {
                reason: "done for now".into(),
            },
        )
        .unwrap();
    store
        .link_program(
            ActorRole::Runtime,
            "program-sync",
            "acme-bank",
            Some("   ".into()),
            Vec::new(),
        )
        .unwrap();
    store
        .link_program(
            ActorRole::Operator,
            "operator",
            "acme-bank",
            Some("ACME Bank 2028".into()),
            Vec::new(),
        )
        .unwrap();
    let state = store.read_arc().unwrap();
    assert_eq!(state.operational_state, CaseOperationalState::Stopped);
    assert_eq!(state.program_names.len(), 3);
    drop(state);

    // The names survive a restart, and an older ledger (no `program_names` key) opens empty.
    let reopened = CaseStore::new(&dir).read_arc().unwrap();
    assert_eq!(reopened.program_names.len(), 3);
    let legacy = open_intel_case(&temp.path().join("legacy"))
        .read_arc()
        .unwrap();
    assert!(legacy.program_names.is_empty());
    let mut json = serde_json::to_value(legacy.as_ref()).unwrap();
    json.as_object_mut().unwrap().remove("program_names");
    let parsed: crate::CaseState = serde_json::from_value(json).unwrap();
    assert!(parsed.program_names.is_empty());
}

/// Web-only Case (no white-box targets, so the provenance guard is exercised strictly).
fn open_intel_case(dir: &std::path::Path) -> CaseStore {
    let store = CaseStore::new(dir);
    store
        .open_case(
            "case-v4",
            "Known-component assessment with external intel",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    store
}

fn intel_record(
    id: &str,
    actor: ActorRole,
    tool: &str,
    target: Option<&str>,
    status: ExecutionStatus,
    artifacts: &[&crate::ArtifactMeta],
    usage: Option<WebIntelUsage>,
) -> ExecutionRecord {
    ExecutionRecord {
        id: id.into(),
        actor,
        actor_id: match actor {
            ActorRole::Verifier => "verifier-1",
            _ => "worker-1",
        }
        .into(),
        tool: tool.into(),
        target: target.map(str::to_string),
        args_preview: format!("{tool} probe"),
        status,
        exit_code: None,
        artifact_hashes: artifacts.iter().map(|a| a.hash.clone()).collect(),
        started_at_ms: 0,
        finished_at_ms: Some(1),
        intent_id: None,
        error: None,
        endpoint: None,
        intel_usage: usage,
    }
}

fn intel_finding(id: &str, hashes: &[String], script_hash: &str) -> Finding {
    Finding {
        id: id.into(),
        title: format!("Finding {id}"),
        class: FindingClass::BusinessLogicFlaw,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-284".into()),
        target: "https://app.example.test".into(),
        summary: "summary".into(),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: hashes.iter().cloned().collect(),
        verification: VerificationSpec::CommandPoC {
            command: "python3".into(),
            args: vec!["poc.py".into()],
            cwd: None,
            expect_exit_code: Some(0),
            expect_stdout_contains: Some("CONFIRMED".into()),
            expect_stderr_contains: None,
            script_artifact_hash: Some(script_hash.into()),
            timeout_secs: 30,
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
    }
}

#[test]
fn issue_90_web_intel_policy_fold_provenance_and_risk_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_intel_case(&temp.path().join("case"));

    // 1. Defaults are the closed position; malformed domain lists are rejected; a ledger
    //    written before the field existed deserializes to the same closed defaults.
    {
        let state = store.read_arc().unwrap();
        assert!(!state.policy.web_intel.enabled);
        assert!(!state.policy.web_intel.allow_local_exec_after_intel);
        assert!(!state.policy.web_intel.allow_auto_write_after_intel);
        assert!(!state.has_ingested_external_intel);
        assert_eq!((state.web_searches_used, state.web_fetches_used), (0, 0));
        assert!(
            state
                .policy
                .web_intel
                .fetch_host_allowed("github.com", false)
        );
        assert!(
            !state
                .policy
                .web_intel
                .fetch_host_allowed("webhook.site", false)
        );
    }
    // Citations: a domain entry covers its subdomains; the fetch allowlist stays exact.
    let citing = WebIntelPolicy {
        allowed_domains: vec!["github.com".into()],
        excluded_domains: vec!["reddit.com".into()],
        fetch_allowed_hosts: vec!["github.com".into()],
        ..Default::default()
    };
    for (host, allowed) in [
        ("github.com", true),
        ("gist.github.com", true),
        ("raw.githubusercontent.com", false),
        ("reddit.com", false),
        ("www.reddit.com", false),
    ] {
        assert_eq!(citing.citation_domain_allowed(host), allowed, "{host}");
    }
    // A block is a domain boundary, not a string suffix.
    let blocking = WebIntelPolicy {
        excluded_domains: vec!["reddit.com".into()],
        ..Default::default()
    };
    assert!(blocking.citation_domain_allowed("notreddit.com"));
    assert!(!blocking.citation_domain_allowed("old.reddit.com"));
    assert!(citing.fetch_host_allowed("github.com", false));
    assert!(!citing.fetch_host_allowed("gist.github.com", false));
    assert!(!citing.fetch_host_allowed("github.com", true));
    assert!(WebIntelPolicy::valid_domain_entry("nvd.nist.gov"));
    for bad in [
        "*.x.ai",
        "https://nvd.nist.gov",
        "nvd.nist.gov/x",
        "localhost",
    ] {
        assert!(!WebIntelPolicy::valid_domain_entry(bad), "{bad}");
    }
    assert!(
        WebIntelPolicy {
            allowed_domains: vec!["not a domain".into()],
            ..WebIntelPolicy::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        WebIntelPolicy {
            fetch_allowed_hosts: (0..101).map(|i| format!("h{i}.test")).collect(),
            ..WebIntelPolicy::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        WebIntelPolicy {
            max_searches_per_case: 0,
            ..WebIntelPolicy::default()
        }
        .validate()
        .is_err()
    );
    // A ledger written before the field existed (no `web_intel` key) keeps the closed defaults.
    let mut legacy_json =
        serde_json::to_value(BoundaryPolicy::authorized_assessment_default()).unwrap();
    legacy_json.as_object_mut().unwrap().remove("web_intel");
    let legacy: BoundaryPolicy = serde_json::from_value(legacy_json).unwrap();
    assert!(!legacy.web_intel.enabled);
    assert_eq!(legacy.web_intel.max_searches_per_case, 32);

    let intel_art = store
        .store_artifact(
            ActorRole::Runtime,
            "web_search",
            crate::WEB_INTEL_SEARCH_MEDIA_TYPE,
            "web_search CVE-2021-41773",
            br#"{"citations":["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"]}"#,
        )
        .unwrap();
    let fetch_art = store
        .store_artifact(
            ActorRole::Runtime,
            "web_fetch",
            crate::WEB_INTEL_FETCH_MEDIA_TYPE,
            "web_fetch https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            b"# CVE-2021-41773",
        )
        .unwrap();
    let probe_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            format!(
                "{}https://app.example.test",
                crate::WEB_SURFACE_PROBE_LABEL_PREFIX
            ),
            b"{\"soft_404\":true}",
        )
        .unwrap();
    let oob_art = store
        .store_artifact(
            ActorRole::Runtime,
            crate::OOB_LISTENER_ACTOR_ID,
            "application/json",
            "OOB hit abc123",
            b"{\"oob\":\"dns\"}",
        )
        .unwrap();
    let note_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/octet-stream",
            "workspace:notes/advisory.md",
            b"pasted advisory text",
        )
        .unwrap();
    let mcp_art = store
        .store_artifact(
            ActorRole::Runtime,
            "mcp-bridge",
            "application/json",
            "mcp:fetch:web",
            b"{\"mcp\":true}",
        )
        .unwrap();
    let shell_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.shell+json",
            "shell_exec",
            b"{\"exit_code\":0}",
        )
        .unwrap();
    let script_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/plain",
            "script",
            b"n/a",
        )
        .unwrap();
    let mk = |hashes: &[&crate::ArtifactMeta], id: &str| {
        let owned: Vec<String> = hashes.iter().map(|a| a.hash.clone()).collect();
        (id.to_string(), intel_finding(id, &owned, &script_art.hash))
    };

    // 2. Before any intel is ingested the provenance guard is inert.
    let (_, finding) = mk(&[&note_art], "f-pre-intel");
    store
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap();
    // ...but citing an intel artifact switches it on immediately.
    let (id, finding) = mk(&[&intel_art], "f-intel-without-ingestion");
    assert!(
        store
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .is_err(),
        "{id}: an intel artifact alone is never evidence"
    );

    // 3. A successful `web_search` folds the budget counter, the ingestion flag and citations.
    store
        .record_execution(intel_record(
            "exec-s1",
            ActorRole::Worker,
            crate::WEB_SEARCH_TOOL,
            Some("api.x.ai"),
            ExecutionStatus::Succeeded,
            &[&intel_art],
            Some(WebIntelUsage {
                prompt_tokens: 120,
                completion_tokens: 40,
                search_calls: 1,
                derived_allowed_urls: vec![
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-41773".into(),
                ],
            }),
        ))
        .unwrap();
    // Denied / failed intel calls never count and never flip the flag off again.
    store
        .record_execution(intel_record(
            "exec-s2",
            ActorRole::Worker,
            crate::WEB_SEARCH_TOOL,
            None,
            ExecutionStatus::Denied,
            &[],
            None,
        ))
        .unwrap();
    {
        let state = store.read_arc().unwrap();
        assert_eq!(state.web_searches_used, 1);
        assert!(state.has_ingested_external_intel);
        assert!(
            state
                .allowed_intel_fetch_urls
                .contains("https://nvd.nist.gov/vuln/detail/CVE-2021-41773")
        );
        assert!(
            !state.is_derived_intel_url("https://nvd.nist.gov/vuln/detail/CVE-2021-41773"),
            "a citation is not a redirect-derived URL"
        );
    }

    // 4. Provenance guard in force: intel, MCP output, workspace notes and target-less shell
    //    output are rejected on their own; every legitimate target-measured source passes.
    for (label, art) in [
        ("intel", &intel_art),
        ("workspace note", &note_art),
        ("mcp output", &mcp_art),
        ("target-less shell output", &shell_art),
    ] {
        let slug = label.replace(' ', "-");
        let (id, finding) = mk(&[art], &format!("f-bad-{slug}"));
        assert!(
            store
                .propose_finding(ActorRole::Worker, "worker-1", finding)
                .is_err(),
            "{id} must be rejected: {label} is not target-measured evidence"
        );
    }
    let http_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET https://app.example.test/api/me",
            b"{\"status\":200,\"case\":\"http\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-h1",
            ActorRole::Worker,
            "http_request",
            Some("app.example.test"),
            ExecutionStatus::Succeeded,
            &[&http_art],
            None,
        ))
        .unwrap();
    let proxy_art = store
        .store_artifact(
            ActorRole::Runtime,
            "egress-proxy",
            "application/vnd.holmes.http+json",
            "GET http://app.example.test/admin",
            b"{\"status\":200,\"case\":\"proxy\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-p1",
            ActorRole::Worker,
            "proxy_http",
            Some("app.example.test:443"),
            ExecutionStatus::Succeeded,
            &[&proxy_art],
            None,
        ))
        .unwrap();
    let out_of_scope_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET https://other.example.net/x",
            b"{\"status\":200,\"case\":\"out-of-scope\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-o1",
            ActorRole::Worker,
            "http_request",
            Some("other.example.net"),
            ExecutionStatus::Succeeded,
            &[&out_of_scope_art],
            None,
        ))
        .unwrap();
    let denied_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET https://app.example.test/denied",
            b"{\"status\":0,\"case\":\"denied\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-d1",
            ActorRole::Worker,
            "http_request",
            Some("app.example.test"),
            ExecutionStatus::Denied,
            &[&denied_art],
            None,
        ))
        .unwrap();
    for (label, art) in [
        ("out-of-scope target", &out_of_scope_art),
        ("denied request", &denied_art),
    ] {
        let slug = label.replace(' ', "-");
        let (id, finding) = mk(&[art], &format!("f-bad-{slug}"));
        assert!(
            store
                .propose_finding(ActorRole::Worker, "worker-1", finding)
                .is_err(),
            "{id} must be rejected: {label}"
        );
    }
    for (label, arts) in [
        ("http", vec![&http_art]),
        ("proxy", vec![&proxy_art]),
        ("probe", vec![&probe_art]),
        ("oob", vec![&oob_art]),
        ("mixed", vec![&intel_art, &http_art]),
    ] {
        let (id, finding) = mk(&arts, &format!("f-ok-{label}"));
        store
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .unwrap_or_else(|e| panic!("{id} must be accepted: {e}"));
    }

    // 5. Instances and curation follow the same rule.
    let instance = |id: &str, art: &crate::ArtifactMeta| FindingInstance {
        id: id.into(),
        location: "https://app.example.test/api/me".into(),
        symptom: "same root cause".into(),
        artifact_hashes: [art.hash.clone()].into(),
        verification: None,
        status: InstanceVerificationStatus::Unverified,
        severity_candidate: Some(SeverityCandidate::High),
        proposed_by: "worker-2".into(),
        proposed_at_revision: 0,
        proposed_at_ms: 0,
        verifications: Vec::new(),
    };
    assert!(
        store
            .append_finding_instance(
                ActorRole::Worker,
                "worker-2",
                "f-ok-http",
                instance("inst-intel", &intel_art),
            )
            .is_err()
    );
    store
        .append_finding_instance(
            ActorRole::Worker,
            "worker-2",
            "f-ok-http",
            instance("inst-http", &proxy_art),
        )
        .unwrap();
    // Curator attaching the advisory to a finding that never had target evidence: rejected.
    // Attaching it to a finding that does: accepted (intel stays supplementary).
    let patch = |finding_id: &str| FindingCurationPatch {
        finding_id: finding_id.into(),
        add_artifact_hashes: [fetch_art.hash.clone()].into(),
        ..Default::default()
    };
    assert!(
        store
            .curate_finding(ActorRole::Curator, "curator-1", patch("f-pre-intel"))
            .is_err()
    );
    store
        .curate_finding(ActorRole::Curator, "curator-1", patch("f-ok-http"))
        .unwrap();

    // 6. Risk Gate #1 fallback and the host-side execution gate.
    let mut policy = store.read_arc().unwrap().policy.clone();
    {
        let state = store.read_arc().unwrap();
        assert_eq!(
            state.evaluate_risk(RiskActionClass::NetworkRead, None),
            RiskTier::Auto
        );
        assert_eq!(
            state.evaluate_risk(RiskActionClass::NetworkWrite, None),
            RiskTier::Approve
        );
        assert_eq!(
            state.evaluate_risk(RiskActionClass::CredentialUse, None),
            RiskTier::Approve
        );
        assert!(state.web_intel_exec_gate_active());
    }
    policy.web_intel.allow_auto_write_after_intel = true;
    policy.web_intel.allow_local_exec_after_intel = true;
    let state = store
        .update_policy(
            store.read_arc().unwrap().revision,
            policy.clone(),
            "risk accepted",
        )
        .unwrap();
    assert_eq!(
        state.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Auto
    );
    assert!(!state.web_intel_exec_gate_active());
    policy.web_intel.allow_local_exec_after_intel = false;
    policy.sandbox = SandboxMode::Docker {
        image: "holmes-sandbox:latest".into(),
        network_enabled: false,
    };
    let state = store
        .update_policy(state.revision, policy.clone(), "offline docker")
        .unwrap();
    assert!(
        !state.web_intel_exec_gate_active(),
        "an offline Docker sandbox cannot exfiltrate or pivot, so PoC analysis is allowed"
    );
    policy.sandbox = SandboxMode::Docker {
        image: "holmes-sandbox:latest".into(),
        network_enabled: true,
    };
    let state = store
        .update_policy(state.revision, policy, "networked docker")
        .unwrap();
    assert!(
        state.web_intel_exec_gate_active(),
        "a networked Docker sandbox reaches the LAN from raw sockets"
    );

    // 7. Replaying the ledger restores every folded value; a `web_fetch` redirect target is
    //    granted as a derived URL.
    store
        .record_execution(intel_record(
            "exec-f1",
            ActorRole::Worker,
            crate::WEB_FETCH_TOOL,
            Some("nvd.nist.gov"),
            ExecutionStatus::Succeeded,
            &[&fetch_art],
            Some(WebIntelUsage {
                derived_allowed_urls: vec!["https://vendor.example.org/patch".into()],
                ..Default::default()
            }),
        ))
        .unwrap();
    let reopened = CaseStore::new(temp.path().join("case"));
    let state = reopened.read_arc().unwrap();
    assert_eq!(state.web_searches_used, 1);
    assert_eq!(state.web_fetches_used, 1);
    assert!(state.has_ingested_external_intel);
    assert!(
        state
            .allowed_intel_fetch_urls
            .contains("https://vendor.example.org/patch")
    );
    assert!(state.is_derived_intel_url("https://vendor.example.org/patch"));
    assert!(state.target_measured_artifacts.contains(&http_art.hash));
    assert!(state.target_measured_artifacts.contains(&proxy_art.hash));
    assert!(
        !state
            .target_measured_artifacts
            .contains(&out_of_scope_art.hash)
    );
    // The guard still bites on the replayed state.
    let (_, finding) = mk(&[&intel_art], "f-after-replay");
    assert!(
        reopened
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .is_err()
    );

    // 6. A white-box Case keeps its local analysis as evidence once intel is in play; the
    //    intel itself still is not.
    let whitebox = CaseStore::new(temp.path().join("whitebox"));
    whitebox
        .open_case(
            "case-wb",
            "White-box assessment with external intel",
            vec![
                TargetSpec::RepoPath {
                    id: "order-svc".into(),
                    path: "/srv/repos/order-svc".into(),
                    commit: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://app.example.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let wb_intel = whitebox
        .store_artifact(
            ActorRole::Runtime,
            "web_search",
            crate::WEB_INTEL_SEARCH_MEDIA_TYPE,
            "web_search CVE-2021-41773",
            br#"{"citations":[]}"#,
        )
        .unwrap();
    let wb_script = whitebox
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/plain",
            "script",
            b"n/a",
        )
        .unwrap();
    let analysis = whitebox
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.shell+json",
            "shell_exec",
            br#"{"tool":"semgrep","findings":1}"#,
        )
        .unwrap();
    whitebox
        .record_execution(intel_record(
            "exec-wb-1",
            ActorRole::Worker,
            crate::WEB_SEARCH_TOOL,
            Some("api.x.ai"),
            ExecutionStatus::Succeeded,
            &[&wb_intel],
            None,
        ))
        .unwrap();
    let finding = intel_finding("f-wb-intel", &[wb_intel.hash], &wb_script.hash);
    assert!(
        whitebox
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .is_err(),
        "intel is not evidence on a white-box Case either"
    );
    let finding = intel_finding(
        "f-wb-analysis",
        std::slice::from_ref(&analysis.hash),
        &wb_script.hash,
    );
    whitebox
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap_or_else(|e| panic!("local analysis is evidence on a white-box Case: {e}"));
}

#[test]
fn issue_91_cross_origin_gap_isolation_reverse_unbridging_program_cleanup_and_tool_usage_ranking() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-91"));
    store
        .open_case(
            "case-91",
            "Issue #91 kernel invariants",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://58.34.165.76".into(),
                    notes: Some("Superset".into()),
                },
                TargetSpec::WebOrigin {
                    origin: "https://58.34.165.74:9443".into(),
                    notes: Some("FortiGate SSL-VPN".into()),
                },
                TargetSpec::WebOrigin {
                    origin: "https://jira.corp.test".into(),
                    notes: Some("Jira".into()),
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let art = store
        .store_artifact(
            ActorRole::Runtime,
            "telemetry",
            "application/json",
            "login",
            br#"{"status":200}"#,
        )
        .unwrap();

    // Register Open Gaps on BOTH unrelated hosts (`58.34.165.74:9443` & `jira.corp.test`)
    // AND on the matching host (`https://58.34.165.76`).
    for (gid, tgt) in [
        ("gap-forti-vpn", "https://58.34.165.74:9443"),
        ("gap-jira-admin", "https://jira.corp.test"),
        ("gap-superset-api", "https://58.34.165.76"),
    ] {
        store
            .upsert_gap(
                ActorRole::Strategist,
                "strategist-1",
                Gap {
                    id: gid.into(),
                    target: tgt.into(),
                    target_invariant_id: None,
                    description: format!("Protected API on {tgt}"),
                    required_capability: "auth_session".into(),
                    status: GapStatus::Open,
                    bridged_by_primitive_ids: BTreeSet::new(),
                    updated_at_revision: 0,
                },
            )
            .unwrap();
    }

    // Item 2: Recording an `auth_session` primitive on `https://58.34.165.76` MUST ONLY bridge
    // `gap-superset-api` and MUST NEVER cross-bridge `gap-forti-vpn` or `gap-jira-admin`!
    let st_after_prim = store
        .record_primitive(
            ActorRole::Runtime,
            "telemetry",
            Primitive {
                id: "auto-prim-auth-58-34-165-76".into(),
                kind: "auth_session".into(),
                target: "https://58.34.165.76".into(),
                summary: "Passive cookie on 58.34.165.76".into(),
                conditions: Vec::new(),
                artifact_hashes: [art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: false,
                recorded_at_revision: 0,
                ..Primitive::default()
            },
        )
        .unwrap();

    assert_eq!(
        st_after_prim.gaps["gap-forti-vpn"].status,
        GapStatus::Open,
        "unrelated host Gap must remain Open (#91 Item 2)"
    );
    assert_eq!(
        st_after_prim.gaps["gap-jira-admin"].status,
        GapStatus::Open,
        "unrelated domain Gap must remain Open (#91 Item 2)"
    );
    assert_eq!(
        st_after_prim.gaps["gap-superset-api"].status,
        GapStatus::Bridged,
        "same-origin Gap must still bridge cleanly"
    );
    let autochains: Vec<&Intent> = st_after_prim
        .intents
        .values()
        .filter(|i| i.id.starts_with("int-autochain-"))
        .collect();
    assert_eq!(
        autochains.len(),
        1,
        "only the same-origin bridged Gap may spawn an int-autochain-* intent"
    );
    let chain_id = autochains[0].id.clone();
    assert_eq!(
        autochains[0].target.as_deref(),
        Some("https://58.34.165.76")
    );

    // Sync into an AssetProgram while a verified primitive also exists, then invalidate!
    store
        .record_primitive(
            ActorRole::Operator,
            "operator",
            Primitive {
                id: "prim-bogus-sync".into(),
                kind: "auth_session".into(),
                target: "https://58.34.165.76".into(),
                summary: "Temporarily synced session".into(),
                conditions: Vec::new(),
                artifact_hashes: [art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..Primitive::default()
            },
        )
        .unwrap();
    let pstore = crate::AssetProgramStore::new(dir.path().join("programs"));
    let prog = pstore
        .sync_from_case("prog-91", &store.read_arc().unwrap())
        .unwrap();
    assert!(prog.primitives.contains_key("prim-bogus-sync"));

    // Item 3: Invalidating both primitives reopens `gap-superset-api` (`Bridged -> Open`),
    // auto-prunes the unstarted `int-autochain-*`, hides invalidated primitives from `scoped_lens`,
    // and purges `prim-bogus-sync` from `AssetProgram` on sync!
    let falsify_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "401 proof",
            b"HTTP/1.1 401 Unauthorized",
        )
        .unwrap();
    store
        .invalidate_primitive(
            ActorRole::Worker,
            "worker-1",
            "prim-bogus-sync",
            "Cookie rejected on authenticated /api/v1/me",
            [falsify_art.hash.clone()].into(),
        )
        .unwrap();
    let st_revoked = store
        .invalidate_primitive(
            ActorRole::Worker,
            "worker-1",
            "auto-prim-auth-58-34-165-76",
            "Anonymous CSRF session cookie",
            [falsify_art.hash.clone()].into(),
        )
        .unwrap();

    assert!(st_revoked.primitives["auto-prim-auth-58-34-165-76"].invalidated);
    assert!(!st_revoked.primitives["auto-prim-auth-58-34-165-76"].verified);
    assert_eq!(
        st_revoked.gaps["gap-superset-api"].status,
        GapStatus::Open,
        "Gap must revert from Bridged to Open once all supporting primitives are invalidated (#91 Item 3)"
    );
    assert!(
        st_revoked.gaps["gap-superset-api"]
            .bridged_by_primitive_ids
            .is_empty()
    );
    assert_eq!(
        st_revoked.intents[&chain_id].status,
        IntentStatus::Pruned,
        "unstarted int-autochain-* derived from invalidated primitive must be auto-pruned (#91 Item 3)"
    );
    let lens = st_revoked.scoped_lens("https://58.34.165.76");
    assert!(
        lens.relevant_primitives.is_empty(),
        "invalidated primitives must not appear in scoped_lens"
    );
    let prog_after = pstore.sync_from_case("prog-91", &st_revoked).unwrap();
    assert!(
        !prog_after.primitives.contains_key("prim-bogus-sync"),
        "sync_from_case must evict invalidated primitives from AssetProgram (#91 Item 3)"
    );

    // Item 8: Cross-Intent `usage_count` folds automatically and keeps heavily reused foundational
    // tools ranked ahead of newer 0-reuse one-off scripts in `scoped_lens`!
    store
        .register_crystallized_tool(
            ActorRole::Worker,
            "worker-1",
            CrystallizedTool {
                id: "sni-probe".into(),
                name: "sni_probe".into(),
                description: "Foundational SNI mapper".into(),
                target: None,
                entrypoint: "sni_probe.py".into(),
                content_hash: art.hash.clone(),
                usage: "python3 tools/sni_probe.py".into(),
                created_by: "worker-1".into(),
                created_at_ms: 1_000,
                verified: false,
                source_intent_id: Some("int-seed-1".into()),
                usage_count: 0,
            },
        )
        .unwrap();
    for idx in 0..10 {
        store
            .register_crystallized_tool(
                ActorRole::Worker,
                "worker-2",
                CrystallizedTool {
                    id: format!("oneoff-{idx}"),
                    name: format!("oneoff_{idx}"),
                    description: "Newer zero-reuse script".into(),
                    target: None,
                    entrypoint: format!("oneoff_{idx}.py"),
                    content_hash: art.hash.clone(),
                    usage: "python3".into(),
                    created_by: "worker-2".into(),
                    created_at_ms: 50_000 + idx,
                    verified: false,
                    source_intent_id: Some("int-other".into()),
                    usage_count: 0,
                },
            )
            .unwrap();
    }
    // Same-intent run (`int-seed-1`) does NOT inflate cross-intent reuse, whereas downstream
    // `int-downstream-2` increments `usage_count`!
    for (eid, iid) in [
        ("exec-same", "int-seed-1"),
        ("exec-reuse", "int-downstream-2"),
    ] {
        store
            .record_execution(ExecutionRecord {
                id: eid.into(),
                actor: ActorRole::Worker,
                actor_id: "worker-3".into(),
                tool: "shell_exec".into(),
                target: None,
                args_preview: "python3 tools/sni_probe.py --host 58.34.165.76".into(),
                status: ExecutionStatus::Succeeded,
                exit_code: Some(0),
                artifact_hashes: BTreeSet::new(),
                started_at_ms: 60_000,
                finished_at_ms: Some(60_010),
                intent_id: Some(iid.into()),
                error: None,
                endpoint: None,
                intel_usage: None,
            })
            .unwrap();
    }
    let st_tools = store.read_arc().unwrap();
    assert_eq!(st_tools.crystallized_tools["sni-probe"].usage_count, 1);
    let lens_tools = st_tools.scoped_lens("https://58.34.165.76").available_tools;
    assert_eq!(
        lens_tools.first().map(|t| t.id.as_str()),
        Some("sni-probe"),
        "reused foundational tool must rank #1 ahead of newer 0-reuse scripts (#91 Item 8)"
    );
}

#[test]
fn ignore_risk_approvals_auto_passes_destructive_and_intel_gates_while_preserving_scope_deny() {
    let mut pol = BoundaryPolicy::default();
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::ExploitDelivery, None),
        RiskTier::Approve
    );
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::DestructiveOp, None),
        RiskTier::Deny
    );

    pol.ignore_risk_approvals = true;
    for cls in [
        RiskActionClass::LocalAnalysis,
        RiskActionClass::OsintQuery,
        RiskActionClass::NetworkRead,
        RiskActionClass::NetworkWrite,
        RiskActionClass::ExploitDelivery,
        RiskActionClass::CredentialUse,
        RiskActionClass::DestructiveOp,
    ] {
        assert_eq!(
            pol.evaluate_risk(cls, None),
            RiskTier::Auto,
            "{cls:?} must auto-pass when ignore_risk_approvals is enabled"
        );
    }
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::OutOfScopeEgress, None),
        RiskTier::Deny,
        "OutOfScopeEgress must STILL be strictly denied"
    );

    let mut st = crate::CaseState {
        case_id: "case-ignore-risk".into(),
        has_ingested_external_intel: true,
        policy: BoundaryPolicy::authorized_assessment_default(),
        ..crate::CaseState::default()
    };
    assert_eq!(
        st.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Approve
    );
    assert!(st.web_intel_exec_gate_active());

    st.policy.ignore_risk_approvals = true;
    assert_eq!(
        st.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Auto
    );
    assert_eq!(
        st.evaluate_risk(RiskActionClass::CredentialUse, None),
        RiskTier::Auto
    );
    assert_eq!(
        st.evaluate_risk(RiskActionClass::DestructiveOp, None),
        RiskTier::Auto
    );
    assert_eq!(
        st.evaluate_risk(RiskActionClass::OutOfScopeEgress, None),
        RiskTier::Deny
    );
    assert!(
        !st.web_intel_exec_gate_active(),
        "post-intel local exec gate must yield when ignore_risk_approvals is enabled"
    );
}

#[test]
fn slice_a1_kernel_redactor_closes_all_6_credential_gaps_and_preserves_false_positive_exclusions() {
    use crate::redact::{
        extract_auth_profiles_secret_literals, harvest_case_vault_secret_literals,
        is_sensitive_header_name, is_sensitive_json_key_name, redact_inline_credentials_in_text,
        redact_with_extra_secrets,
    };

    // 1. False-positive exclusions must remain untouched.
    assert!(!is_sensitive_json_key_name("author"));
    assert!(!is_sensitive_json_key_name("token_type"));
    assert!(!is_sensitive_json_key_name("login_url"));
    assert!(!is_sensitive_json_key_name("password_policy"));
    assert!(!is_sensitive_json_key_name("secret_doc"));
    assert!(!is_sensitive_json_key_name("key_owner"));
    assert!(!is_sensitive_header_name("X-Keyboard-Layout"));
    assert!(!is_sensitive_header_name("X-Assigned-To"));

    // Arbitrary X-*-Token / X-*-Key / X-*-Secret headers ARE sensitive.
    assert!(is_sensitive_header_name("AUTHORIZATION"));
    assert!(is_sensitive_header_name("X-Access-Token"));
    assert!(is_sensitive_header_name("X-Quiz-Token"));
    assert!(is_sensitive_header_name("X-Internal-Key"));
    assert!(is_sensitive_header_name("X-Webhook-Secret"));

    let raw = "\
Prose check: Uses Basic auth and Bearer token with {\"author\":\"alice\",\"token_type\":\"Bearer\",\"login_url\":\"https://sso.example/login\",\"password_policy\":\"min12\",\"secret_doc\":\"readme\",\"key_owner\":\"secops\"}.
Gap 1 URLs: http://admin:S3cretUrlPass@10.0.0.5/x https://u:p@host.test/a postgres://dbuser:PgSuperPass99@10.0.0.5/db redis://:RedisPass77@10.0.0.5:6379/0
Gap 2 parens/brackets: (password=hunter2) and [api_key=secret123]
Gap 3 headers:
AUTHORIZATION: Token sk_live_AbCdEfGhIj123456
X-Access-Token: tok_9876543210abcdef
X-Quiz-Token: quizSecretValue888
X-Service-Key: svcKeyMaterial999
X-Signing-Secret: sigSecretMaterial111
X-Keyboard-Layout: qwerty
X-Assigned-To: sec-team
Gap 4 bare cloud/API keys: AKIAIOSFODNN7EXAMPLE ASIAIOSFODNN7EXAMPLE sk_live_4eC39HqLyjWDarjtT1zdp7dc ghp_1234567890abcdefghijklmnopqrstuv
Gap 5 spaced/quoted/env assignments: secret = \"value123456\", password = 'hunter222', DB_PASSWORD=supersecret";

    let redacted = redact_inline_credentials_in_text(raw);
    for leaked in [
        "S3cretUrlPass",
        ":p@host.test",
        "PgSuperPass99",
        "RedisPass77",
        "hunter2",
        "secret123",
        "sk_live_AbCdEfGhIj123456",
        "tok_9876543210abcdef",
        "quizSecretValue888",
        "svcKeyMaterial999",
        "sigSecretMaterial111",
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        "ghp_1234567890abcdefghijklmnopqrstuv",
        "value123456",
        "hunter222",
        "supersecret",
    ] {
        assert!(
            !redacted.contains(leaked),
            "credential literal `{leaked}` leaked in redacted text:\n{redacted}"
        );
    }

    // False-positive prose and safe metadata must survive intact!
    for safe in [
        "Uses Basic auth and Bearer token",
        "\"author\":\"alice\"",
        "\"token_type\":\"Bearer\"",
        "\"login_url\":\"https://sso.example/login\"",
        "\"password_policy\":\"min12\"",
        "\"secret_doc\":\"readme\"",
        "\"key_owner\":\"secops\"",
        "X-Keyboard-Layout: qwerty",
        "X-Assigned-To: sec-team",
        "http://admin:",
        "@10.0.0.5/x",
    ] {
        assert!(
            redacted.contains(safe),
            "false-positive redaction stripped safe text `{safe}`:\n{redacted}"
        );
    }

    // Gap 6: dynamic vault dictionary scrubbing (`redact_with_extra_secrets` + vault harvesting).
    let temp = tempfile::tempdir().unwrap();
    let vault_dir = temp.path().join("vault");
    fs::create_dir_all(&vault_dir).unwrap();
    let vault_json = r#"[{"id":"admin_1","role":"admin_1","header_name":"Cookie","header_value":"oa_sid=VaultDynamicCookie998877","secret":"VaultLoginPass_ZZZ111"}]"#;
    fs::write(vault_dir.join("auth_profiles.json"), vault_json).unwrap();
    let vault_val: serde_json::Value = serde_json::from_str(vault_json).unwrap();
    let extracted = extract_auth_profiles_secret_literals(&vault_val, 4);
    assert!(
        extracted
            .iter()
            .any(|s| s.contains("VaultDynamicCookie998877"))
    );
    assert!(
        extracted
            .iter()
            .any(|s| s.contains("VaultLoginPass_ZZZ111"))
    );
    let harvested = harvest_case_vault_secret_literals(temp.path(), 4);
    let scrubbed = redact_with_extra_secrets(
        "Observed session VaultDynamicCookie998877 and password VaultLoginPass_ZZZ111 in notes",
        &harvested,
    );
    assert!(!scrubbed.contains("VaultDynamicCookie998877"), "{scrubbed}");
    assert!(!scrubbed.contains("VaultLoginPass_ZZZ111"), "{scrubbed}");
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
                artifact_hashes: [art1.hash.clone()].into(),
                verified_at_ms: 10,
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
                artifact_hashes: [art1.hash.clone()].into(),
                verified_at_ms: 10,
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
                artifact_hashes: [art2.hash.clone()].into(),
                verified_at_ms: 11,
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
                artifact_hashes: [art3.hash.clone()].into(),
                verified_at_ms: 12,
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
fn slice_a1_issue94_and_95_scoped_taint_proxy_measurement_origin_dedup_soft500_risk_coverage_and_traffic_import()
 {
    use crate::WEB_SEARCH_TOOL;
    use crate::model::{
        EndpointObservation, EndpointSignal, ImportedTrafficSummary, RiskCoverageEntry,
        RiskCoverageOutcome, canonical_origin_dedup_key,
    };

    // 1. #94 Item 6: Equivalent WebOrigin / HostPort deduplication across CaseState & AssetProgramStore.
    assert_eq!(
        canonical_origin_dedup_key(&TargetSpec::WebOrigin {
            origin: "https://10.0.0.8".into(),
            notes: None
        }),
        canonical_origin_dedup_key(&TargetSpec::HostPort {
            host: "10.0.0.8".into(),
            port: Some(443),
            protocol: Some("tcp".into()),
        })
    );
    assert_eq!(
        canonical_origin_dedup_key(&TargetSpec::WebOrigin {
            origin: "http://10.0.0.8".into(),
            notes: None
        }),
        canonical_origin_dedup_key(&TargetSpec::HostPort {
            host: "10.0.0.8".into(),
            port: Some(80),
            protocol: Some("tcp".into()),
        })
    );

    let temp = tempfile::tempdir().unwrap();
    let pstore = AssetProgramStore::new(temp.path().join("programs"));
    let prog = pstore
        .create_or_update(
            "prog-dedup",
            "Dedup Program",
            "",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://10.0.0.8".into(),
                    notes: Some("tls web".into()),
                },
                TargetSpec::HostPort {
                    host: "10.0.0.8".into(),
                    port: Some(443),
                    protocol: Some("tcp".into()),
                },
            ],
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        prog.targets.len(),
        1,
        "https://10.0.0.8 and 10.0.0.8:443 must deduplicate to 1 canonical WebOrigin target: {:?}",
        prog.targets
    );

    let case_dir = temp.path().join("case-94-95");
    let store = CaseStore::new(&case_dir);
    let pol = BoundaryPolicy {
        web_intel: WebIntelPolicy {
            enabled: true,
            ..WebIntelPolicy::default()
        },
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            "case-94-95",
            "Verify #94 & #95 Kernel invariants",
            vec![
                TargetSpec::HostPort {
                    host: "10.0.0.8".into(),
                    port: Some(443),
                    protocol: Some("tcp".into()),
                },
                TargetSpec::WebOrigin {
                    origin: "https://10.0.0.8".into(),
                    notes: Some("merged note".into()),
                },
            ],
            pol,
        )
        .unwrap();
    assert_eq!(store.read_arc().unwrap().targets.len(), 1);

    // 2. #94 Item 1: Scoped intel taint (`worker-1` on `intent-a` tainted; `worker-2` on `intent-b` unblocked!)
    let intel_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "intel",
            b"{}",
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-intel-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: WEB_SEARCH_TOOL.into(),
            target: None,
            args_preview: "CVE-2025-9999".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_art.hash].into(),
            started_at_ms: 1_000,
            finished_at_ms: Some(1_100),
            intent_id: Some("intent-a".into()),
            error: None,
            endpoint: None,
            intel_usage: Some(WebIntelUsage {
                prompt_tokens: 10,
                completion_tokens: 20,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
        })
        .unwrap();
    let st_taint = store.read_arc().unwrap();
    assert!(st_taint.has_ingested_external_intel);
    assert!(st_taint.intel_tainted_actors.contains("worker-1"));
    assert!(st_taint.intel_tainted_intents.contains("intent-a"));
    assert!(st_taint.web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-1",
        Some("intent-a")
    ));
    assert!(!st_taint.web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-2",
        Some("intent-b")
    ));
    drop(st_taint);

    store
        .propagate_intel_taint(
            ActorRole::Runtime,
            "runtime-1",
            Some("worker-3".into()),
            Some("intent-child".into()),
            "lineage handoff from intent-a",
        )
        .unwrap();
    assert!(store.read_arc().unwrap().web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-3",
        Some("intent-child")
    ));

    // 3. #94 Item 1: Proxy-correlated target measurement for `shell_exec`!
    // 3a. Target-less `shell_exec` without proxy traffic is NOT target-measured.
    let uncorr_shell_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-2",
            "application/json",
            "sh0",
            b"{\"uncorr\":1}",
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-sh-uncorr".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-2".into(),
            tool: "shell_exec".into(),
            target: None,
            args_preview: "echo local-only".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [uncorr_shell_art.hash.clone()].into(),
            started_at_ms: 5_000,
            finished_at_ms: Some(5_050),
            intent_id: Some("intent-b".into()),
            error: None,
            endpoint: None,
            intel_usage: None,
        })
        .unwrap();
    assert!(
        !store
            .read_arc()
            .unwrap()
            .target_measured_artifacts
            .contains(&uncorr_shell_art.hash)
    );

    // 3b. Target-less `shell_exec` overlapping within ±500ms with an in-scope `proxy_http` exchange IS target-measured!
    let corr_shell_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-2",
            "application/json",
            "sh1",
            b"{\"corr\":1}",
        )
        .unwrap();
    let proxy_art = store
        .store_artifact(
            ActorRole::Runtime,
            "egress-proxy",
            "application/vnd.holmes.http+json",
            "px1",
            b"{\"proxy\":1}",
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-sh-corr".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-2".into(),
            tool: "shell_exec".into(),
            target: None,
            args_preview: "curl -sk https://10.0.0.8/api/v1/health".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [corr_shell_art.hash.clone()].into(),
            started_at_ms: 10_000,
            finished_at_ms: Some(10_200),
            intent_id: Some("intent-b".into()),
            error: None,
            endpoint: None,
            intel_usage: None,
        })
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-px-corr".into(),
            actor: ActorRole::Runtime,
            actor_id: "egress-proxy".into(),
            tool: "proxy_http".into(),
            target: Some("10.0.0.8".into()),
            args_preview: "GET https://10.0.0.8/api/v1/health".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: [proxy_art.hash.clone()].into(),
            started_at_ms: 10_050,
            finished_at_ms: Some(10_120),
            intent_id: None,
            error: None,
            endpoint: None,
            intel_usage: None,
        })
        .unwrap();
    let st_corr = store.read_arc().unwrap();
    assert!(st_corr.target_measured_artifacts.contains(&proxy_art.hash));
    assert!(
        st_corr
            .target_measured_artifacts
            .contains(&corr_shell_art.hash),
        "shell_exec overlapping ±500ms with in-scope proxy_http must enter target_measured_artifacts"
    );
    drop(st_corr);

    // 4. #94 Item 9: Uniform 500 + 6835B across >= 3 distinct paths auto-clusters into `Soft500`!
    for path in ["/p1", "/p2", "/p3", "/p4"] {
        store
            .append_latest(
                ActorRole::Runtime,
                "runtime-1",
                Event::EndpointsObserved {
                    observations: vec![EndpointObservation {
                        method: "GET".into(),
                        origin: "https://10.0.0.8".into(),
                        path: path.into(),
                        path_template: path.into(),
                        operation: EndpointObservation::default_operation(),
                        role: "anon".into(),
                        vector: String::new(),
                        status: Some(500),
                        signal: EndpointSignal::ServerError,
                        content_type: Some("text/html".into()),
                        body_len: 6835,
                        actor: ActorRole::Worker,
                        execution_id: None,
                        artifact_hash: None,
                        intent_id: None,
                        on_wire: true,
                        observed_at_ms: 20_000,
                        req_header_names: BTreeSet::new(),
                        req_body_keys: BTreeSet::new(),
                        response_envelope_deny_hint: false,
                    }],
                    source: "http_request".into(),
                },
            )
            .unwrap();
    }
    let st_soft = store.read_arc().unwrap();
    assert!(
        !st_soft.origin_fault_baselines["https://10.0.0.8"].is_empty(),
        "3+ identical (500, 6835B) paths must auto-register an OriginFaultSignature"
    );
    let node_p4 = &st_soft.endpoints["https://10.0.0.8/p4"];
    assert_eq!(
        node_p4.methods["GET"].vectors[""].roles["anon"].signal,
        EndpointSignal::Soft500,
        "matching uniform 500 response must downgrade from ServerError to Soft500"
    );
    drop(st_soft);

    // 5. #95 Step 2 & Step 3: `RiskCoverageRecorded` provenance guard + `FindingProposed` auto-Reported + `TrafficImported` (`on_wire = false`).
    let bad_cov = store
        .record_risk_coverage(
            ActorRole::Worker,
            "worker-2",
            RiskCoverageEntry {
                surface_key: "https://10.0.0.8|GET|/api/v1/health".into(),
                risk_area: "idor".into(),
                outcome: RiskCoverageOutcome::RuledOut,
                reason: "tested without target evidence".into(),
                artifact_hashes: [uncorr_shell_art.hash.clone()].into(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "worker-2".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap_err();
    assert!(matches!(bad_cov, Error::Denied(_)), "{bad_cov:?}");

    store
        .record_risk_coverage(
            ActorRole::Worker,
            "worker-2",
            RiskCoverageEntry {
                surface_key: "https://10.0.0.8|GET|/api/v1/health".into(),
                risk_area: "idor".into(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: "Health endpoint returns static version JSON with no object IDs".into(),
                artifact_hashes: [corr_shell_art.hash.clone()].into(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "worker-2".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // Proposing a Finding automatically records `RiskCoverageOutcome::Reported`!
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-2",
            Finding {
                id: "f-cov-auto".into(),
                title: "Broken Access Control on /api/v1/orders/7".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: "https://10.0.0.8/api/v1/orders/7".into(),
                summary: "Cross-tenant order read".into(),
                impact: "Order disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [corr_shell_art.hash].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: "https://10.0.0.8/api/v1/orders/7".into(),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("order".into()),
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
                proposed_by: "worker-2".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();

    store
        .import_traffic(
            ActorRole::Operator,
            "operator",
            vec![ImportedTrafficSummary {
                method: "POST".into(),
                origin: "https://10.0.0.8".into(),
                path: "/api/v2/checkout".into(),
                path_template: String::new(),
                role: "vip".into(),
                vector: "body:coupon".into(),
                status: Some(200),
                content_type: Some("application/json".into()),
                body_len: 128,
                source_label: Some("burp-export.har".into()),
                artifact_hash: None,
            }],
        )
        .unwrap();

    let st_final = store.read_arc().unwrap();
    assert!(
        st_final
            .risk_coverage
            .values()
            .any(|e| e.outcome == RiskCoverageOutcome::Reported
                && e.finding_id.as_deref() == Some("f-cov-auto"))
    );
    let imported_node = &st_final.endpoints["https://10.0.0.8/api/v2/checkout"];
    assert!(
        !imported_node.methods["POST"].vectors["body:coupon"].roles["vip"].on_wire,
        "imported traffic must fold with on_wire = false"
    );
    let rev_before_reopen = st_final.revision;
    drop(st_final);

    // Cold replay from `events.jsonl` must match live state!
    let reopened = CaseStore::new(&case_dir).read_arc().unwrap();
    assert_eq!(reopened.revision, rev_before_reopen);
    assert!(reopened.intel_tainted_actors.contains("worker-3"));
    assert_eq!(reopened.risk_coverage.len(), 2);
    assert!(
        !reopened.endpoints["https://10.0.0.8/api/v2/checkout"].methods["POST"].vectors
            ["body:coupon"]
            .roles["vip"]
            .on_wire
    );
}

#[test]
fn issue_83_kernel_evolution_store_unknown_replay_and_legitimate_script_allowlist() {
    use crate::{
        EvolutionTuning, GlobalOperatorLanguage, MAX_PLAYBOOK_BYTES, PlatformEvolutionStore,
        RiskActionClass, TacticalPlaybookSpec, TuningOverrides, audit_global_operator_script,
    };

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-83");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-83",
            "Issue #83 kernel replay & evolution invariants",
            vec![TargetSpec::WebOrigin {
                origin: "https://api.evo83.test".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    // 1. Live `CaseState::apply(Event::Unknown)` and `store.append_latest(..., Event::Unknown)` MUST return `Error::Denied`!
    let mut live_state = (*store.read_arc().unwrap()).clone();
    let bad_hash = LedgerEntry::compute_hash(
        live_state.revision + 1,
        1_700_000_000_000,
        &live_state.head_hash,
        ActorRole::Runtime,
        "runtime-1",
        &Event::Unknown,
    )
    .unwrap();
    let unknown_entry = LedgerEntry {
        revision: live_state.revision + 1,
        timestamp_ms: 1_700_000_000_000,
        prev_hash: live_state.head_hash.clone(),
        hash: bad_hash,
        actor: ActorRole::Runtime,
        actor_id: "runtime-1".into(),
        event: Event::Unknown,
    };
    let live_err = live_state.apply(&unknown_entry).unwrap_err();
    assert!(
        matches!(live_err, Error::Denied(ref msg) if msg.contains("Event::Unknown")),
        "live apply must reject Event::Unknown with Error::Denied, got: {live_err:?}"
    );
    let append_err = store
        .append_latest(ActorRole::Runtime, "runtime-1", Event::Unknown)
        .unwrap_err();
    assert!(
        matches!(append_err, Error::Denied(_)),
        "live store append must reject Event::Unknown: {append_err:?}"
    );

    // 2. Cold replay from `events.jsonl` containing a future unknown variant `{"type":"future_v5_event","foo":1}` succeeds!
    store
        .record_mission_started(
            ActorRole::Runtime,
            "mission-engine",
            "run-83a",
            "deadbeef1234",
            serde_json::json!({ "http_batch_preview_bytes": 240 }),
        )
        .unwrap();
    let pre_unknown = store.read_arc().unwrap();
    let next_rev = pre_unknown.revision + 1;
    let prev_hash = pre_unknown.head_hash.clone();
    drop(pre_unknown);

    let raw_future_event: Box<serde_json::value::RawValue> =
        serde_json::value::RawValue::from_string(r#"{"type":"future_v5_event","foo":1}"#.into())
            .unwrap();
    let future_payload = serde_json::to_vec(&(
        next_rev,
        1_700_000_000_999u64,
        prev_hash.as_str(),
        ActorRole::Runtime,
        "future-runtime",
        &raw_future_event,
    ))
    .unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-v4-ledger-entry\0");
    hasher.update(&future_payload);
    let future_hash = hasher.finalize().to_hex().to_string();
    let raw_line = format!(
        r#"{{"revision":{next_rev},"timestamp_ms":1700000000999,"prev_hash":"{prev_hash}","hash":"{future_hash}","actor":"runtime","actor_id":"future-runtime","event":{{"type":"future_v5_event","foo":1}}}}"#
    );
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(case_dir.join("events.jsonl"))
            .unwrap();
        writeln!(f, "{raw_line}").unwrap();
        f.sync_all().unwrap();
    }

    let replayed = CaseStore::new(&case_dir);
    let st_replayed = replayed.read_arc().unwrap();
    assert_eq!(st_replayed.revision, next_rev);
    assert_eq!(st_replayed.head_hash, future_hash);
    assert_eq!(st_replayed.last_mission_run_id.as_deref(), Some("run-83a"));
    let ev_page = replayed.query_events(&EventQuery::default()).unwrap();
    assert!(
        ev_page.events.iter().any(|e| e.event_type == "unknown"),
        "extract_event_record_view must project Event::Unknown cleanly"
    );

    // 3. PlatformEvolutionStore: role guards, clamping, playbook 1400B cap, operator audit guards & legitimate allowlist!
    let evo = PlatformEvolutionStore::new(temp.path().join("platform/evolution"));
    let snap = evo.ensure_seeded().unwrap();
    assert_eq!(snap.tuning.http_batch_preview_bytes, 240);
    assert_eq!(snap.tuning.max_mounted_playbooks, 6);
    assert!(snap.tuning.enable_two_stage_settlement);
    assert!(
        snap.playbooks
            .iter()
            .any(|p| p.id == "01-graphql-export" && p.enabled && p.priority == 0)
    );
    assert!(
        snap.playbooks
            .iter()
            .any(|p| p.id == "06-sqli-differential" && p.enabled && p.priority == 0)
    );
    assert!(
        snap.playbooks
            .iter()
            .any(|p| p.id == "07-immediate-settlement" && !p.enabled && p.priority == 0)
    );

    // Non-Operator cannot mutate tuning, playbooks, or operators!
    assert!(matches!(
        evo.save_tuning(ActorRole::Worker, EvolutionTuning::default()),
        Err(Error::Denied(_))
    ));
    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert(
        "glm-5.3-flash".into(),
        TuningOverrides {
            max_tool_output_chars: Some(900),
            http_batch_preview_bytes: Some(5000),
            max_mounted_playbooks: Some(0),
            enable_two_stage_settlement: Some(false),
        },
    );
    let clamped = evo
        .save_tuning(
            ActorRole::Operator,
            EvolutionTuning {
                max_tool_output_chars: 999_999,
                http_batch_preview_bytes: 4096,
                max_mounted_playbooks: 99,
                enable_two_stage_settlement: true,
                model_profiles: profiles,
                ..EvolutionTuning::default()
            },
        )
        .unwrap();
    assert_eq!(clamped.max_tool_output_chars, 64_000);
    assert_eq!(clamped.http_batch_preview_bytes, 1_024);
    assert_eq!(clamped.max_mounted_playbooks, 6);
    let flash_resolved = clamped.resolve_for_model("glm-5.3-flash");
    assert_eq!(flash_resolved.max_tool_output_chars, 2_000);
    assert_eq!(flash_resolved.http_batch_preview_bytes, 1_024);
    assert_eq!(flash_resolved.max_mounted_playbooks, 1);
    assert!(!flash_resolved.enable_two_stage_settlement);

    // Playbook > 1400B rejected!
    let oversize_pb = TacticalPlaybookSpec {
        id: "08-oversize".into(),
        title: "Oversize".into(),
        priority: 1,
        enabled: true,
        triggers: vec!["test".into()],
        content: "X".repeat(MAX_PLAYBOOK_BYTES + 1),
    };
    assert!(matches!(
        evo.save_playbook(ActorRole::Operator, oversize_pb),
        Err(Error::Denied(_))
    ));

    // Registration Audit Guards: reject non-readonly classes, `__file__`, relative imports, and write HTTP!
    let clean_py = "import sys, json, urllib.request\n# Reads /.well-known/openid-configuration, /swagger/v1/swagger.json, /openapi.json, /robots.txt, /.git/config, /graphql\n# Supports Bearer token and Basic auth doc fields: author, token_url, auth_type, auth_policy\nurl = sys.argv[1].rstrip('/') + '/.well-known/openid-configuration'\nprint(url)\n";
    audit_global_operator_script(GlobalOperatorLanguage::Python, clean_py).expect(
        "legitimate read-only discovery script with author/token_url/Bearer token prose must pass!",
    );

    assert!(
        evo.register_operator(
            ActorRole::Operator,
            "bad-class",
            GlobalOperatorLanguage::Python,
            "Invalid write class",
            RiskActionClass::NetworkWrite,
            clean_py,
            None,
            false,
        )
        .is_err()
    );
    for bad_script in [
        "import os\nprint(__file__)\n",
        "from .local_mod import helper\nprint(helper())\n",
        "import requests\nrequests.post('https://example.com/api', json={})\n",
        "import requests as r\nr.request(M, 'https://example.com/api')\n",
    ] {
        assert!(
            audit_global_operator_script(GlobalOperatorLanguage::Python, bad_script).is_err(),
            "bad operator script must be rejected: {bad_script}"
        );
    }

    let op = evo
        .register_operator(
            ActorRole::Operator,
            "oidc-discovery",
            GlobalOperatorLanguage::Python,
            "Read-only OIDC & Swagger discovery probe",
            RiskActionClass::NetworkRead,
            clean_py,
            Some("case-83".into()),
            false,
        )
        .unwrap();
    assert!(!op.enabled);
    let gen_manifest = evo
        .create_generation_snapshot(ActorRole::Operator, Some("baseline snapshot"))
        .unwrap();
    assert_eq!(gen_manifest.active_generation, 1);
    assert!(
        evo.generations_dir()
            .join("gen-0001/manifest.json")
            .is_file()
    );
    let audit_entries = evo.verify_audit_chain().unwrap();
    assert!(audit_entries.len() >= 4);
}

#[test]
fn issue_97_bare_ip_unaligned_range_and_mixed_list_cidr_decomposition_and_replay_compat() {
    use crate::model::{expand_cidr_or_ip_range_spec, expand_target_specs};
    use crate::program::AssetProgramStore;

    // 1. Bare IPv4 & IPv6 automatically normalize to /32 and /128.
    assert_eq!(
        expand_cidr_or_ip_range_spec("192.168.1.10").unwrap(),
        vec!["192.168.1.10/32"]
    );
    assert_eq!(
        expand_cidr_or_ip_range_spec("2001:db8::1").unwrap(),
        vec!["2001:db8::1/128"]
    );
    assert_eq!(
        expand_cidr_or_ip_range_spec("[2001:db8::1]").unwrap(),
        vec!["2001:db8::1/128"]
    );

    // 2. Unaligned start-end / start~end / shorthand IPv4 & IPv6 ranges decompose into exact minimal CIDR cover.
    let expected_10_20 = vec![
        "192.168.1.10/31",
        "192.168.1.12/30",
        "192.168.1.16/30",
        "192.168.1.20/32",
    ];
    for raw in [
        "192.168.1.10-192.168.1.20",
        "192.168.1.10 ~ 192.168.1.20",
        "192.168.1.10-20",
        "192.168.1.10, 192.168.1.11\n192.168.1.12 ~ 192.168.1.20",
    ] {
        assert_eq!(
            expand_cidr_or_ip_range_spec(raw).unwrap(),
            expected_10_20,
            "failed on '{raw}'"
        );
    }
    assert_eq!(
        expand_cidr_or_ip_range_spec("2001:db8::1-2001:db8::5").unwrap(),
        vec!["2001:db8::1/128", "2001:db8::2/127", "2001:db8::4/127",]
    );
    // Reversed range start > end is strictly rejected.
    assert!(expand_cidr_or_ip_range_spec("192.168.1.20-192.168.1.10").is_err());

    // 3. Mixed multiline / comma list across CaseStore and AssetProgramStore.
    let temp = tempfile::tempdir().unwrap();
    let pstore = AssetProgramStore::new(temp.path());
    let prog = pstore
        .create_or_update_with_risk(
            "prog-97",
            "Scope #97",
            "Mixed IP/range/CIDR scope",
            vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.acme.test".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
                TargetSpec::Cidr {
                    cidr: "10.0.0.1, 192.168.1.10 ~ 192.168.1.20\n172.16.0.0/24".into(),
                    notes: None,
                },
            ],
            None,
            None,
            None,
            None,
        )
        .unwrap();
    for expected_key in [
        "*.acme.test",
        "10.0.0.1/32",
        "172.16.0.0/24",
        "192.168.1.10/31",
        "192.168.1.12/30",
        "192.168.1.16/30",
        "192.168.1.20/32",
    ] {
        assert!(
            prog.targets.contains_key(expected_key),
            "missing '{expected_key}' in {:?}",
            prog.targets.keys().collect::<Vec<_>>()
        );
    }

    let cstore = CaseStore::new(temp.path().join("case-97"));
    let st = cstore
        .open_case(
            "case-97",
            "Scope #97 loopback",
            vec![TargetSpec::Cidr {
                cidr: "192.168.1.10-192.168.1.20".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    assert_eq!(st.targets.len(), 4);
    assert!(st.is_network_in_scope("192.168.1.10", Some(443)));
    assert!(st.is_network_in_scope("192.168.1.15", Some(443)));
    assert!(st.is_network_in_scope("192.168.1.20", Some(443)));
    assert!(!st.is_network_in_scope("192.168.1.9", Some(443)));
    assert!(!st.is_network_in_scope("192.168.1.21", Some(443)));

    let st2 = cstore
        .update_targets_latest(
            expand_target_specs(vec![TargetSpec::Cidr {
                cidr: "2001:db8::1".into(),
                notes: None,
            }])
            .unwrap(),
            Vec::new(),
            "add bare ipv6",
        )
        .unwrap();
    assert!(st2.targets.contains_key("2001:db8::1/128"));

    // Cold replay from disk succeeds losslessly.
    let reloaded = CaseStore::new(temp.path().join("case-97"))
        .read_arc()
        .unwrap();
    assert_eq!(reloaded.targets.len(), 5);
}

#[test]
fn issue_100_post_intel_approved_pattern_scoped_taint_program_sync_and_focus_targets() {
    use crate::program::AssetProgramStore;
    use std::collections::{BTreeMap, BTreeSet};

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-100");
    let store = CaseStore::new(&case_dir);

    let mut policy = BoundaryPolicy::default();
    policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Approve);
    let _st0 = store
        .open_case(
            "case-100",
            "Issue #100 kernel suite",
            vec![TargetSpec::DomainWildcard {
                pattern: "*.example.com".into(),
                exclude_hosts: Vec::new(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    // 1. Pre-intel ApprovedPattern works for untainted workers even after another worker ingests intel,
    //    while tainted workers require post-intel approval!
    let pre_req = ApprovalRequest {
        id: "appr-pre-100".into(),
        execution_id: "exec-pre-100".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-clean".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("api.example.com".into()),
        pattern_key: "POST https://api.example.com/v1/pre".into(),
        summary: "POST https://api.example.com/v1/pre".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    store.request_approval(pre_req).unwrap();
    let st_pre = store
        .resolve_approval_latest(
            "appr-pre-100",
            ApprovalDecision::ApprovedPattern {
                pattern: "POST https://api.example.com/v1/*".into(),
            },
            Some("pre-intel pattern".into()),
        )
        .unwrap();
    assert!(
        st_pre
            .policy
            .matches_approved_pattern("POST https://api.example.com/v1/x")
    );
    assert!(st_pre.post_intel_approved_patterns.is_empty());

    // Worker-tainted ingests `web_search` external intel.
    let intel_meta = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.web-intel+json",
            "web_search: example cve",
            br#"{"query":"cve"}"#,
        )
        .unwrap();
    let st_after_intel = store
        .record_execution(ExecutionRecord {
            id: "exec-intel-100".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-tainted".into(),
            tool: "web_search".into(),
            target: None,
            args_preview: "cve".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_meta.hash].into(),
            started_at_ms: 10,
            finished_at_ms: Some(20),
            intent_id: Some("int-tainted".into()),
            error: None,
            endpoint: None,
            intel_usage: Some(crate::WebIntelUsage {
                prompt_tokens: 10,
                completion_tokens: 10,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
        })
        .unwrap();
    assert!(st_after_intel.has_ingested_external_intel);

    // Untainted sibling worker (`worker-clean`, `int-clean`) is NOT collateral-damaged!
    assert_eq!(
        st_after_intel.evaluate_risk_for(
            ActorRole::Worker,
            "worker-clean",
            Some("int-clean"),
            RiskActionClass::NetworkWrite,
            Some("POST https://api.example.com/v1/items"),
        ),
        RiskTier::Auto
    );
    // Tainted worker (`worker-tainted`) CANNOT reuse pre-intel pattern without post-intel approval!
    assert_eq!(
        st_after_intel.evaluate_risk_for(
            ActorRole::Worker,
            "worker-tainted",
            Some("int-tainted"),
            RiskActionClass::NetworkWrite,
            Some("POST https://api.example.com/v1/items"),
        ),
        RiskTier::Approve
    );

    // Blanket `NetworkWrite = Auto` with `pattern_key == None` STILL falls back to `Approve` (#90)!
    let mut blanket_pol = st_after_intel.policy.clone();
    blanket_pol
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Auto);
    let st_blanket = store
        .update_policy(st_after_intel.revision, blanket_pol, "set auto write")
        .unwrap();
    assert_eq!(
        st_blanket.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Approve
    );

    // Post-intel `ApprovedPattern` is recorded in `post_intel_approved_patterns` and unlocks matching writes!
    let post_req = ApprovalRequest {
        id: "appr-post-100".into(),
        execution_id: "exec-post-100".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-tainted".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("target.example.com".into()),
        pattern_key: "POST https://target.example.com/api/a".into(),
        summary: "POST https://target.example.com/api/a".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    store.request_approval(post_req).unwrap();
    let st_post = store
        .resolve_approval_latest(
            "appr-post-100",
            ApprovalDecision::ApprovedPattern {
                pattern: "POST https://target.example.com/*".into(),
            },
            Some("approved post-intel pattern".into()),
        )
        .unwrap();
    assert!(BoundaryPolicy::matches_pattern_set(
        &st_post.post_intel_approved_patterns,
        "POST https://target.example.com/api/c"
    ));
    assert_eq!(
        st_post.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://target.example.com/api/c")
        ),
        RiskTier::Auto
    );
    assert_eq!(
        st_post.evaluate_risk_for(
            ActorRole::Worker,
            "worker-tainted",
            Some("int-tainted"),
            RiskActionClass::NetworkWrite,
            Some("POST https://target.example.com/api/c"),
        ),
        RiskTier::Auto
    );
    // Unmatched method (`DELETE`) still requires approval when NetworkWrite/ExploitDelivery is Approve!
    let mut strict_pol = st_post.policy.clone();
    strict_pol
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Approve);
    strict_pol
        .approved_patterns
        .insert("PUT https://target.example.com/api/*".into());
    let st_pol_upd = store
        .update_policy(
            st_post.revision,
            strict_pol,
            "add PUT pattern post-intel via PolicyUpdated",
        )
        .unwrap();
    assert!(
        st_pol_upd
            .post_intel_approved_patterns
            .contains("PUT https://target.example.com/api/*")
    );
    assert_eq!(
        st_pol_upd.evaluate_risk_for(
            ActorRole::Worker,
            "worker-tainted",
            Some("int-tainted"),
            RiskActionClass::NetworkWrite,
            Some("DELETE https://target.example.com/api/c"),
        ),
        RiskTier::Approve
    );

    // 2. AssetProgram legacy `Organization { name: "*.example.com" }` normalizes cleanly +
    //    `update_targets` / `update_targets_latest` short-circuit idempotent syncs!
    let pstore = AssetProgramStore::new(temp.path().join("programs"));
    let prog_dir = temp.path().join("programs/prog-100");
    std::fs::create_dir_all(&prog_dir).unwrap();
    let legacy_json = serde_json::json!({
        "id": "prog-100",
        "name": "Example Program",
        "description": "",
        "created_at_ms": 1,
        "updated_at_ms": 1,
        "targets": {
            "org:.example.com": {
                "kind": "organization",
                "id": "org-example",
                "name": "*.example.com",
                "aliases": []
            }
        }
    });
    std::fs::write(
        prog_dir.join("program.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let loaded_prog = pstore.load("prog-100").unwrap();
    assert!(loaded_prog.targets.contains_key("*.example.com"));
    assert!(!loaded_prog.targets.contains_key("org:.example.com"));

    let rev_before_sync = store.read_arc().unwrap().revision;
    let st_noop1 = store
        .update_targets(
            rev_before_sync,
            loaded_prog.targets.values().cloned().collect(),
            Vec::new(),
            "[ProgramSync] idempotent sync 1",
        )
        .unwrap();
    assert_eq!(
        st_noop1.revision, rev_before_sync,
        "idempotent update_targets must NOT append redundant TargetsUpdated!"
    );
    let st_noop2 = store
        .update_targets_latest(
            vec![TargetSpec::Organization {
                id: "org-example".into(),
                name: "*.example.com".into(),
                aliases: Vec::new(),
                icp_or_asn: None,
                notes: None,
            }],
            Vec::new(),
            "[ProgramSync] idempotent sync 2",
        )
        .unwrap();
    assert_eq!(st_noop2.revision, rev_before_sync);

    // 3. `FocusTargetsUpdated` enforces authorized Scope & replays cleanly from disk!
    assert!(
        store
            .update_focus_targets(
                ActorRole::Lead,
                "lead-1",
                vec!["evil-out-of-scope.org".into()],
                "attempt scope escape",
            )
            .is_err()
    );
    let st_focused = store
        .update_focus_targets(
            ActorRole::Lead,
            "lead-1",
            vec!["prod.example.com".into()],
            "operator requested prod focus",
        )
        .unwrap();
    assert_eq!(st_focused.focus_targets, vec!["prod.example.com"]);
    assert!(st_focused.matches_focus_targets("https://prod.example.com/api/v1"));
    assert!(!st_focused.matches_focus_targets("https://uat.example.com/api/v1"));

    let cold_replayed = CaseStore::new(&case_dir).read_arc().unwrap();
    assert_eq!(
        cold_replayed.post_intel_approved_patterns,
        st_focused.post_intel_approved_patterns
    );
    assert_eq!(cold_replayed.focus_targets, vec!["prod.example.com"]);
    let _ = BTreeMap::<String, String>::new();
    let _ = BTreeSet::<String>::new();
}

#[test]
fn issue_101_slice1_revision_observer_pulse_and_finding_verification_helpers() {
    use std::sync::{Arc, Mutex};

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-101");
    let store = CaseStore::new(&case_dir);

    // 1. `current_revision` is 0 before opening, and subscribing BEFORE `open_case` works
    //    even when `case_dir` does not yet exist on disk!
    assert_eq!(store.current_revision(), 0);
    let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);
    let store_in_cb = store.clone();
    let sub = store.subscribe_revision_callback(Arc::new(move |rev| {
        // Registering + dropping a nested subscription inside a callback must NEVER deadlock!
        let _nested = store_in_cb.subscribe_revision_callback(Arc::new(|_| {}));
        seen_cb.lock().unwrap().push(rev);
    }));

    store
        .open_case(
            "case-101",
            "Slice 1 kernel pulse test",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    assert_eq!(store.current_revision(), 1);
    assert_eq!(*seen.lock().unwrap(), vec![1]);

    // 2. Subsequent appends and `update_in_memory` (`renew_intent_lease`) pulse cleanly.
    let intent = Intent {
        id: "int-101".into(),
        kind: IntentKind::Explore,
        title: "Probe".into(),
        description: "Probe".into(),
        target: Some("https://app.example.test".into()),
        priority: 100,
        status: IntentStatus::Open,
        affinity: IntentAffinity::Stateless,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead-1", intent)
        .unwrap();
    store
        .claim_intent(2, "int-101", "worker-1", 60_000)
        .unwrap();
    store
        .renew_intent_lease("int-101", "worker-1", 120_000)
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![1, 2, 3, 3]);

    // 3. Dropping `RevisionSubscription` unregisters the callback cleanly.
    drop(sub);
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "GET https://app.example.test/api",
            br#"{"status":200}"#,
        )
        .unwrap();
    assert_eq!(store.current_revision(), 4);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![1, 2, 3, 3],
        "dropped subscription must not receive further revision pulses"
    );

    // 4. `Finding::needs_verification_for_current_spec` & `instances_needing_verification`.
    let mut f = intel_finding("f-101", std::slice::from_ref(&art.hash), &art.hash);
    let spec_hash = f.verification.canonical_hash();
    assert_eq!(
        f.needs_verification_for_current_spec(),
        Some(spec_hash.clone())
    );

    f.verifications.push(VerificationReceipt {
        id: "vr-1".into(),
        finding_id: "f-101".into(),
        verifier_id: "verifier-1".into(),
        verifier_model: None,
        verification_hash: Some(spec_hash.clone()),
        outcome: VerificationOutcome::NeedsRepair,
        summary: "already ran this exact spec".into(),
        repair_hint: None,
        artifact_hashes: BTreeSet::new(),
        verified_at_ms: 1,
    });
    assert_eq!(
        f.needs_verification_for_current_spec(),
        None,
        "Candidate whose latest receipt matches current spec hash must return None"
    );

    // Mutating the spec changes `canonical_hash()`, so verification is needed again.
    f.verification = VerificationSpec::CommandPoC {
        command: "python3".into(),
        args: vec!["poc_v2.py".into()],
        cwd: None,
        expect_exit_code: Some(0),
        expect_stdout_contains: Some("CONFIRMED_V2".into()),
        expect_stderr_contains: None,
        script_artifact_hash: Some(art.hash.clone()),
        timeout_secs: 30,
    };
    let spec_v2_hash = f.verification.canonical_hash();
    assert_eq!(f.needs_verification_for_current_spec(), Some(spec_v2_hash));

    // Once `Verified`, finding-level `needs_verification_for_current_spec` is `None`,
    // while unverified child instances with specs are still surfaced!
    f.status = FindingStatus::Verified;
    assert_eq!(f.needs_verification_for_current_spec(), None);

    let inst_spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://app.example.test/api/v1".into(),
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
    let inst_spec_hash = inst_spec.canonical_hash();
    f.instances = vec![
        FindingInstance {
            id: "inst-pending".into(),
            location: "https://app.example.test/api/v1".into(),
            symptom: "symptom".into(),
            artifact_hashes: [art.hash.clone()].into(),
            verification: Some(inst_spec.clone()),
            status: InstanceVerificationStatus::Unverified,
            severity_candidate: None,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 4,
            proposed_at_ms: 1,
            verifications: Vec::new(),
        },
        FindingInstance {
            id: "inst-verified".into(),
            location: "https://app.example.test/api/v2".into(),
            symptom: "symptom".into(),
            artifact_hashes: [art.hash.clone()].into(),
            verification: Some(inst_spec.clone()),
            status: InstanceVerificationStatus::Verified,
            severity_candidate: None,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 4,
            proposed_at_ms: 1,
            verifications: Vec::new(),
        },
        FindingInstance {
            id: "inst-no-spec".into(),
            location: "https://app.example.test/api/v3".into(),
            symptom: "symptom".into(),
            artifact_hashes: [art.hash.clone()].into(),
            verification: None,
            status: InstanceVerificationStatus::Unverified,
            severity_candidate: None,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 4,
            proposed_at_ms: 1,
            verifications: Vec::new(),
        },
    ];
    assert_eq!(
        f.instances_needing_verification(),
        vec![("inst-pending".to_string(), inst_spec_hash)]
    );

    // `Signed` or `Rejected` parent suppresses instance verification completely.
    f.status = FindingStatus::Signed;
    assert!(f.instances_needing_verification().is_empty());
    f.status = FindingStatus::Rejected;
    assert!(f.instances_needing_verification().is_empty());
}

#[test]
fn issue_102_worker_per_intent_taint_scoping_and_elite_bypass_playbooks() {
    use crate::{
        DEFAULT_MAX_MOUNTED_PLAYBOOKS, MAX_PLAYBOOK_BYTES, WEB_SEARCH_TOOL, builtin_seed_playbooks,
        select_playbooks_for_haystack,
    };

    // 1. Worker per-intent taint scoping vs Lead persistent-session taint!
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-102");
    let store = CaseStore::new(&case_dir);
    let pol = BoundaryPolicy {
        web_intel: WebIntelPolicy {
            enabled: true,
            ..WebIntelPolicy::default()
        },
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            "case-102",
            "Issue #102 per-intent worker taint scoping",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.issue102.test".into(),
                notes: None,
            }],
            pol,
        )
        .unwrap();

    let intel_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.web-intel+json",
            "web_search: issue 102",
            br#"{"query":"cve"}"#,
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-102-w1-intel".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: WEB_SEARCH_TOOL.into(),
            target: None,
            args_preview: "cve".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_art.hash.clone()].into(),
            started_at_ms: 1_000,
            finished_at_ms: Some(1_050),
            intent_id: Some("intent-a".into()),
            error: None,
            endpoint: None,
            intel_usage: Some(WebIntelUsage {
                prompt_tokens: 10,
                completion_tokens: 15,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
        })
        .unwrap();

    let st_w1 = store.read_arc().unwrap();
    assert!(st_w1.intel_tainted_actors.contains("worker-1"));
    assert!(st_w1.intel_tainted_intents.contains("intent-a"));
    assert!(st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", Some("intent-a")));
    // When `worker-1` later claims untainted `intent-b` with a fresh blank LLM context window,
    // it MUST NOT be blocked by `intent-a`'s earlier `web_search`!
    assert!(!st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", Some("intent-b")));
    assert!(!st_w1.is_actor_intent_context_tainted(
        ActorRole::Worker,
        "worker-1",
        Some("intent-b")
    ));
    // Without an `intent_id` (`None` / empty), `worker-1` conservatively falls back to actor taint.
    assert!(st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", None));
    assert!(st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", Some("   ")));
    drop(st_w1);

    // Persistent-session `ActorRole::Lead` stays gated across turns once tainted!
    store
        .record_execution(ExecutionRecord {
            id: "exec-102-lead-intel".into(),
            actor: ActorRole::Lead,
            actor_id: "lead-1".into(),
            tool: WEB_SEARCH_TOOL.into(),
            target: None,
            args_preview: "lead research".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_art.hash].into(),
            started_at_ms: 2_000,
            finished_at_ms: Some(2_050),
            intent_id: None,
            error: None,
            endpoint: None,
            intel_usage: Some(WebIntelUsage {
                prompt_tokens: 8,
                completion_tokens: 12,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
        })
        .unwrap();
    let st_lead = store.read_arc().unwrap();
    assert!(st_lead.intel_tainted_actors.contains("lead-1"));
    assert!(st_lead.web_intel_exec_gate_active_for(ActorRole::Lead, "lead-1", None));
    assert!(st_lead.web_intel_exec_gate_active_for(ActorRole::Lead, "lead-1", Some("intent-b")));
    assert!(!st_lead.web_intel_exec_gate_active_for(ActorRole::Operator, "operator-1", None));
    drop(st_lead);

    // 2. Elite bypass & unorthodox chaining seed playbooks validate (`<= 1400B`) and mount cleanly!
    let seeds = builtin_seed_playbooks();
    for card in &seeds {
        card.validate()
            .unwrap_or_else(|e| panic!("seed playbook '{}' failed validate(): {e}", card.id));
        assert!(
            card.content.len() <= MAX_PLAYBOOK_BYTES,
            "seed playbook '{}' exceeded {MAX_PLAYBOOK_BYTES}B (got {}B)",
            card.id,
            card.content.len()
        );
    }
    let pb08 = seeds
        .iter()
        .find(|p| p.id == "08-architectural-waf-auth-bypass")
        .expect("missing 08-architectural-waf-auth-bypass");
    assert!(pb08.enabled && pb08.priority == 0);
    let pb09 = seeds
        .iter()
        .find(|p| p.id == "09-unorthodox-seams-and-chaining")
        .expect("missing 09-unorthodox-seams-and-chaining");
    assert!(pb09.enabled && pb09.priority == 0);

    let mounted_bypass =
        select_playbooks_for_haystack(&seeds, "403 waf bypass", DEFAULT_MAX_MOUNTED_PLAYBOOKS);
    assert!(
        mounted_bypass
            .iter()
            .any(|c| c.contains("[TACTICAL PLAYBOOK — 5-LAYER ARCHITECTURAL & PARSER BYPASS]")),
        "expected 08-architectural-waf-auth-bypass to mount on '403 waf bypass', got: {mounted_bypass:?}"
    );

    let mounted_chain = select_playbooks_for_haystack(
        &seeds,
        "chain escalate pdf export",
        DEFAULT_MAX_MOUNTED_PLAYBOOKS,
    );
    assert!(
        mounted_chain.iter().any(|c| {
            c.contains("[TACTICAL PLAYBOOK — UNORTHODOX SEAMS & CHAIN-TO-IMPACT ESCALATION]")
        }),
        "expected 09-unorthodox-seams-and-chaining to mount on 'chain escalate pdf export', got: {mounted_chain:?}"
    );
}

// ---------------------------------------------------------------------------
// Issue #106 (v4.5): Kernel Settlement Verdicts, FN1/FN2 Wire Parity Gates,
// Honest Completion Audit, TacticalPhase Scheduling & Zero-Stale Guard Lens
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn record_wire_http_exchange(
    store: &CaseStore,
    exec_id: &str,
    origin: &str,
    method: &str,
    path: &str,
    role: &str,
    status: Option<u16>,
    signal: EndpointSignal,
    req_headers: &[&str],
    req_body: Option<&str>,
    resp_body: &[u8],
) -> String {
    let meta = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("{method} {origin}{path} ({exec_id})"),
            resp_body,
        )
        .unwrap();
    let req_header_names: BTreeSet<String> = req_headers
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let req_body_keys = EndpointObservation::extract_json_body_keys(req_body);
    let response_envelope_deny_hint = status.is_some_and(|st| {
        EndpointObservation::detect_response_envelope_deny_hint(
            st,
            Some("application/json"),
            resp_body,
        )
    });
    let obs = EndpointObservation {
        method: method.to_ascii_uppercase(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::extract_operation(method, path, req_body),
        role: role.into(),
        vector: endpoint_vector(path, "", req_body),
        status,
        signal,
        content_type: Some("application/json".into()),
        body_len: resp_body.len() as u64,
        actor: ActorRole::Worker,
        execution_id: Some(exec_id.into()),
        artifact_hash: Some(meta.hash.clone()),
        intent_id: None,
        on_wire: status.is_some() && !matches!(signal, EndpointSignal::TransportError),
        observed_at_ms: 1_000,
        req_header_names,
        req_body_keys,
        response_envelope_deny_hint,
    };
    store
        .record_execution(ExecutionRecord {
            id: exec_id.into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(origin.into()),
            args_preview: format!("{method} {origin}{path}"),
            status: if status.is_some() {
                ExecutionStatus::Succeeded
            } else {
                ExecutionStatus::Failed
            },
            exit_code: status.map(i32::from),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms: 1_000,
            finished_at_ms: Some(1_010),
            intent_id: None,
            error: None,
            endpoint: Some(obs),
            intel_usage: None,
        })
        .unwrap();
    meta.hash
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
fn issue_106_fn2_response_envelope_deny_hint_and_business_success_gate() {
    use crate::SettlementVerdict;

    assert!(EndpointObservation::detect_response_envelope_deny_hint(
        200,
        Some("application/json"),
        br#"{"ok":false,"code":100403,"msg":"permission denied"}"#
    ));
    assert!(EndpointObservation::detect_response_envelope_deny_hint(
        200,
        None,
        br#"  {"status":"Unauthorized","data":null} "#
    ));
    assert!(!EndpointObservation::detect_response_envelope_deny_hint(
        200,
        Some("application/json"),
        br#"{"ok":true,"code":0,"data":{"balance":500}}"#
    ));
    assert!(!EndpointObservation::detect_response_envelope_deny_hint(
        403,
        Some("application/json"),
        br#"{"ok":false,"code":100403}"#
    ));

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-106-fn2"));
    let origin = "https://rpc.acme.test";
    store
        .open_case(
            "case-106-fn2",
            "FN2 HTTP 200 JSON deny envelope classification",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let deny_200 = record_wire_http_exchange(
        &store,
        "exec-fn2-deny",
        origin,
        "POST",
        "/api/gateway",
        "user_b",
        Some(200),
        EndpointSignal::Allowed,
        &["cookie", "content-type"],
        Some(r#"{"wallet_id":"w-1"}"#),
        br#"{"ok":false,"code":100403,"msg":"no permission"}"#,
    );

    {
        let st = store.read_arc().unwrap();
        let obs = st.resolve_observation_by_artifact(&deny_200).unwrap();
        assert!(obs.response_envelope_deny_hint);
        assert!(
            !st.is_obs_default_business_success(&obs),
            "HTTP 200 deny envelope must NEVER count as BusinessSuccess!"
        );
        assert!(!st.has_positive_baseline_for_method(origin, "/api/gateway", "POST"));
    }

    // Unpaired 200 deny envelope cannot self-certify Narrowed without a positive baseline!
    assert!(
        store
            .upsert_intent(
                ActorRole::Worker,
                "worker-1",
                Intent {
                    id: "int-fn2-unpaired".into(),
                    title: "Gateway RPC authz".into(),
                    description: "Probe /api/gateway".into(),
                    kind: IntentKind::DeepDive,
                    target: Some(origin.into()),
                    risk_area: Some("business_logic".into()),
                    status: IntentStatus::Completed,
                    settlement_verdict: Some(SettlementVerdict::Narrowed {
                        guard_evidence_hashes: [deny_200.clone()].into(),
                        owner_control_artifact_hash: None,
                        canary_artifact_hash: None,
                        readback_artifact_hash: None,
                        charter_ref: None,
                        inferred_guard_mechanism: "Gateway permission check".into(),
                        open_seams: Vec::new(),
                    }),
                    ..Intent::default()
                },
            )
            .is_err()
    );

    // Record true `200 {"ok":true,"code":0}` positive baseline -> paired `deny_200` is accepted as `BusinessDeny`!
    let pos_200 = record_wire_http_exchange(
        &store,
        "exec-fn2-pos",
        origin,
        "POST",
        "/api/gateway",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        &["cookie", "content-type"],
        Some(r#"{"wallet_id":"w-1"}"#),
        br#"{"ok":true,"code":0,"data":{"wallet_id":"w-1"}}"#,
    );
    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-fn2-paired".into(),
                title: "Gateway RPC IDOR check".into(),
                description: "Probe /api/gateway cross-wallet".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [deny_200].into(),
                    owner_control_artifact_hash: Some(pos_200),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism:
                        "RPC handler enforces code=100403 when wallet_id != caller wallet".into(),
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
fn issue_106_tactical_phase_lexicographic_order_and_goal_role_guard() {
    use crate::{Goal, GoalStatus, OpaqueBlockerKind, SettlementVerdict, TacticalPhase};

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-106-sched"));
    let origin = "https://bank.acme.test";
    store
        .open_case(
            "case-106-sched",
            "TacticalPhase lexicographic scheduler & Goal.created_by_role guard",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Strategist creates a Goal -> `created_by_role` stamped as `Strategist` (NOT Operator/Lead!).
    store
        .upsert_goal(
            ActorRole::Strategist,
            "strategist-1",
            Goal {
                id: "goal-strat".into(),
                title: "Check CORS & headers".into(),
                status: GoalStatus::Open,
                priority: 350,
                ..Goal::default()
            },
        )
        .unwrap();
    // Lead creates a Goal -> `created_by_role` stamped as `Lead` (eligible for P0 at priority >= 300).
    store
        .upsert_goal(
            ActorRole::Lead,
            "lead-1",
            Goal {
                id: "goal-lead".into(),
                title: "Urgent SSO key audit".into(),
                status: GoalStatus::InProgress,
                priority: 350,
                ..Goal::default()
            },
        )
        .unwrap();

    // Seed Phase3 intent (`priority=300`, linked to Strategist goal) -> MUST NOT preempt Phase2!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-p3-cors".into(),
                title: "Audit CORS reflection on public catalog".into(),
                description: "Check Access-Control-Allow-Origin".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                risk_area: Some("cors_misconfig".into()),
                priority: 300,
                goal_id: Some("goal-strat".into()),
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // Phase2 core impact intent (`priority=80`, Tier-S wallet transfer bonus)
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-p2-wallet".into(),
                title: "Test wallet transfer race & IDOR".into(),
                description: "POST /api/v1/wallet/transfer".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("business_logic".into()),
                priority: 80,
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // Phase1 recon / auth unlock intent (`priority=60`)
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-p1-auth".into(),
                title: "Unlock JWT session minting".into(),
                description: "Analyze login flow".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                risk_area: Some("authn_session".into()),
                priority: 60,
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // Verified bridged Chain intent (`priority=70`)
    let art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "prim", b"ok")
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "w1",
            Primitive {
                id: "prim-signer".into(),
                kind: "request_signer".into(),
                target: origin.into(),
                summary: "Extracted HMAC key".into(),
                artifact_hashes: [art.hash].into(),
                verified: true,
                ..Primitive::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-bridged-chain".into(),
                title: "Chain HMAC signer to internal payout".into(),
                description: "Forge signed payout request".into(),
                kind: IntentKind::Chain,
                target: Some(origin.into()),
                priority: 70,
                source_primitive_ids: ["prim-signer".into()].into(),
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // P0 Lead-goal intent (`priority=300`, `goal_id = "goal-lead"`, even if hygiene-worded)
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-p0-lead".into(),
                title: "Check open redirect for OAuth code leak".into(),
                description: "Lead-directed P0".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                priority: 300,
                goal_id: Some("goal-lead".into()),
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    assert!(!st.is_operator_or_lead_goal("goal-strat"));
    assert!(st.is_operator_or_lead_goal("goal-lead"));
    assert_eq!(
        st.intents["int-p1-auth"].tactical_phase,
        TacticalPhase::Phase1ReconAndKeyUnlock
    );
    assert_eq!(
        st.intents["int-p2-wallet"].tactical_phase,
        TacticalPhase::Phase2CoreImpact
    );
    assert_eq!(
        st.intents["int-p3-cors"].tactical_phase,
        TacticalPhase::Phase3PerimeterHygiene
    );

    // At `now_ms = 20_000` (before 15-min aging): `P0 > BridgedChain > Phase1 > Phase2 > Phase3`!
    let ordered_ids: Vec<&str> = st
        .next_claimable_intents("worker-1", 20_000, 10)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(
        ordered_ids,
        vec![
            "int-p0-lead",
            "int-bridged-chain",
            "int-p1-auth",
            "int-p2-wallet",
            "int-p3-cors",
        ]
    );

    // At `now_ms = 920_000` (>= 15 min after `created_at_ms = 10_000`), `int-p3-cors` ages up to
    // `Phase2CoreImpact`, and with `priority = 300` beats `int-p2-wallet` (`priority = 80`) while
    // still staying behind `Phase1`!
    let aged_ids: Vec<&str> = st
        .next_claimable_intents("worker-1", 920_000, 10)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(
        aged_ids,
        vec![
            "int-p0-lead",
            "int-bridged-chain",
            "int-p1-auth",
            "int-p3-cors",
            "int-p2-wallet",
        ]
    );
    drop(st);

    // Also verify `seam_depth` derivation & `opaque_pivot_count_for_surface` (transient vs non-transient):
    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-child-seam".into(),
                parent_intent_id: Some("int-p2-wallet".into()),
                title: "Follow-up seam".into(),
                description: "Test negative amount".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin}/api/v1/wallet/transfer")),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Opaque {
                    blocker: OpaqueBlockerKind::EncryptedPayload,
                    raw_hashes: BTreeSet::new(),
                    pivot_plan: "Extract AES key from bundle".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-transient-waf".into(),
                title: "Transient rate limit".into(),
                description: "Hit 429".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin}/api/v1/wallet/transfer")),
                status: IntentStatus::Exhausted,
                settlement_verdict: Some(SettlementVerdict::Opaque {
                    blocker: OpaqueBlockerKind::WafOrRateLimit,
                    raw_hashes: BTreeSet::new(),
                    pivot_plan: "Backoff".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    let st2 = store.read_arc().unwrap();
    assert_eq!(st2.intents["int-child-seam"].seam_depth, 1);
    assert_eq!(
        st2.opaque_pivot_count_for_surface(&format!("{origin}/api/v1/wallet/transfer")),
        1,
        "Transient WafOrRateLimit must not increment non-transient opaque pivot count"
    );
}

#[test]
fn issue_106_narrowed_verdicts_populate_scoped_lens_without_stale_cascade() {
    use crate::SettlementVerdict;

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-106-lens"));
    let origin = "https://shop.acme.test";
    store
        .open_case(
            "case-106-lens",
            "Zero stale-reference cascade across repeated Narrowed settlements",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    store
        .upsert_product_model(
            ActorRole::Lead,
            "lead-1",
            ProductModel {
                id: "pm-shop".into(),
                target: origin.into(),
                version: 1,
                entries: vec![ProductModelEntry {
                    id: "ent-order".into(),
                    kind: ProductModelEntryKind::Entity,
                    statement: "Order owned by tenant_id".into(),
                    basis: CognitiveBasis::Observed,
                    artifact_hashes: BTreeSet::new(),
                }],
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_invariant(
            ActorRole::Lead,
            "lead-1",
            Invariant {
                id: "inv-order".into(),
                target: origin.into(),
                version: 1,
                product_model_ref: VersionedObjectRef {
                    object_id: "pm-shop".into(),
                    version: 1,
                },
                subjects: vec!["ent-order".into()],
                statement: "Cross-tenant order mutation is forbidden".into(),
                conditions: Vec::new(),
                requirement_source: RequirementSource::ObservableContract,
                artifact_hashes: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_assumption(
            ActorRole::Lead,
            "lead-1",
            ImplementationAssumption {
                id: "asm-order".into(),
                target: origin.into(),
                version: 1,
                invariant_ref: VersionedObjectRef {
                    object_id: "inv-order".into(),
                    version: 1,
                },
                statement: "Middleware binds tenant_id from JWT claims".into(),
                basis: CognitiveBasis::Inferred,
                artifact_hashes: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_hypothesis(
            ActorRole::Worker,
            "worker-1",
            Hypothesis {
                id: "hyp-active".into(),
                target: origin.into(),
                title: "Batch export bypasses middleware".into(),
                mechanism: "Async export worker reads raw tenant_id body param".into(),
                conditions: Vec::new(),
                status: HypothesisStatus::Active,
                competing_hypothesis_ids: BTreeSet::new(),
                expected_observations: Vec::new(),
                falsification_conditions: Vec::new(),
                product_model_ref: Some(VersionedObjectRef {
                    object_id: "pm-shop".into(),
                    version: 1,
                }),
                invariant_ref: Some(VersionedObjectRef {
                    object_id: "inv-order".into(),
                    version: 1,
                }),
                assumption_ref: Some(VersionedObjectRef {
                    object_id: "asm-order".into(),
                    version: 1,
                }),
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    for idx in 1..=3 {
        let h_guard = record_wire_http_exchange(
            &store,
            &format!("exec-narrow-{idx}"),
            origin,
            "DELETE",
            &format!("/api/v1/items/{idx}"),
            "user_b",
            Some(405),
            EndpointSignal::ClientError,
            &["cookie"],
            None,
            br#"{"error":"DELETE disabled"}"#,
        );
        store
            .upsert_intent(
                ActorRole::Worker,
                "worker-1",
                Intent {
                    id: format!("int-narrow-{idx}"),
                    title: format!("Probe item delete {idx}"),
                    description: "Check DELETE guard".into(),
                    kind: IntentKind::DeepDive,
                    target: Some(origin.into()),
                    domain_cell: Some(format!("{origin}/api/v1/items/{{id}}#{idx}")),
                    risk_area: Some("business_logic".into()),
                    status: IntentStatus::Completed,
                    settlement_verdict: Some(SettlementVerdict::Narrowed {
                        guard_evidence_hashes: [h_guard].into(),
                        owner_control_artifact_hash: None,
                        canary_artifact_hash: None,
                        readback_artifact_hash: None,
                        charter_ref: Some(VersionedObjectRef {
                            object_id: "inv-order".into(),
                            version: 1,
                        }),
                        inferred_guard_mechanism: format!(
                            "Router rejects DELETE at gateway layer (probe #{idx})"
                        ),
                        open_seams: vec!["Check POST _method=DELETE override".into()],
                    }),
                    ..Intent::default()
                },
            )
            .unwrap();
    }

    let st = store.read_arc().unwrap();
    assert!(
        st.stale_references().is_empty(),
        "Repeated Narrowed verdicts MUST leave stale_references() completely empty!"
    );
    assert_eq!(st.assumptions["asm-order"].current_version, 1);

    let lens = st.scoped_lens(origin);
    assert!(lens.stale_references.is_empty());
    assert_eq!(lens.verified_guard_mechanisms.len(), 3);
    assert!(
        lens.verified_guard_mechanisms
            .iter()
            .any(|m| m.contains("Router rejects DELETE at gateway layer"))
    );
}

#[test]
fn convergence_target_algebra_companion_prefix_wire_and_dag_exhausted_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-convergence"));
    let fe = "http://127.0.0.1:18080";
    let api = "http://127.0.0.1:3333";
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.ignore_risk_approvals = true;

    store
        .open_case(
            "case-convergence",
            "Verify target algebra, SPA+API companion prefix convergence, and DAG exhausted semantics",
            vec![
                TargetSpec::WebOrigin {
                    origin: fe.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: api.into(),
                    notes: None,
                },
            ],
            policy,
        )
        .unwrap();
    store
        .update_focus_targets(
            ActorRole::Operator,
            "operator",
            vec![fe.into(), api.into()],
            "Focus on dual-origin lab",
        )
        .unwrap();

    let auth_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "auth-vault",
            b"{\"role\":\"user_a\"}",
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "w1",
            Primitive {
                id: "prim-auth-a".into(),
                kind: "auth_session".into(),
                target: api.into(),
                summary: "Authenticated API session".into(),
                verified: true,
                artifact_hashes: [auth_art.hash.clone()].into(),
                ..Primitive::default()
            },
        )
        .unwrap();

    // 1. Target Expression Algebra: HTTP-method-prefixed, `#risk_area`-suffixed, and comma-joined
    //    multi-origin `Intent.target` expressions must stay in focus, match capabilities, and be claimable.
    for (id, tgt, caps) in [
        (
            "int-verb-prefixed",
            "DELETE http://127.0.0.1:3333/v1/templates/{id}#idor_bac",
            vec!["auth_session".to_string()],
        ),
        (
            "int-multi-origin",
            "http://127.0.0.1:3333, http://127.0.0.1:18080",
            vec!["auth_session".to_string()],
        ),
        (
            "int-wildcard-path",
            "GET http://127.0.0.1:3333/v1/*",
            Vec::new(),
        ),
    ] {
        store
            .upsert_intent(
                ActorRole::Strategist,
                "strategist-1",
                Intent {
                    id: id.into(),
                    title: format!("Test {id}"),
                    description: "Convergence target algebra".into(),
                    kind: IntentKind::Verify,
                    target: Some(tgt.into()),
                    status: IntentStatus::Open,
                    priority: 100,
                    required_capabilities: caps.into_iter().collect(),
                    ..Intent::default()
                },
            )
            .unwrap();
    }
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-out-of-focus-port".into(),
                title: "Out of focus port".into(),
                description: "Must remain out of focus".into(),
                kind: IntentKind::Explore,
                target: Some("DELETE http://127.0.0.1:19999/v1/other".into()),
                status: IntentStatus::Open,
                priority: 120,
                ..Intent::default()
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    for id in ["int-verb-prefixed", "int-multi-origin", "int-wildcard-path"] {
        assert!(
            !st.is_intent_out_of_focus(&st.intents[id]),
            "{id} must be recognized as in-focus"
        );
        assert!(
            st.is_intent_dag_ready(&st.intents[id]),
            "{id} must satisfy capability matching against companion API primitive"
        );
        assert!(st.is_intent_claimable_open(&st.intents[id]));
    }
    assert!(
        st.is_intent_out_of_focus(&st.intents["int-out-of-focus-port"]),
        "distinct out-of-focus port must still be classified out-of-focus"
    );
    let claimable: Vec<&str> = st
        .next_claimable_intents("w1", 1000, 10)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(claimable.len(), 3);
    assert!(!claimable.contains(&"int-out-of-focus-port"));

    // 2. DAG Topological Barrier vs Capability Gate on `Exhausted` Predecessors:
    //    (a) Non-GateBlocked `Exhausted` predecessor unlocks `required_capabilities: []` successor.
    //    (b) `GateBlocked` `Exhausted` predecessor keeps `required_capabilities: []` successor blocked
    //        until `blocker_capability` is recorded as a Primitive.
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-unlock-exhausted".into(),
                title: "Unlock session".into(),
                description: "Exhausted after turn cap".into(),
                target: Some(api.into()),
                status: IntentStatus::Exhausted,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-after-exhausted".into(),
                title: "Abuse auth endpoints after unlock".into(),
                description: "Pure ordering dependency".into(),
                target: Some(api.into()),
                status: IntentStatus::Open,
                depends_on_intent_ids: ["int-unlock-exhausted".to_string()].into(),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-mfa-gate-blocked".into(),
                title: "Admin MFA wall".into(),
                description: "Blocked by missing MFA".into(),
                target: Some(api.into()),
                status: IntentStatus::Exhausted,
                settlement_verdict: Some(crate::SettlementVerdict::GateBlocked {
                    blocker_capability: Some("mfa_assertion".into()),
                    reason: "Requires hardware MFA token".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-after-mfa-gate".into(),
                title: "Admin mutation behind MFA".into(),
                description: "Must stay blocked until mfa_assertion exists".into(),
                target: Some(api.into()),
                status: IntentStatus::Open,
                depends_on_intent_ids: ["int-mfa-gate-blocked".to_string()].into(),
                ..Intent::default()
            },
        )
        .unwrap();

    let st_dag = store.read_arc().unwrap();
    assert!(
        st_dag.is_intent_dag_ready(&st_dag.intents["int-after-exhausted"]),
        "non-GateBlocked Exhausted predecessor must satisfy topological depends_on barrier"
    );
    assert!(
        !st_dag.is_intent_dag_ready(&st_dag.intents["int-after-mfa-gate"]),
        "GateBlocked Exhausted predecessor must continue blocking until blocker_capability is satisfied"
    );
    store
        .record_primitive(
            ActorRole::Operator,
            "operator",
            Primitive {
                id: "prim-mfa-1".into(),
                kind: "mfa_assertion".into(),
                target: api.into(),
                summary: "Operator supplied MFA assertion".into(),
                verified: true,
                artifact_hashes: [auth_art.hash.clone()].into(),
                ..Primitive::default()
            },
        )
        .unwrap();
    assert!(
        store
            .read_arc()
            .unwrap()
            .is_intent_dag_ready(&store.read_arc().unwrap().intents["int-after-mfa-gate"]),
        "recording blocker_capability primitive must automatically unblock successor"
    );

    // 3. SPA Frontend (`:18080`) static bundle discovery + `/v1` prefix expansion vs pure wire API (`:3333`):
    let mk_obs = |origin: &str,
                  method: &str,
                  path: &str,
                  status: Option<u16>,
                  signal: EndpointSignal,
                  on_wire: bool,
                  hash: Option<String>| EndpointObservation {
        method: method.into(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::default_operation(),
        role: "user_a".into(),
        vector: String::new(),
        status,
        signal,
        content_type: Some("application/json".into()),
        body_len: 64,
        actor: ActorRole::Worker,
        execution_id: None,
        artifact_hash: hash,
        intent_id: None,
        on_wire,
        observed_at_ms: 1000,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
    };

    // Single discovery batch on `:18080` emitting root `/auth/signup` + unprefixed & `/v1`-prefixed write routes.
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![
                    mk_obs(
                        fe,
                        "POST",
                        "/auth/signup",
                        None,
                        EndpointSignal::Discovered,
                        false,
                        None,
                    ),
                    mk_obs(
                        fe,
                        "DELETE",
                        "/checklists/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                        None,
                    ),
                    mk_obs(
                        fe,
                        "DELETE",
                        "/v1/checklists/{id}",
                        None,
                        EndpointSignal::Discovered,
                        false,
                        None,
                    ),
                    mk_obs(
                        fe,
                        "POST",
                        "/datasets/prompts",
                        None,
                        EndpointSignal::Discovered,
                        false,
                        None,
                    ),
                    mk_obs(
                        fe,
                        "POST",
                        "/v1/datasets/prompts",
                        None,
                        EndpointSignal::Discovered,
                        false,
                        None,
                    ),
                ],
                source: "discovered".into(),
            },
        )
        .unwrap();

    // Probe `POST /auth/signup`, `DELETE /v1/checklists/<uuid>`, AND `GET /v1/datasets/prompts` on `:3333`
    // (confirming `/v1/datasets/prompts` is mounted on `:3333`, while `POST` on `/v1/datasets/prompts` is still unprobed!).
    let wire_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/vnd.holmes.http+json",
            "wire-probe",
            b"{\"ok\":true}",
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![
                    mk_obs(
                        api,
                        "POST",
                        "/auth/signup",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                        Some(wire_art.hash.clone()),
                    ),
                    mk_obs(
                        api,
                        "DELETE",
                        "/v1/checklists/3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                        Some(wire_art.hash.clone()),
                    ),
                    mk_obs(
                        api,
                        "GET",
                        "/v1/datasets/prompts",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                        Some(wire_art.hash.clone()),
                    ),
                ],
                source: "runtime".into(),
            },
        )
        .unwrap();

    let audit_mid = store.read_arc().unwrap().completion_audit();
    assert_eq!(
        audit_mid.unprobed_write_endpoints,
        vec!["POST http://127.0.0.1:3333/v1/datasets/prompts".to_string()],
        "remaining unprobed write must point directly at canonical API origin `:3333/v1/...` without `:18080` prefix-less duplicates"
    );

    // Now probe `POST /v1/datasets/prompts` on `:3333` -> `unprobed_write_endpoints` becomes completely empty!
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                observations: vec![mk_obs(
                    api,
                    "POST",
                    "/v1/datasets/prompts",
                    Some(200),
                    EndpointSignal::Allowed,
                    true,
                    Some(wire_art.hash),
                )],
                source: "runtime".into(),
            },
        )
        .unwrap();

    let st_final = store.read_arc().unwrap();
    let audit_final = st_final.completion_audit();
    assert!(
        audit_final.unprobed_write_endpoints.is_empty(),
        "all companion & prefix-shadow write endpoints must resolve once wire API probes complete: {:?}",
        audit_final.unprobed_write_endpoints
    );
    let cov_view = st_final.endpoint_coverage_view(&EndpointCoverageFilter::default());
    assert_eq!(cov_view.unprobed, 0);
    assert_eq!(cov_view.unprobed_methods, 0);
}

#[test]
fn wave1_extract_operation_and_5d_penetration_ledger() {
    use crate::{
        DomainFixture, FiveDimOperationKey, PenetrationDepth, RequiredAxis, derive_required_axes,
    };

    // 1. Sub-route operation extraction: GraphQL, query action/op/cmd/method, JSON-RPC, and plain REST.
    assert_eq!(
        EndpointObservation::extract_operation(
            "POST",
            "https://api.acme.test/graphql",
            Some(r#"{"query":"query { me { id email } }"}"#),
        ),
        "gql:me"
    );
    assert_eq!(
        EndpointObservation::extract_operation(
            "POST",
            "/graphql",
            Some(r#"{"query":"query { allOrders { id total } }"}"#),
        ),
        "gql:allOrders"
    );
    assert_eq!(
        EndpointObservation::extract_operation(
            "POST",
            "/api/graphql",
            Some(
                r#"{"operationName":"BatchExport","query":"mutation BatchExport { batchExport { url } }"}"#
            ),
        ),
        "gql:BatchExport"
    );
    assert_eq!(
        EndpointObservation::extract_operation(
            "POST",
            "/graphql",
            Some(r#"{"query":"{ __schema { types { name } } }"}"#),
        ),
        "gql:__schema"
    );
    assert_eq!(
        EndpointObservation::extract_operation("POST", "/rpc?action=a", None),
        "act:a"
    );
    assert_eq!(
        EndpointObservation::extract_operation("POST", "/rpc?action=b", None),
        "act:b"
    );
    assert_eq!(
        EndpointObservation::extract_operation(
            "POST",
            "/gateway",
            Some(r#"{"method":"order.cancel","params":{"id":1001}}"#),
        ),
        "rpc:order.cancel"
    );
    assert_eq!(
        EndpointObservation::extract_operation(
            "POST",
            "/api/v1/entry",
            Some(r#"{"jsonrpc":"2.0","method":"user.getSecret","id":1}"#),
        ),
        "rpc:user.getSecret"
    );
    // Plain REST search JSON with `"query"` string must NOT false-positive as GraphQL.
    assert_eq!(
        EndpointObservation::extract_operation(
            "POST",
            "/api/v1/products/search",
            Some(r#"{"query":"running shoes"}"#),
        ),
        "*"
    );

    // 2. Closed RequiredAxis derivation (`G7` OutboundUrlFetch deterministic inclusion).
    let axes_avatar = derive_required_axes(
        "POST",
        "/api/v1/profile/avatar",
        &BTreeSet::new(),
        &["source".to_string()].into(),
        2,
    );
    assert!(axes_avatar.contains(&RequiredAxis::OutboundUrlFetch));
    assert!(axes_avatar.contains(&RequiredAxis::AuthzCrossRole));
    assert!(axes_avatar.contains(&RequiredAxis::MassAssignmentEcho));

    let axes_webhook = derive_required_axes(
        "PUT",
        "/api/v1/integrations/settings",
        &BTreeSet::new(),
        &["callback_url".to_string(), "amount".to_string()].into(),
        2,
    );
    assert!(axes_webhook.contains(&RequiredAxis::OutboundUrlFetch));
    assert!(axes_webhook.contains(&RequiredAxis::NumericSignBoundary));

    // 3. 5-D ledger distinguishes `POST /graphql` `me` vs `allOrders` and `?action=a` vs `?action=b`,
    //    and evaluates Soft404 BEFORE 2xx business success.
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-wave1-5d"));
    let origin = "https://app.acme.test";
    store
        .open_case(
            "case-wave1-5d",
            "Wave 1 5-D ledger test",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let mk_gql_obs = |path: &str,
                      body: Option<&str>,
                      status: Option<u16>,
                      sig: EndpointSignal,
                      on_wire: bool| {
        let no_q = path.split_once('?').map(|(p, _)| p).unwrap_or(path);
        EndpointObservation {
            method: "POST".into(),
            origin: origin.into(),
            path: no_q.into(),
            path_template: endpoint_path_template(no_q),
            operation: EndpointObservation::extract_operation("POST", path, body),
            role: "user_a".into(),
            vector: String::new(),
            status,
            signal: sig,
            content_type: Some("application/json".into()),
            body_len: 128,
            actor: ActorRole::Worker,
            execution_id: None,
            artifact_hash: None,
            intent_id: None,
            on_wire,
            observed_at_ms: 1000,
            req_header_names: BTreeSet::new(),
            req_body_keys: EndpointObservation::extract_json_body_keys(body),
            response_envelope_deny_hint: false,
        }
    };

    // Discover `allOrders` and `?action=b`, while probing `me` (200) and `?action=a` (200) + Soft404 route (200 Soft404).
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![
                    mk_gql_obs(
                        "/graphql",
                        Some(r#"{"query":"query { me { id } }"}"#),
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                    ),
                    mk_gql_obs(
                        "/graphql",
                        Some(r#"{"query":"query { allOrders { id } }"}"#),
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                    mk_gql_obs(
                        "/rpc?action=a",
                        None,
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                    ),
                    mk_gql_obs(
                        "/rpc?action=b",
                        None,
                        None,
                        EndpointSignal::Discovered,
                        false,
                    ),
                    mk_gql_obs(
                        "/spa-fallback",
                        None,
                        Some(200),
                        EndpointSignal::Soft404,
                        true,
                    ),
                ],
            },
        )
        .unwrap();

    // Also test `DomainFixturesUpdated` ledger event roundtrip.
    store
        .update_domain_fixtures(
            ActorRole::Runtime,
            "harvester",
            vec![DomainFixture {
                entity_type: "order".into(),
                id_value: "1001".into(),
                owner_role: "user_a".into(),
                created_by_holmes: false,
                verified: true,
                tombstoned: false,
                credential_epoch: 0,
            }],
            ["http://127.0.0.1:18081/latest/meta".to_string()].into(),
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    let key_me = FiveDimOperationKey::new(origin, "/graphql", "POST", "gql:me", 0);
    let key_orders = FiveDimOperationKey::new(origin, "/graphql", "POST", "gql:allOrders", 0);
    let key_act_a = FiveDimOperationKey::new(origin, "/rpc", "POST", "act:a", 0);
    let key_act_b = FiveDimOperationKey::new(origin, "/rpc", "POST", "act:b", 0);
    let key_soft404 = FiveDimOperationKey::new(origin, "/spa-fallback", "POST", "*", 0);

    assert_eq!(
        st.penetration_ledger[&key_me].depth,
        PenetrationDepth::HandlerReached
    );
    assert_eq!(
        st.penetration_ledger[&key_orders].depth,
        PenetrationDepth::Unprobed,
        "Probing gql:me must NEVER mark gql:allOrders as HandlerReached!"
    );
    assert_eq!(
        st.penetration_ledger[&key_act_a].depth,
        PenetrationDepth::HandlerReached
    );
    assert_eq!(
        st.penetration_ledger[&key_act_b].depth,
        PenetrationDepth::Unprobed,
        "Probing ?action=a must NEVER mark ?action=b as HandlerReached!"
    );
    assert_eq!(
        st.penetration_ledger[&key_soft404].depth,
        PenetrationDepth::OuterGated,
        "HTTP 200 Soft404 must be evaluated before 2xx business success and never advance to HandlerReached!"
    );
}

#[test]
fn wave1_domain_fixture_bag_eight_rules_and_write_preauthorization() {
    use crate::{DomainFixtureBag, MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE};

    let mut bag = DomainFixtureBag::default();
    let origin = "https://shop.acme.test";

    // 1. Passive list harvest: accepts short positive integer IDs ("1001", "1002", "7"),
    //    rejects scalar metadata ("code": 100403, "total": 2000, "timestamp": 1700000000) and invalid IDs ("0", "-1", "", "null", "true", "false").
    let list_json = r#"{
        "code": 100403,
        "total": 2000,
        "page": 1,
        "size": 20,
        "timestamp": 1712345678,
        "internal_metadata": "http://127.0.0.1:18081/latest/meta",
        "data": {
            "items": [
                {"id": "1001", "created_at": "2026-01-01"},
                {"id": 1002},
                {"id": "7"},
                {"id": "0"},
                {"id": "-1"},
                {"id": ""},
                {"id": "null"},
                {"id": "true"},
                {"id": "false"}
            ]
        }
    }"#;
    bag.harvest_from_json_response(
        origin,
        "/api/v1/orders",
        "GET",
        "user_a",
        false,
        list_json,
        0,
    );

    let active_ids: Vec<&str> = bag.active_fixtures().map(|f| f.id_value.as_str()).collect();
    assert_eq!(active_ids, vec!["1001", "1002", "7"]);
    assert!(
        bag.active_fixtures()
            .all(|f| !f.verified && !f.created_by_holmes && f.entity_type == "order"),
        "Passive list harvest must start unverified with created_by_holmes=false"
    );
    assert!(
        bag.internal_target_candidates
            .contains("http://127.0.0.1:18081/latest/meta"),
        "Config/response internal URLs must be harvested for G7 OutboundUrlFetch"
    );

    // 2. Subsequent 200 GET `/api/v1/orders/1001` promotes candidate `"1001"` to `verified = true`.
    bag.harvest_from_json_response(
        origin,
        "/api/v1/orders/1001",
        "GET",
        "user_a",
        false,
        r#"{"data":{"id":1001,"status":"paid"}}"#,
        0,
    );
    let fx_1001 = bag
        .active_fixtures()
        .find(|f| f.id_value == "1001")
        .unwrap();
    assert!(fx_1001.verified);
    assert!(!fx_1001.created_by_holmes);

    // 3. Write creation (`POST /api/v1/cart/lock` returning `checkout_id`) sets `created_by_holmes = true` AND born `verified = true` immediately!
    bag.harvest_from_json_response(
        origin,
        "/api/v1/cart/lock",
        "POST",
        "user_b",
        true,
        r#"{"checkout_id":"chk-9001","status":200}"#,
        0,
    );
    let fx_chk = bag
        .active_fixtures()
        .find(|f| f.id_value == "chk-9001")
        .expect("checkout_id must be harvested");
    assert_eq!(fx_chk.entity_type, "checkout");
    assert!(fx_chk.created_by_holmes);
    assert!(
        fx_chk.verified,
        "Write-created streaming handle checkout_id must be born verified without a GET detail route!"
    );

    // 4. Rule 6: `is_write_target_preauthorized` allows `created_by_holmes` OR `vault_test_roles`,
    //    rejects unknown third-party IDs, and never false-matches short digit IDs against `/v1/`.
    let vault_roles: BTreeSet<String> = ["user_a".to_string(), "user_b".to_string()].into();
    let empty_vault: BTreeSet<String> = BTreeSet::new();
    assert!(
        bag.is_write_target_preauthorized("/api/v1/orders/1002/cancel", &vault_roles),
        "Fixture owned by vault test role user_a must be pre-authorized for cross-role write testing"
    );
    assert!(
        !bag.is_write_target_preauthorized("/api/v1/orders/1002/cancel", &empty_vault),
        "Passive fixture not in vault_test_roles must NOT be pre-authorized"
    );
    assert!(
        bag.is_write_target_preauthorized("/api/v1/checkout/chk-9001/apply", &empty_vault),
        "created_by_holmes fixture must be pre-authorized even with empty vault_test_roles"
    );
    assert!(
        !bag.is_write_target_preauthorized("/api/v1/orders/9999/cancel", &vault_roles),
        "Unknown third-party order 9999 must NOT be pre-authorized"
    );

    // 5. Rule 7 & 8: Cap 8 active fixtures per `(entity_type, owner_role)` and tombstone on DELETE.
    for i in 2001..=2012 {
        bag.harvest_from_json_response(
            origin,
            "/api/v1/orders",
            "POST",
            "user_a",
            true,
            &format!(r#"{{"id":"{i}"}}"#),
            0,
        );
    }
    let user_a_orders_count = bag
        .active_fixtures()
        .filter(|f| f.entity_type == "order" && f.owner_role == "user_a")
        .count();
    assert_eq!(user_a_orders_count, MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE);

    bag.harvest_from_json_response(
        origin,
        "/api/v1/orders/2012",
        "DELETE",
        "user_a",
        false,
        "",
        0,
    );
    assert!(
        bag.fixtures
            .iter()
            .find(|f| f.id_value == "2012")
            .unwrap()
            .tombstoned
    );
}

#[test]
fn wave1_soft_200_origin_baseline_calibrated() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-wave1-soft200"));
    let origin = "https://api.acme.test";
    store
        .open_case(
            "case-wave1-soft200",
            "Soft-200 baseline calibration test",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Empty / missing fault fingerprint on HTTP 200 MUST be rejected.
    let err_none = store.calibrate_origin_baseline(
        ActorRole::Worker,
        "w1",
        origin,
        200,
        37,
        None,
        Some("missing fp".into()),
    );
    assert!(
        err_none.is_err(),
        "2xx baseline without fault fingerprint must fail"
    );
    let err_blank = store.calibrate_origin_baseline(
        ActorRole::Worker,
        "w1",
        origin,
        200,
        37,
        Some("   ".into()),
        None,
    );
    assert!(
        err_blank.is_err(),
        "2xx baseline with whitespace fault fingerprint must fail"
    );

    // Non-empty fault fingerprint on HTTP 200 (`{"code":500,"msg":"系统异常"}`) MUST succeed!
    let soft_err_body = r#"{"code":500,"msg":"系统异常"}"#;
    let st = store
        .calibrate_origin_baseline(
            ActorRole::Worker,
            "w1",
            origin,
            200,
            soft_err_body.len() as u64,
            Some(r#""code":500"#.into()),
            Some("Soft-200 error envelope".into()),
        )
        .expect("Soft-200 baseline with fault fingerprint must calibrate cleanly");

    assert!(st.matches_origin_fault_baseline(origin, 200, soft_err_body.len() as u64));
    assert!(
        !st.matches_origin_fault_baseline(origin, 200, 512),
        "Healthy 200 business payload of different size must NOT match soft-200 fault baseline"
    );
    assert!(st.matches_origin_fault_baseline_with_body(
        origin,
        200,
        120,
        Some(r#"{"code":500,"msg":"系统异常","trace":"abc"}"#)
    ));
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
            }),
            intel_usage: None,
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
            }),
            intel_usage: None,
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
fn wave1_outer_gate_safety_anomaly_filter_valves_ids_and_completion_audit() {
    use crate::{
        AnomalyLeadKind, BlockedEdge, DomainFixture, FiveDimOperationKey, Goal, GoalStatus,
        LedgerEntry, OpaqueBlockerKind, PenetrationDepth, SettlementVerdict, SurfaceProfile,
        normalize_risk_area,
    };

    // 1. All 13 canonical risk areas normalize cleanly, including `crypto_protocol`.
    for canonical in [
        "idor_bac",
        "authn_session",
        "sqli",
        "xss",
        "ssrf",
        "cmdi",
        "path_traversal",
        "mass_assignment",
        "business_logic",
        "file_upload",
        "cors_misconfig",
        "info_leak",
        "crypto_protocol",
    ] {
        assert_eq!(normalize_risk_area(canonical), Some(canonical));
    }
    assert_eq!(normalize_risk_area("jwt_alg"), Some("crypto_protocol"));
    assert_eq!(normalize_risk_area("tls"), Some("crypto_protocol"));
    assert_eq!(normalize_risk_area("cryptography"), Some("crypto_protocol"));

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-wave1-hypergraph");
    let store = CaseStore::new(&case_dir);
    let origin = "https://enterprise.acme.test";
    store
        .open_case(
            "case-wave1-hypergraph",
            "OuterGate safety, 0-token anomaly detector, valves, IDS & completion audit",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let mk_wire_obs = |method: &str,
                       path: &str,
                       role: &str,
                       status: u16,
                       signal: EndpointSignal,
                       body_len: u64,
                       body_keys: &[&str]| EndpointObservation {
        method: method.into(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::extract_operation(method, path, None),
        role: role.into(),
        vector: String::new(),
        status: Some(status),
        signal,
        content_type: Some("application/json".into()),
        body_len,
        actor: ActorRole::Worker,
        execution_id: None,
        artifact_hash: None,
        intent_id: None,
        on_wire: true,
        observed_at_ms: 1000,
        req_header_names: BTreeSet::new(),
        req_body_keys: body_keys.iter().map(|s| (*s).to_string()).collect(),
        response_envelope_deny_hint: false,
    };

    // 2. Authenticated `403` across 4 distinct routes MUST reach `HandlerReached` and NEVER cluster in `OuterGateEquivalenceClass`!
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![
                    mk_wire_obs(
                        "POST",
                        "/api/v1/orders/1002/cancel",
                        "user_a",
                        403,
                        EndpointSignal::AuthWall,
                        42,
                        &[],
                    ),
                    mk_wire_obs(
                        "GET",
                        "/api/v1/admin/users",
                        "user_a",
                        403,
                        EndpointSignal::AuthWall,
                        42,
                        &[],
                    ),
                    mk_wire_obs(
                        "POST",
                        "/api/v1/coupons/redeem",
                        "user_a",
                        403,
                        EndpointSignal::AuthWall,
                        42,
                        &[],
                    ),
                    mk_wire_obs(
                        "DELETE",
                        "/api/v1/tenants/9",
                        "user_a",
                        403,
                        EndpointSignal::AuthWall,
                        42,
                        &[],
                    ),
                ],
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        assert!(
            st.outer_gate_classes.is_empty(),
            "Authenticated 403 responses MUST NEVER cluster into OuterGateEquivalenceClass: {:?}",
            st.outer_gate_classes
        );
        let cancel_key =
            FiveDimOperationKey::new(origin, "/api/v1/orders/{id}/cancel", "POST", "*", 0);
        assert_eq!(
            st.penetration_ledger[&cancel_key].depth,
            PenetrationDepth::HandlerReached
        );
    }

    // Conversely, >= 3 distinct routes returning identical unauthenticated `401` DO cluster into `OuterGateEquivalenceClass`.
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![
                    mk_wire_obs(
                        "GET",
                        "/api/v1/vault/a",
                        "none",
                        401,
                        EndpointSignal::AuthWall,
                        35,
                        &[],
                    ),
                    mk_wire_obs(
                        "GET",
                        "/api/v1/vault/b",
                        "none",
                        401,
                        EndpointSignal::AuthWall,
                        35,
                        &[],
                    ),
                    mk_wire_obs(
                        "GET",
                        "/api/v1/vault/c",
                        "none",
                        401,
                        EndpointSignal::AuthWall,
                        35,
                        &[],
                    ),
                ],
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.outer_gate_classes.len(), 1);
        let cls = st.outer_gate_classes.values().next().unwrap();
        assert_eq!(cls.member_operations.len(), 3);
        assert!(!cls.breakthrough_observed);
    }

    // When one member breaks through (`200`), `breakthrough_observed` becomes `true` and boosts sibling IDS score!
    let vault_b_key = FiveDimOperationKey::new(origin, "/api/v1/vault/b", "GET", "*", 0);
    let score_before_breakthrough =
        store
            .read_arc()
            .unwrap()
            .ids_frontier_score(&vault_b_key, None, None, false, 1.0);
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![mk_wire_obs(
                    "GET",
                    "/api/v1/vault/a",
                    "user_a",
                    200,
                    EndpointSignal::Allowed,
                    256,
                    &[],
                )],
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let cls = st.outer_gate_classes.values().next().unwrap();
        assert!(cls.breakthrough_observed);
        let score_after_breakthrough = st.ids_frontier_score(&vault_b_key, None, None, false, 1.0);
        assert!(
            score_after_breakthrough > score_before_breakthrough * 2.0,
            "Sibling outer-gate breakthrough must boost sibling IDS score: before={score_before_breakthrough}, after={score_after_breakthrough}"
        );
    }

    // 3. Clean `404` or `403` from attacker vs owner `200` MUST NOT spawn a false `AnomalyLead`;
    //    cross-role `200` on foreign fixture DOES spawn `CrossRoleBusinessLeak` and deduplicates!
    store
        .update_domain_fixtures(
            ActorRole::Runtime,
            "harvester",
            vec![DomainFixture {
                entity_type: "order".into(),
                id_value: "1001".into(),
                owner_role: "user_a".into(),
                created_by_holmes: false,
                verified: true,
                tombstoned: false,
                credential_epoch: 0,
            }],
            BTreeSet::new(),
        )
        .unwrap();
    let owner_200 = mk_wire_obs(
        "GET",
        "/api/v1/orders/1001",
        "user_a",
        200,
        EndpointSignal::Allowed,
        320,
        &[],
    );
    let attacker_404 = mk_wire_obs(
        "GET",
        "/api/v1/orders/1001",
        "user_b",
        404,
        EndpointSignal::NotFound,
        24,
        &[],
    );
    let attacker_403 = mk_wire_obs(
        "GET",
        "/api/v1/orders/1001",
        "user_b",
        403,
        EndpointSignal::AuthWall,
        24,
        &[],
    );
    let attacker_200_leak = mk_wire_obs(
        "GET",
        "/api/v1/orders/1001",
        "user_b",
        200,
        EndpointSignal::Allowed,
        320,
        &[],
    );

    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![owner_200],
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        assert!(
            st.detect_wire_anomaly_lead(&attacker_404, Some("skel-404"))
                .is_none(),
            "Owner 200 + attacker clean 404 is normal defense and MUST NOT spawn AnomalyLead!"
        );
        assert!(
            st.detect_wire_anomaly_lead(&attacker_403, Some("skel-403"))
                .is_none(),
            "Owner 200 + attacker clean 403 is normal defense and MUST NOT spawn AnomalyLead!"
        );
        let leak_lead = st
            .detect_wire_anomaly_lead(&attacker_200_leak, Some("skel-order-leak"))
            .expect("Cross-role 200 on user_a fixture 1001 must spawn CrossRoleBusinessLeak");
        assert_eq!(leak_lead.kind, AnomalyLeadKind::CrossRoleBusinessLeak);
        drop(st);

        // Record twice with distinct IDs but identical `(response_skeleton_hash, root_cause_prefix)` -> deduplicates to 1!
        store
            .record_anomaly_lead(ActorRole::Runtime, "detector", leak_lead.clone())
            .unwrap();
        let mut dup_lead = leak_lead;
        dup_lead.id = "lead-bola-dup-2".into();
        store
            .record_anomaly_lead(ActorRole::Runtime, "detector", dup_lead)
            .unwrap();
        assert_eq!(
            store.read_arc().unwrap().anomaly_leads.len(),
            1,
            "Duplicate (response_skeleton_hash, root_cause_prefix) leads must coalesce"
        );
    }

    // 4. `SchemaRejected` (400/422) across 3 distinct request shapes transitions to `BlockedEdge(..., "missing_contract")`
    //    and blocks residual re-dispatch unless a state `delta` occurs.
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![
                    mk_wire_obs(
                        "POST",
                        "/api/v1/pay/settle",
                        "user_a",
                        400,
                        EndpointSignal::ClientError,
                        48,
                        &["a"],
                    ),
                    mk_wire_obs(
                        "POST",
                        "/api/v1/pay/settle",
                        "user_a",
                        422,
                        EndpointSignal::ClientError,
                        48,
                        &["a", "b"],
                    ),
                    mk_wire_obs(
                        "POST",
                        "/api/v1/pay/settle",
                        "user_a",
                        422,
                        EndpointSignal::ClientError,
                        48,
                        &["x", "y", "z"],
                    ),
                ],
            },
        )
        .unwrap();
    let settle_surface = format!("POST {origin}/api/v1/pay/settle");
    {
        let st = store.read_arc().unwrap();
        let edge = st
            .blocked_edges
            .get(&settle_surface)
            .expect("3 distinct SchemaRejected shapes must create BlockedEdge");
        assert_eq!(edge.required_capability, "missing_contract");
        assert!(st.is_surface_blocked_without_delta(&settle_surface, false, false, 0));
        assert!(!st.is_surface_blocked_without_delta(&settle_surface, true, false, 0));
        assert!(!st.is_surface_blocked_without_delta(&settle_surface, false, true, 0));
    }

    // Also test explicit `BlockedEdgeUpserted` event, IDS `\omega_{unlock}`, and `Strategist` campaign goals!
    store
        .upsert_blocked_edge(
            ActorRole::Runtime,
            "gate",
            BlockedEdge {
                surface_key: format!("POST {origin}/api/v1/encrypted/transfer"),
                required_capability: "request_signer".into(),
                reason: "Requires dynamic payload signature".into(),
                credential_epoch: 0,
                waived: false,
            },
        )
        .unwrap();
    store
        .upsert_goal(
            ActorRole::Strategist,
            "strategist-1",
            Goal {
                id: "goal-campaign-1".into(),
                title: "Verify encrypted transfer & order settlement invariants".into(),
                status: GoalStatus::InProgress,
                priority: 160,
                ..Goal::default()
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.active_campaign_goals().len(), 1);
        assert!(!st.is_operator_or_lead_goal("goal-campaign-1"));
        let hygiene_intent = Intent {
            id: "int-hygiene".into(),
            title: "Check CORS headers".into(),
            description: "CORS check".into(),
            kind: IntentKind::ModuleMap,
            risk_area: Some("cors_misconfig".into()),
            goal_id: Some("goal-campaign-1".into()),
            priority: 250,
            surface_profile: SurfaceProfile::HttpCore,
            ..Intent::default()
        };
        assert!(
            st.clamp_campaign_intent_priority(ActorRole::Strategist, &hygiene_intent) <= 110,
            "Phase3PerimeterHygiene priority must still clamp <= 110 even under Strategist campaign Goal"
        );

        let login_key = FiveDimOperationKey::new(origin, "/api/v1/auth/sign", "POST", "*", 0);
        let base_ids = st.ids_frontier_score(&login_key, None, None, false, 1.0);
        let unlock_goal_ids = st.ids_frontier_score(
            &login_key,
            Some("goal-campaign-1"),
            Some("request_signer"),
            true,
            1.0,
        );
        assert!(unlock_goal_ids > base_ids * 2.0);
    }

    // 5. Verdict-less `IntentStatus::Exhausted` MUST BE EXCLUDED from `completion_audit().settled_intents_count`!
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-verdictless-exhausted".into(),
                title: "Deadlocked worker without verdict".into(),
                description: "Ran out of turns".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.into()),
                status: IntentStatus::Exhausted,
                settlement_verdict: None,
                ..Intent::default()
            },
        )
        .unwrap();
    {
        let audit0 = store.read_arc().unwrap().completion_audit();
        assert_eq!(
            audit0.settled_intents_count, 0,
            "Verdict-less Exhausted intent MUST NOT count in settled_intents_count!"
        );
        assert_eq!(audit0.open_anomaly_leads_count, 1);
        assert_eq!(audit0.explicit_blocked_edges.len(), 2);
        assert!(audit0.schema_rejected_operations_count >= 1);
        assert!(audit0.outer_gated_operations_count >= 2);
        assert!(audit0.handler_evaluated_operations_count >= 4);
    }

    // Exhausted WITH a valid `SettlementVerdict` DOES count as settled!
    let opaque_art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "enc", b"ciphertext")
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-verdict-exhausted".into(),
                title: "Forced-settlement worker with Opaque verdict".into(),
                description: "Settled cleanly at turn limit".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.into()),
                status: IntentStatus::Exhausted,
                settlement_verdict: Some(SettlementVerdict::Opaque {
                    blocker: OpaqueBlockerKind::EncryptedPayload,
                    raw_hashes: [opaque_art.hash].into(),
                    pivot_plan: "Inspect bundle crypto".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    assert_eq!(
        store
            .read_arc()
            .unwrap()
            .completion_audit()
            .settled_intents_count,
        1
    );

    // Verify raw ledger hash-chain compatibility for all new events!
    let raw_ledger = std::fs::read_to_string(case_dir.join("events.jsonl")).unwrap();
    for (idx, line) in raw_ledger.lines().enumerate() {
        assert!(
            LedgerEntry::verify_raw_line(line).unwrap(),
            "Raw ledger hash verification failed at line {idx}"
        );
    }
    let cold_store = CaseStore::new(&case_dir);
    let replayed = cold_store.read_arc().unwrap();
    assert_eq!(replayed.anomaly_leads.len(), 1);
    assert_eq!(replayed.blocked_edges.len(), 2);
    assert_eq!(replayed.fixture_bag.fixtures.len(), 1);
}

#[test]
fn review_fix_5d_graphql_completion_audit_and_ids_outer_gate_decay_and_anon_callsites() {
    use crate::SettlementVerdict;
    use crate::model::{
        EndpointObservation, EndpointSignal, ExecutionRecord, ExecutionStatus, FiveDimOperationKey,
        PenetrationDepth, RiskCoverageEntry, RiskCoverageOutcome, endpoint_path_template,
    };

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-review-5d-gql");
    let store = CaseStore::new(&case_dir);
    let origin = "https://gql.acme.test";
    store
        .open_case(
            "case-review-5d-gql",
            "5-D GraphQL completion audit + IDS outer-gate decay + Rule 7 anon callsites",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Seed two verified auth roles so cross-role required axes activate when body/params warrant it.
    let auth_art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "auth", b"ok")
        .unwrap();
    for (pid, role_summary) in [("prim-auth-a", "user_a"), ("prim-auth-b", "user_b")] {
        store
            .record_primitive(
                ActorRole::Worker,
                "w1",
                Primitive {
                    id: pid.into(),
                    kind: "auth_session".into(),
                    target: origin.into(),
                    summary: role_summary.into(),
                    artifact_hashes: [auth_art.hash.clone()].into(),
                    verified: true,
                    ..Primitive::default()
                },
            )
            .unwrap();
    }

    // Settle initial recon intent so `settled_intents_count > 0`.
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-gql-recon".into(),
                title: "Map GraphQL operations".into(),
                description: "Discover gql:me and gql:allOrders".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::ReconMapped {
                    surface_artifact_hashes: [auth_art.hash.clone()].into(),
                    summary: "Discovered gql:me and gql:allOrders on POST /graphql".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();

    let register_measured_art = |exec_id: &str, art_hash: &str| {
        store
            .append_latest(
                ActorRole::Worker,
                "w1",
                Event::ExecutionRecorded {
                    record: ExecutionRecord {
                        id: exec_id.into(),
                        actor: ActorRole::Worker,
                        actor_id: "w1".into(),
                        tool: "http_request".into(),
                        target: Some(origin.into()),
                        args_preview: "{}".into(),
                        status: ExecutionStatus::Succeeded,
                        exit_code: Some(0),
                        artifact_hashes: [art_hash.to_string()].into(),
                        started_at_ms: 1_000,
                        finished_at_ms: Some(1_010),
                        intent_id: None,
                        error: None,
                        endpoint: None,
                        intel_usage: None,
                    },
                },
            )
            .unwrap();
    };

    let gql_me_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "gql:me",
            br#"{"data":{"me":{"id":"u1"}}}"#,
        )
        .unwrap();
    register_measured_art("exec-gql-me", &gql_me_art.hash);
    let mk_gql_obs = |query_body: &str,
                      role: &str,
                      status: Option<u16>,
                      sig: EndpointSignal,
                      on_wire: bool,
                      art_hash: Option<String>| {
        EndpointObservation {
            method: "POST".into(),
            origin: origin.into(),
            path: "/graphql".into(),
            path_template: endpoint_path_template("/graphql"),
            operation: EndpointObservation::extract_operation("POST", "/graphql", Some(query_body)),
            role: role.into(),
            vector: String::new(),
            status,
            signal: sig,
            content_type: Some("application/json".into()),
            body_len: 120,
            actor: ActorRole::Worker,
            execution_id: None,
            artifact_hash: art_hash,
            intent_id: None,
            on_wire,
            observed_at_ms: 1_000,
            req_header_names: BTreeSet::new(),
            req_body_keys: EndpointObservation::extract_json_body_keys(Some(query_body)),
            response_envelope_deny_hint: false,
        }
    };

    // 1. `gql:me` is probed (`200 OK`), while `gql:allOrders` is only `Discovered` (`Unprobed`).
    //    3-D `POST /graphql` is marked probed (`unprobed_write_endpoints` is empty),
    //    AND single_role_auth_gaps is cleared by probing `gql:me` with `user_b` too —
    //    YET `is_coverage_satisfied` MUST be `false` because 5-D `gql:allOrders` is still `Unprobed`!
    let me_query = r#"{"operationName":"me","query":"query me { me { id } }"}"#;
    let all_orders_query = r#"{"operationName":"allOrders","query":"mutation allOrders { updateOrder { id } }","role":"admin"}"#;
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![
                    mk_gql_obs(
                        me_query,
                        "user_a",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                        Some(gql_me_art.hash.clone()),
                    ),
                    mk_gql_obs(
                        me_query,
                        "user_b",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                        Some(gql_me_art.hash.clone()),
                    ),
                    mk_gql_obs(
                        all_orders_query,
                        "none",
                        None,
                        EndpointSignal::Discovered,
                        false,
                        None,
                    ),
                ],
            },
        )
        .unwrap();
    // Evaluate `gql:me` axes completely — `gql:allOrders` is STILL `Unprobed`, so completion MUST remain false!
    store
        .record_risk_coverage(
            ActorRole::Worker,
            "w1",
            RiskCoverageEntry {
                surface_key: format!("POST {origin}/graphql [gql:me]"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: "[kernel-footprint][axes:param_error_oracle,input_injection_or_traversal,authz_cross_role,mass_assignment_echo] Verified gql:me".into(),
                artifact_hashes: [gql_me_art.hash.clone()].into(),
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                finding_id: None,
                recorded_by: "w1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let audit = st.completion_audit();
        assert!(
            audit.unprobed_write_endpoints.is_empty() && audit.single_role_auth_gaps.is_empty(),
            "3-D write & single-role gaps should be empty on POST /graphql: {audit:?}"
        );
        assert_eq!(audit.unprobed_operations_count, 1);
        assert!(
            !audit.is_coverage_satisfied,
            "Unprobed 5-D operation gql:allOrders MUST block is_coverage_satisfied! audit={audit:?}"
        );
    }

    // Probing `gql:allOrders` (`200 OK`) moves it to `HandlerReached` with required axes
    // (`AuthzCrossRole` + `MassAssignmentEcho` from `"role"` body key & 2 auth roles):
    // still NOT `is_coverage_satisfied` until required axes are evaluated!
    let all_orders_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "gql:allOrders",
            br#"{"data":{"updateOrder":{"id":"o1"}}}"#,
        )
        .unwrap();
    register_measured_art("exec-gql-orders", &all_orders_art.hash);
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![
                    mk_gql_obs(
                        all_orders_query,
                        "user_a",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                        Some(all_orders_art.hash.clone()),
                    ),
                    mk_gql_obs(
                        all_orders_query,
                        "user_b",
                        Some(200),
                        EndpointSignal::Allowed,
                        true,
                        Some(all_orders_art.hash.clone()),
                    ),
                ],
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let k_orders = FiveDimOperationKey::new(
            origin,
            "/graphql",
            "POST",
            "gql:allOrders",
            st.credential_epoch,
        );
        assert_eq!(
            st.penetration_ledger[&k_orders].depth,
            PenetrationDepth::HandlerReached
        );
        assert!(!st.penetration_ledger[&k_orders].required_axes.is_empty());
        assert!(
            !st.completion_audit().is_coverage_satisfied,
            "HandlerReached non-wildcard operation with unsatisfied RequiredAxes must block completion!"
        );
    }

    // Evaluating required axes on `gql:allOrders` promotes it to `Evaluated` and satisfies coverage!
    store
        .record_risk_coverage(
            ActorRole::Worker,
            "w1",
            RiskCoverageEntry {
                surface_key: format!("POST {origin}/graphql [gql:allOrders]"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: "[kernel-footprint][axes:param_error_oracle,input_injection_or_traversal,authz_cross_role,mass_assignment_echo] Verified cross-role & mass-assignment axes".into(),
                artifact_hashes: [all_orders_art.hash.clone()].into(),
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                finding_id: None,
                recorded_by: "w1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let k_orders = FiveDimOperationKey::new(
            origin,
            "/graphql",
            "POST",
            "gql:allOrders",
            st.credential_epoch,
        );
        assert_eq!(
            st.penetration_ledger[&k_orders].depth,
            PenetrationDepth::Evaluated
        );
        let audit = st.completion_audit();
        assert!(
            audit.is_coverage_satisfied,
            "Once all 5-D non-wildcard operations are Evaluated, coverage must be satisfied: {audit:?}"
        );
    }

    // 2. `record_outer_gate_defended` automatic folding + `ids_frontier_score` decay in `intent_search_score`:
    let mk_vault_401 = |path: &str, art: Option<String>| EndpointObservation {
        method: "GET".into(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: "*".into(),
        role: "none".into(),
        vector: String::new(),
        status: Some(401),
        signal: EndpointSignal::AuthWall,
        content_type: Some("application/json".into()),
        body_len: 42,
        actor: ActorRole::Worker,
        execution_id: None,
        artifact_hash: art,
        intent_id: None,
        on_wire: true,
        observed_at_ms: 2_000,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
    };
    let gate_art_a = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "401-a",
            br#"{"error":"unauthorized"}"#,
        )
        .unwrap();
    register_measured_art("exec-gate-a", &gate_art_a.hash);
    let gate_art_c = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "401-c",
            br#"{"error":"unauthorized"}"#,
        )
        .unwrap();
    register_measured_art("exec-gate-c", &gate_art_c.hash);
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![
                    mk_vault_401("/api/v1/vault/a", Some(gate_art_a.hash.clone())),
                    mk_vault_401("/api/v1/vault/b", None),
                    mk_vault_401("/api/v1/vault/c", Some(gate_art_c.hash.clone())),
                ],
            },
        )
        .unwrap();

    let vault_b_intent = Intent {
        id: "int-vault-b".into(),
        title: "Probe /api/v1/vault/b".into(),
        description: "Test outer-gated sibling B".into(),
        kind: IntentKind::ModuleMap,
        target: Some(format!("{origin}/api/v1/vault/b")),
        priority: 100,
        ..Intent::default()
    };
    let score_before_defended = store
        .read_arc()
        .unwrap()
        .intent_search_score(&vault_b_intent);

    // Settling sibling A as `Opaque(Auth401Expired)` and sibling C as `Narrowed` automatically
    // increments `evaluated_defended_count` on their shared `OuterGateEquivalenceClass` and decays B's search score!
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-vault-a".into(),
                title: "Probe /api/v1/vault/a".into(),
                description: "Hit 401 outer wall".into(),
                kind: IntentKind::ModuleMap,
                target: Some(format!("{origin}/api/v1/vault/a")),
                status: IntentStatus::Completed,
                evidence_artifact_hashes: [gate_art_a.hash.clone()].into(),
                settlement_verdict: Some(SettlementVerdict::Opaque {
                    blocker: crate::OpaqueBlockerKind::Auth401Expired,
                    raw_hashes: [gate_art_a.hash].into(),
                    pivot_plan: "Acquire valid token".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-vault-c".into(),
                title: "Probe /api/v1/vault/c".into(),
                description: "Redirected / blocked at outer auth middleware".into(),
                kind: IntentKind::ModuleMap,
                target: Some(format!("{origin}/api/v1/vault/c")),
                status: IntentStatus::Completed,
                evidence_artifact_hashes: [gate_art_c.hash.clone()].into(),
                settlement_verdict: Some(SettlementVerdict::Opaque {
                    blocker: crate::OpaqueBlockerKind::Redirect3xxLogin,
                    raw_hashes: [gate_art_c.hash].into(),
                    pivot_plan: "Complete SSO login flow".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let cls = st.outer_gate_classes.values().next().unwrap();
        assert_eq!(
            cls.evaluated_defended_count, 2,
            "Settling Opaque(Auth401Expired) and Narrowed intents on outer-gated siblings must auto-increment evaluated_defended_count"
        );
        let score_after_defended = st.intent_search_score(&vault_b_intent);
        assert!(
            score_after_defended < score_before_defended,
            "Outer-gate defended count must decay sibling intent_search_score via ids_frontier_score: before={score_before_defended}, after={score_after_defended}"
        );
    }

    // 3. Rule 7 `anonymous_public_callsites` persistence & cold ledger replay:
    store
        .record_anonymous_public_callsites(
            ActorRole::Worker,
            "w1",
            BTreeSet::from([
                "/api/v1/public/catalog".to_string(),
                "/api/v1/public/health".to_string(),
            ]),
        )
        .unwrap();
    let cold_replayed = CaseStore::new(&case_dir).read_arc().unwrap();
    assert!(
        cold_replayed
            .fixture_bag
            .anonymous_public_callsites
            .contains("/api/v1/public/catalog")
            && cold_replayed
                .fixture_bag
                .anonymous_public_callsites
                .contains("/api/v1/public/health"),
        "anonymous_public_callsites must persist across cold ledger replay: {:?}",
        cold_replayed.fixture_bag.anonymous_public_callsites
    );
}
