//! `v4.6.4`: Pure white-box contract, validation, `repo://` root-cause key, and `CaseDomainProfile` tests.

use std::collections::BTreeSet;

use crate::{
    BoundaryPolicy, CaseDomainProfile, CaseStore, CodeProofSpan, CodeSpanRole, Finding,
    FindingClass, FindingGranularity, FindingStatus, MAX_STATIC_CODE_PRECONDITIONS,
    MAX_STATIC_CODE_PROOF_SPANS, SeverityCandidate, TargetSpec, VerificationAssurance,
    VerificationReceipt, VerificationSpec, validate_root_cause_key,
};

fn base_repo_finding(spec: VerificationSpec) -> Finding {
    Finding {
        id: "f-wb-1".into(),
        title: "Sample static code defect".into(),
        class: FindingClass::Injection,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-89".into()),
        target: "repo:app".into(),
        summary: "Unsanitized parameter reaches SQL query.".into(),
        impact: "Unauthorized query manipulation.".into(),
        remediation: Some("Use parameterized statements.".into()),
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::new(),
        verification: spec,
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 1,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: Some(SeverityCandidate::High),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    }
}

#[test]
fn static_code_proof_legacy_deser_and_validation() {
    // Legacy JSON without v4.6.4 optional fields deserializes losslessly.
    let legacy = serde_json::json!({
        "kind": "static_code_proof",
        "repo_target_id": "app",
        "file_path": "api/item.php",
        "start_line": 10,
        "end_line": 18,
        "dataflow_summary": "GET id -> query()"
    });
    let spec: VerificationSpec = serde_json::from_value(legacy).unwrap();
    spec.validate().unwrap();
    match &spec {
        VerificationSpec::StaticCodeProof {
            trace_spans,
            preconditions,
            expect_harness_stdout_contains,
            ..
        } => {
            assert!(trace_spans.is_empty());
            assert!(preconditions.is_empty());
            assert!(expect_harness_stdout_contains.is_none());
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Legacy VerificationReceipt without `assurance_level` deserializes losslessly.
    let legacy_rec = serde_json::json!({
        "id": "ver-1",
        "finding_id": "f-1",
        "verifier_id": "v-1",
        "outcome": "verified",
        "summary": "ok",
        "artifact_hashes": [],
        "verified_at_ms": 100
    });
    let rec: VerificationReceipt = serde_json::from_value(legacy_rec).unwrap();
    assert_eq!(rec.assurance_level, None);

    // VerificationAssurance round-trips snake_case.
    let s = serde_json::to_string(&VerificationAssurance::StaticConditional).unwrap();
    assert_eq!(s, "\"static_conditional\"");

    // Empty `artifact_hashes` is accepted on StaticCodeProof.
    let mut f = base_repo_finding(spec);
    f.root_cause_key = Some("repo://app/lib/db.php#raw-order-by".into());
    f.granularity = FindingGranularity::SharedAsset;
    f.validate_proposal().unwrap();

    // Valid multi-span proof passes.
    let valid_multi = VerificationSpec::StaticCodeProof {
        repo_target_id: "app".into(),
        commit: None,
        file_path: "lib/db.php".into(),
        start_line: 20,
        end_line: 25,
        dataflow_summary: "source -> sink".into(),
        harness_command: Some("php -r 'require \"/targets/app/lib/db.php\";'".into()),
        expect_harness_stdout_contains: Some("MATCH".into()),
        trace_spans: vec![
            CodeProofSpan {
                role: CodeSpanRole::Source,
                repo_target_id: None,
                file_path: "api/item.php".into(),
                start_line: 1,
                end_line: 5,
                note: Some("reads query param".into()),
            },
            CodeProofSpan {
                role: CodeSpanRole::GuardCheck,
                repo_target_id: Some("shared".into()),
                file_path: "auth.php".into(),
                start_line: 10,
                end_line: 12,
                note: None,
            },
        ],
        preconditions: vec!["authenticated_user".into()],
    };
    valid_multi.validate().unwrap();

    // Reject traversal, backslash, oversized line range, too many spans, and too many preconditions.
    let bad_traversal = VerificationSpec::StaticCodeProof {
        repo_target_id: "app".into(),
        commit: None,
        file_path: "api/item.php".into(),
        start_line: 1,
        end_line: 2,
        dataflow_summary: "x".into(),
        harness_command: None,
        expect_harness_stdout_contains: None,
        trace_spans: vec![CodeProofSpan {
            role: CodeSpanRole::Sink,
            repo_target_id: None,
            file_path: "../etc/passwd".into(),
            start_line: 1,
            end_line: 2,
            note: None,
        }],
        preconditions: Vec::new(),
    };
    assert!(bad_traversal.validate().is_err());

    let bad_range = VerificationSpec::StaticCodeProof {
        repo_target_id: "app".into(),
        commit: None,
        file_path: "api/item.php".into(),
        start_line: 1,
        end_line: 2,
        dataflow_summary: "x".into(),
        harness_command: None,
        expect_harness_stdout_contains: None,
        trace_spans: vec![CodeProofSpan {
            role: CodeSpanRole::Sink,
            repo_target_id: None,
            file_path: "api/item.php".into(),
            start_line: 1,
            end_line: 121,
            note: None,
        }],
        preconditions: Vec::new(),
    };
    assert!(bad_range.validate().is_err());

    let too_many_spans = VerificationSpec::StaticCodeProof {
        repo_target_id: "app".into(),
        commit: None,
        file_path: "api/item.php".into(),
        start_line: 1,
        end_line: 2,
        dataflow_summary: "x".into(),
        harness_command: None,
        expect_harness_stdout_contains: None,
        trace_spans: (0..=MAX_STATIC_CODE_PROOF_SPANS)
            .map(|i| CodeProofSpan {
                role: CodeSpanRole::Propagator,
                repo_target_id: None,
                file_path: format!("f{i}.php"),
                start_line: 1,
                end_line: 2,
                note: None,
            })
            .collect(),
        preconditions: Vec::new(),
    };
    assert!(too_many_spans.validate().is_err());

    let too_many_preconds = VerificationSpec::StaticCodeProof {
        repo_target_id: "app".into(),
        commit: None,
        file_path: "api/item.php".into(),
        start_line: 1,
        end_line: 2,
        dataflow_summary: "x".into(),
        harness_command: None,
        expect_harness_stdout_contains: None,
        trace_spans: Vec::new(),
        preconditions: (0..=MAX_STATIC_CODE_PRECONDITIONS)
            .map(|i| format!("cond_{i}"))
            .collect(),
    };
    assert!(too_many_preconds.validate().is_err());
}

#[test]
fn repo_root_cause_key_and_case_domain_profile() {
    assert!(validate_root_cause_key("repo://sample-app#empty-sso-key", None, None).is_ok());
    assert!(
        validate_root_cause_key("repo://sample-app/lib/db.class.php#raw-sql", None, None).is_ok()
    );
    assert!(validate_root_cause_key("repo://#missing-id", None, None).is_err());
    assert!(validate_root_cause_key("repo://app/../escape.php#slug", None, None).is_err());
    assert!(validate_root_cause_key("repo://app/file.php#", None, None).is_err());
    assert!(validate_root_cause_key("repo://app/file.php#UPPER", None, None).is_err());
    assert!(validate_root_cause_key("repo://app/trailing/#slug", None, None).is_err());

    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let repo_str = repo_dir.to_string_lossy().into_owned();

    let s_wb = CaseStore::new(tmp.path().join("c-wb"))
        .open_case(
            "c-wb",
            "wb",
            vec![
                TargetSpec::RepoPath {
                    id: "r1".into(),
                    path: repo_str.clone(),
                    commit: None,
                    bound_web_origin: None,
                },
                TargetSpec::BinaryFile {
                    id: "b1".into(),
                    path: "/tmp/bin".into(),
                    format: None,
                    sha256: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    assert_eq!(s_wb.domain_profile(), CaseDomainProfile::PureWhitebox);
    assert!(s_wb.is_pure_whitebox());

    let s_gb = CaseStore::new(tmp.path().join("c-gb"))
        .open_case(
            "c-gb",
            "gb",
            vec![
                TargetSpec::RepoPath {
                    id: "r1".into(),
                    path: repo_str,
                    commit: None,
                    bound_web_origin: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://app.example.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    assert_eq!(s_gb.domain_profile(), CaseDomainProfile::Greybox);
    assert!(!s_gb.is_pure_whitebox());

    let s_bb = CaseStore::new(tmp.path().join("c-bb"))
        .open_case(
            "c-bb",
            "bb",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    assert_eq!(s_bb.domain_profile(), CaseDomainProfile::BlackboxNetwork);
    assert!(!s_bb.is_pure_whitebox());
}

#[test]
fn whitebox_repo_focus_matching_builtin_caps_and_war_board_tag() {
    use crate::{
        ActorRole, Intent, IntentKind, IntentStatus,
        projection::{parse_repo_target_atom, split_target_spec_atoms},
    };

    // Atom parsing & splitting edge cases (including UTF-8 safety and URL `+` preservation).
    assert_eq!(
        parse_repo_target_atom("repo:sample-app/admin/api/post_item.php:47-48"),
        Some(("sample-app", "admin/api/post_item.php"))
    );
    assert_eq!(
        parse_repo_target_atom("repo:sample-app (admin/*.php)"),
        Some(("sample-app", ""))
    );
    assert_eq!(parse_repo_target_atom("目标路径"), None);
    assert_eq!(
        split_target_spec_atoms("repo:a+repo:b+repo:c"),
        vec!["repo:a", "repo:b", "repo:c"]
    );
    assert_eq!(
        split_target_spec_atoms("repo:a/x.php + repo:b/y.php"),
        vec!["repo:a/x.php", "repo:b/y.php"]
    );
    assert_eq!(
        split_target_spec_atoms("https://example.test/a+b"),
        vec!["https://example.test/a+b"]
    );

    let tmp = tempfile::tempdir().unwrap();
    let r1_dir = tmp.path().join("r1");
    let r2_dir = tmp.path().join("r2");
    std::fs::create_dir_all(&r1_dir).unwrap();
    std::fs::create_dir_all(&r2_dir).unwrap();
    let store = CaseStore::new(tmp.path().join("c-focus"));
    store
        .open_case_in_program(
            "c-focus",
            "wb focus",
            vec![
                TargetSpec::RepoPath {
                    id: "r1".into(),
                    path: r1_dir.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                },
                TargetSpec::RepoPath {
                    id: "r2".into(),
                    path: r2_dir.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
            None,
            None,
            vec!["repo:r1".into()],
        )
        .unwrap();

    let mk_intent = |id: &str, target: &str, caps: &[&str]| Intent {
        id: id.into(),
        title: id.into(),
        description: "desc".into(),
        kind: IntentKind::DeepDive,
        target: Some(target.into()),
        status: IntentStatus::Open,
        required_capabilities: caps.iter().map(|s| (*s).to_string()).collect(),
        ..Intent::default()
    };
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            mk_intent(
                "int-sub",
                "repo:r1/sem/api/post.php + extra.php",
                &["repo_read", "static_code_proof"],
            ),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            mk_intent("int-compact", "repo:r1+repo:r2", &[]),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            mk_intent("int-oof", "repo:r2/api/other.php", &[]),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            mk_intent("int-prefix-trap", "repo:r1-extra/api/x.php", &[]),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            mk_intent(
                "int-real-cap",
                "repo:r1/api/admin.php",
                &["admin_privilege"],
            ),
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    assert!(st.is_focus_target_within_scope("repo:r1/sem"));
    assert!(!st.is_focus_target_within_scope("repo:unknown/sem"));

    assert!(st.is_intent_claimable_open(&st.intents["int-sub"]));
    assert!(st.is_intent_claimable_open(&st.intents["int-compact"]));
    assert!(!st.is_intent_claimable_open(&st.intents["int-oof"]));
    assert!(st.is_intent_out_of_focus(&st.intents["int-oof"]));
    assert!(st.is_intent_out_of_focus(&st.intents["int-prefix-trap"]));
    assert!(!st.is_intent_claimable_open(&st.intents["int-real-cap"]));

    // Subpath narrowing respects `/` boundary and rejects `..`.
    let mut narrowed = (*st).clone();
    narrowed.focus_targets = vec!["repo:r1/sem".into()];
    assert!(narrowed.matches_focus_targets("repo:r1/sem/api.php"));
    assert!(!narrowed.matches_focus_targets("repo:r1/semi/api.php"));
    assert!(!narrowed.matches_focus_targets("repo:r1/sem/../api.php"));
    assert!(!narrowed.matches_focus_targets("repo:r1"));

    // War-board summary marks out-of-focus open intents as OUT_OF_FOCUS instead of READY.
    let wb = st.war_board_summary();
    assert!(wb.contains("OUT_OF_FOCUS] `int-oof`"), "war_board:\n{wb}");
    assert!(wb.contains("READY] `int-sub`"), "war_board:\n{wb}");
    assert!(
        wb.contains("DAG_BLOCKED(deps={}, caps={\"admin_privilege\"})] `int-real-cap`"),
        "war_board:\n{wb}"
    );

    // BlackboxNetwork must NOT auto-satisfy `static_code_proof`.
    let bb_store = CaseStore::new(tmp.path().join("c-bb-cap"));
    bb_store
        .open_case(
            "c-bb-cap",
            "bb",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    bb_store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            mk_intent(
                "int-bb-cap",
                "https://app.example.test/api",
                &["static_code_proof"],
            ),
        )
        .unwrap();
    let st_bb = bb_store.read_arc().unwrap();
    assert!(!st_bb.is_intent_dag_ready(&st_bb.intents["int-bb-cap"]));
}
