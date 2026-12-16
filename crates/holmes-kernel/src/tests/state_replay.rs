use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use super::common::{intel_finding, open_default_case, open_intel_case};
use crate::cognition::{
    CognitionNote, Intent, IntentAffinity, IntentKind, IntentStatus, NoteKind, Primitive,
};
use crate::events::{Event, LedgerEntry};
use crate::mind_palace::{EpisodicCard, MindPalaceKind, MindPalaceSearchQuery, MindPalaceStore};
use crate::model::{
    ActorRole, BoundaryPolicy, CaseOperationalState, DenyRule, ExecutionRecord, ExecutionStatus,
    Finding, FindingClass, FindingInstance, FindingStatus, InstanceVerificationStatus,
    SeverityCandidate, TargetSpec, VerificationOutcome, VerificationReceipt, VerificationSpec,
};
use crate::program::AssetProgramStore;
use crate::projection::EventQuery;
use crate::store::CaseStore;
use crate::{Error, unix_millis};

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
        mechanism_template: None,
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
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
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
                denial_kind: None,
                attempt_id: None,
                capability_receipts: Vec::new(),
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
            expect_harness_stdout_contains: None,
            trace_spans: Vec::new(),
            preconditions: Vec::new(),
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
        claim_kind: None,
        attempt_id: None,
        claim: None,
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
                assurance_level: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 1,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                    taint_carrying: false,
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
                        taint_carrying: false,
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
                claim_kind: None,
                claim: None,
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
                assurance_level: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 2,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                        envelope_verdict: None,
                        business_code: None,
                        attempt_id: None,
                        explicit_ban_signature: false,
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
                        envelope_verdict: None,
                        business_code: None,
                        attempt_id: None,
                        explicit_ban_signature: false,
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
                        envelope_verdict: None,
                        business_code: None,
                        attempt_id: None,
                        explicit_ban_signature: false,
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
                mechanism_template: None,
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
                mechanism_template: None,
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
                    mechanism_template: None,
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
                    mechanism_template: None,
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
                    mechanism_template: None,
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
                mechanism_template: None,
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
        step_id: None,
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
        expect_json_pointer_equals: Default::default(),
        expect_json_pointer_ne_var: Default::default(),
        ..Default::default()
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
        assurance_level: None,
        artifact_hashes: [art.hash.clone()].into(),
        verified_at_ms: unix_millis(),
        max_severity: None,
        claim_hash: None,
        expired: false,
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
        assurance_level: None,
        artifact_hashes: BTreeSet::new(),
        verified_at_ms: 1,
        max_severity: None,
        claim_hash: None,
        expired: false,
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
