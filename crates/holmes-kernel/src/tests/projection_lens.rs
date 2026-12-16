use std::collections::BTreeSet;

use super::common::{open_default_case, record_wire_http_exchange};
use crate::cognition::{
    CognitionNote, CognitiveBasis, DeadEnd, Gap, GapStatus, Hypothesis, HypothesisStatus,
    ImplementationAssumption, Intent, IntentAffinity, IntentKind, IntentStatus, Invariant,
    NoteKind, Primitive, ProductModel, ProductModelEntry, ProductModelEntryKind, RequirementSource,
    VersionedObjectRef,
};
use crate::events::Event;
use crate::model::{
    ActorRole, BoundaryPolicy, CrystallizedTool, EndpointObservation, EndpointSignal,
    ExecutionRecord, ExecutionStatus, TargetSpec, endpoint_path_template,
};
use crate::projection::EndpointCoverageFilter;
use crate::store::CaseStore;
use crate::{Error, unix_millis};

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
                taint_carrying: false,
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
                deep_required: false,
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
                taint_carrying: false,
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
            envelope_verdict: None,
            business_code: None,
            attempt_id: None,
            explicit_ban_signature: false,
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
            envelope_verdict: None,
            business_code: None,
            attempt_id: None,
            explicit_ban_signature: false,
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
                verified: true,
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
                denial_kind: None,
                attempt_id: None,
                capability_receipts: Vec::new(),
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
    // Operator creates a Goal -> `created_by_role` stamped as `Operator` (eligible for Band-0 P0 at priority >= 260).
    // Lead Goals stay in Band 3/4 under v4.2.3 P1.5 so LLM planners cannot starve System-1 strikes.
    store
        .upsert_goal(
            ActorRole::Lead,
            "lead-1",
            Goal {
                id: "goal-lead".into(),
                title: "Lead campaign milestone".into(),
                status: GoalStatus::InProgress,
                priority: 160,
                ..Goal::default()
            },
        )
        .unwrap();
    store
        .upsert_goal(
            ActorRole::Operator,
            "operator",
            Goal {
                id: "goal-op".into(),
                title: "Operator urgent SSO key audit".into(),
                status: GoalStatus::InProgress,
                priority: 350,
                ..Goal::default()
            },
        )
        .unwrap();

    // Seed Phase3 intent (`priority=160`, DeepDive in Band 3, linked to Strategist goal) -> MUST NOT preempt Phase2!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-p3-cors".into(),
                title: "Audit CORS reflection on public catalog".into(),
                description: "Check Access-Control-Allow-Origin".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("cors_misconfig".into()),
                priority: 160,
                goal_id: Some("goal-strat".into()),
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // Phase2 core impact intent (`priority=120`, DeepDive in Band 3)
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
                priority: 120,
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // Phase1 auth unlock intent (`priority=125`, DeepDive in Band 3)
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-p1-auth".into(),
                title: "Unlock JWT session minting".into(),
                description: "Analyze login flow".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("authn_session".into()),
                priority: 125,
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // Kernel System-1 bridged Chain intent (`Band 1`: `Runtime` + `KernelAutoBridgedGapChain`)
    let art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "prim", b"ok")
        .unwrap();
    store
        .record_primitive(
            ActorRole::Runtime,
            "vault-sync",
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
            ActorRole::Runtime,
            "anomaly-triage",
            Intent {
                id: "int-bridged-chain".into(),
                title: "Chain HMAC signer to internal payout".into(),
                description: "Forge signed payout request".into(),
                kind: IntentKind::Chain,
                target: Some(origin.into()),
                priority: 200,
                source_primitive_ids: ["prim-signer".into()].into(),
                system1_origin: Some(
                    crate::cognition::System1IntentOrigin::KernelAutoBridgedGapChain,
                ),
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // Band 0 Operator-goal intent (`priority=300`, `goal_id = "goal-op"`, even if hygiene-worded)
    store
        .upsert_intent(
            ActorRole::Operator,
            "operator",
            Intent {
                id: "int-p0-op".into(),
                title: "Check open redirect for OAuth code leak".into(),
                description: "Operator-directed P0".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                priority: 300,
                goal_id: Some("goal-op".into()),
                created_at_ms: 10_000,
                ..Intent::default()
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    assert!(!st.is_operator_only_goal("goal-strat"));
    assert!(!st.is_operator_only_goal("goal-lead"));
    assert!(st.is_operator_only_goal("goal-op"));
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

    // At `now_ms = 20_000` (before 15-min aging): `Band0(Operator) > Band1(System1 BridgedChain) > Band3(Phase1 > Phase2 > Phase3)`!
    let ordered_ids: Vec<&str> = st
        .next_claimable_intents("worker-1", 20_000, 10)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(
        ordered_ids,
        vec![
            "int-p0-op",
            "int-bridged-chain",
            "int-p1-auth",
            "int-p2-wallet",
            "int-p3-cors",
        ]
    );

    // At `now_ms = 920_000` (>= 15 min after `created_at_ms = 10_000`), `int-p3-cors` ages up to
    // `Phase2CoreImpact`, and with `priority = 160` + active Goal beats `int-p2-wallet` (`priority = 120`)
    // within Band 3 while staying strictly behind `Phase1` (`int-p1-auth`), Band 1, and Band 0!
    let aged_ids: Vec<&str> = st
        .next_claimable_intents("worker-1", 920_000, 10)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(
        aged_ids,
        vec![
            "int-p0-op",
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
                deep_required: false,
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
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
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
