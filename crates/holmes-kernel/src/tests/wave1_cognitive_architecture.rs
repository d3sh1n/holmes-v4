use std::collections::{BTreeMap, BTreeSet};

use tempfile::tempdir;

use super::common::{ledger_exec, ledger_obs, open_default_case, record_wire_http_exchange};
use crate::attempt::{
    Attempt, AttemptOutcome, AttemptStatus, AttemptTokenUsage, AttributionConfidence,
    CoverageEvidenceLevel, EvidenceLink, EvidenceRelation, EvidenceSubject,
};
use crate::cognition::{
    AnomalyLead, AnomalyLeadKind, BlockedEdge, CognitionNote, DeadEnd, Gap, GapStatus, Hypothesis,
    HypothesisStatus, Intent, IntentKind, IntentStatus, NoteKind, Primitive, SettlementVerdict,
    System1IntentOrigin,
};
use crate::events::{AttemptSettlementCommit, Event};
use crate::evolution::{
    BASELINE_UNEXPOSED_ASSET_ID, ExperienceTelemetry, ExperienceTelemetryStore,
    PlatformEvolutionStore, summarize_experience_telemetry,
};
use crate::model::{
    ActorRole, BoundaryPolicy, CalibrationSource, CaseExecutionPhase, DeferralKind,
    DeferredDirection, EndpointObservation, EndpointSignal, EnvelopeVerdict, ExecutionRecord,
    ExecutionStatus, Finding, FindingClaimKind, FindingClass, FindingCurationPatch,
    FindingGranularity, FindingInstance, FindingStatus, FiveDimOperationKey, HttpRaceMode,
    HttpSequenceStep, ImportedTrafficSummary, InstanceVerificationStatus, MAX_ENDPOINT_NODES,
    MAX_OPERATION_VECTORS_PER_METHOD, OPERATION_VECTOR_OVERFLOW_KEY, OobCanaryRecord,
    OobDaemonCapability, OobHitSummary, OperationExtractorRule, OperationPenetrationRecord,
    OriginProtocolExtractors, PenetrationDepth, RequiredAxis, RiskCoverageEntry,
    RiskCoverageOutcome, SeverityCandidate, TargetSpec, VerificationOutcome, VerificationReceipt,
    VerificationSpec,
};
use crate::projection::EndpointCoverageFilter;
use crate::projection_sqlite::ProjectionSqliteIndex;
use crate::store::CaseStore;

#[test]
fn attempt_lifecycle_indices_legacy_synthesis_and_crash_recovery() {
    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());

    let intent = Intent {
        id: "int-wave1-1".into(),
        title: "Probe refund authorization boundary".into(),
        description: "Verify cross-tenant refund enforcement".into(),
        kind: IntentKind::DeepDive,
        status: IntentStatus::Open,
        priority: 80,
        target: Some("https://app.example.test:8443/api/refund".into()),
        ..Default::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead-1", intent)
        .unwrap();

    // 1. Legacy execution with `attempt_id == None` synthesizes deterministic `legacy-attempt-<intent_id>-1`
    //    with `AttributionConfidence::Inferred` (`10.1 #1-#2`).
    let mut legacy_obs = ledger_obs(
        "POST",
        "/api/refund",
        "owner",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    legacy_obs.origin = "https://app.example.test:8443".into();
    legacy_obs.intent_id = Some("int-wave1-1".into());
    legacy_obs.attempt_id = None;
    store
        .record_execution(ExecutionRecord {
            id: "exec-legacy-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-legacy".into(),
            tool: "http_request".into(),
            target: Some("https://app.example.test:8443/api/refund".into()),
            args_preview: "POST /api/refund".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: BTreeSet::new(),
            started_at_ms: 100,
            finished_at_ms: Some(120),
            intent_id: Some("int-wave1-1".into()),
            error: None,
            endpoint: Some(legacy_obs),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let st_legacy = store.read_arc().unwrap();
    let eff_legacy = st_legacy.effective_attempts_for_intent("int-wave1-1");
    assert_eq!(eff_legacy.len(), 1);
    assert_eq!(eff_legacy[0].id, "legacy-attempt-int-wave1-1-1");
    assert_eq!(
        eff_legacy[0].attribution_confidence,
        AttributionConfidence::Inferred
    );
    assert_eq!(eff_legacy[0].tool_call_count, 1);

    // 2. Start a first-class `Attempt` and verify `ExecutionRecorded` -> `EndpointObservation`
    //    `attempt_id` inheritance and secondary indices.
    store
        .claim_intent(st_legacy.revision, "int-wave1-1", "worker-1", 60_000)
        .unwrap();
    let att = Attempt {
        id: "att-wave1-1".into(),
        intent_id: "int-wave1-1".into(),
        hypothesis_id: None,
        parent_attempt_id: None,
        worker_id: "worker-1".into(),
        actor: ActorRole::Worker,
        model_route: "claude-sonnet-4-5".into(),
        provider_id: Some("anthropic".into()),
        prompt_snapshot_hash: None,
        tool_snapshot_hash: None,
        started_at_ms: 200,
        finished_at_ms: None,
        status: AttemptStatus::Running,
        turn_budget: 16,
        token_budget: Some(64_000),
        tokens_used: AttemptTokenUsage::default(),
        tool_call_count: 0,
        lineage_capsule_hash: None,
        outcome: None,
        mounted_card_ids: ["playbook-bola".to_string()].into(),
        explicitly_cited_card_ids: BTreeSet::new(),
        attribution_confidence: AttributionConfidence::Exact,
        updated_at_revision: 0,
    };
    let st_started = store
        .start_attempt(ActorRole::Worker, "worker-1", att)
        .unwrap();
    assert_eq!(
        st_started.intents["int-wave1-1"]
            .active_attempt_id
            .as_deref(),
        Some("att-wave1-1")
    );
    assert_eq!(
        st_started
            .attempts_by_intent
            .get("int-wave1-1")
            .cloned()
            .unwrap_or_default(),
        vec!["att-wave1-1".to_string()]
    );

    let mut att_obs = ledger_obs(
        "POST",
        "/api/refund",
        "attacker",
        Some(403),
        EndpointSignal::AuthWall,
        true,
    );
    att_obs.origin = "https://app.example.test:8443".into();
    att_obs.intent_id = Some("int-wave1-1".into());
    att_obs.attempt_id = None; // Must inherit from ExecutionRecord.attempt_id!
    let st_exec = store
        .record_execution(ExecutionRecord {
            id: "exec-att-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some("https://app.example.test:8443/api/refund".into()),
            args_preview: "POST /api/refund".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(403),
            artifact_hashes: BTreeSet::new(),
            started_at_ms: 210,
            finished_at_ms: Some(230),
            intent_id: Some("int-wave1-1".into()),
            error: None,
            endpoint: Some(att_obs),
            intel_usage: None,
            denial_kind: None,
            attempt_id: Some("att-wave1-1".into()),
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let recorded_exec = st_exec
        .executions
        .get("exec-att-1")
        .expect("exec-att-1 must exist");
    assert_eq!(
        recorded_exec
            .endpoint
            .as_ref()
            .and_then(|ep| ep.attempt_id.as_deref()),
        Some("att-wave1-1"),
        "EndpointObservation must inherit ExecutionRecord.attempt_id when None"
    );
    assert_eq!(
        st_exec
            .executions_by_attempt
            .get("att-wave1-1")
            .cloned()
            .unwrap_or_default(),
        vec!["exec-att-1".to_string()]
    );

    let eff_both = st_exec.effective_attempts_for_intent("int-wave1-1");
    assert_eq!(eff_both.len(), 2);
    assert!(
        eff_both
            .iter()
            .any(|a| a.id == "att-wave1-1"
                && a.attribution_confidence == AttributionConfidence::Exact)
    );
    assert!(eff_both.iter().any(|a| {
        a.id == "legacy-attempt-int-wave1-1-1"
            && a.attribution_confidence == AttributionConfidence::Inferred
    }));

    let st_finished = store
        .finish_attempt(
            ActorRole::Worker,
            "worker-1",
            "att-wave1-1",
            AttemptOutcome::Completed,
            AttemptTokenUsage {
                prompt_tokens: 1_200,
                completion_tokens: 300,
                cached_tokens: 800,
                total_tokens: 1_500,
            },
            1,
            None,
        )
        .unwrap();
    assert_eq!(
        st_finished.attempts["att-wave1-1"].status,
        AttemptStatus::Succeeded
    );
    assert_eq!(
        st_finished.attempts["att-wave1-1"].outcome,
        Some(AttemptOutcome::Completed)
    );

    // 3. Crash-safe recovery sweep transitions orphaned non-terminal attempts to `OutcomeUnknown`.
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-orphan-crashed".into(),
                intent_id: "int-wave1-1".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "claude-sonnet-4-5".into(),
                started_at_ms: 300,
                status: AttemptStatus::Settling,
                turn_budget: 8,
                ..Default::default()
            },
        )
        .unwrap();

    let recovered = store
        .recover_orphaned_attempts_as_outcome_unknown()
        .unwrap();
    assert_eq!(recovered, 1);
    let st_after_recovery = store.read_arc().unwrap();
    let orphan = &st_after_recovery.attempts["att-orphan-crashed"];
    assert_eq!(orphan.status, AttemptStatus::OutcomeUnknown);
    assert_eq!(orphan.outcome, Some(AttemptOutcome::OutcomeUnknown));
}

#[test]
fn attempt_settlement_committed_fencing_blocks_zombie_zero_partial_mutations() {
    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());

    let origin = "https://app.example.test:8443";
    let art_hash = record_wire_http_exchange(
        &store,
        "exec-fence-wire-1",
        origin,
        "GET",
        "/api/orders/42",
        "attacker",
        Some(403),
        EndpointSignal::AuthWall,
        &["authorization"],
        None,
        br#"{"error":"forbidden"}"#,
    );

    let st0 = store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-fence".into(),
                title: "Test BOLA on /api/orders/{id}".into(),
                description: "Verify cross-tenant order access".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Open,
                priority: 90,
                target: Some(format!("{origin}/api/orders/{{id}}")),
                risk_area: Some("idor_bac".into()),
                ..Default::default()
            },
        )
        .unwrap();

    // Worker alpha claims and starts attempt alpha.
    store
        .claim_intent(st0.revision, "int-fence", "worker-alpha", 1_000)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-alpha",
            Attempt {
                id: "att-alpha".into(),
                intent_id: "int-fence".into(),
                worker_id: "worker-alpha".into(),
                actor: ActorRole::Worker,
                model_route: "claude-sonnet-4-5".into(),
                started_at_ms: 1_000,
                status: AttemptStatus::Running,
                turn_budget: 12,
                ..Default::default()
            },
        )
        .unwrap();

    // Worker alpha's lease is reopened and worker-beta claims and starts `att-beta`.
    let reopened_st = store
        .finish_or_reopen_intent("worker-alpha", "int-fence", IntentStatus::Open)
        .unwrap()
        .expect("reopen intent");
    store
        .claim_intent(reopened_st.revision, "int-fence", "worker-beta", 60_000)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-beta",
            Attempt {
                id: "att-beta".into(),
                intent_id: "int-fence".into(),
                worker_id: "worker-beta".into(),
                actor: ActorRole::Worker,
                model_route: "claude-sonnet-4-5".into(),
                started_at_ms: 2_000,
                status: AttemptStatus::Running,
                turn_budget: 12,
                ..Default::default()
            },
        )
        .unwrap();

    let snapshot_before_zombie = store.read_arc().unwrap();
    let build_bundle = |attempt_id: &str, worker_id: &str, st: &crate::CaseState| {
        let mut intent_after = st.intents["int-fence"].clone();
        intent_after.status = IntentStatus::Completed;
        intent_after.claimed_by = None;
        intent_after.lease_expires_at_ms = None;
        AttemptSettlementCommit {
            attempt_id: attempt_id.into(),
            intent_id: "int-fence".into(),
            lease_owner: worker_id.into(),
            intent_after,
            attempt_outcome: AttemptOutcome::Completed,
            usage: AttemptTokenUsage {
                prompt_tokens: 500,
                completion_tokens: 100,
                cached_tokens: 0,
                total_tokens: 600,
            },
            tool_call_count: 1,
            capsule_hash: None,
            risk_coverage: vec![RiskCoverageEntry {
                surface_key: format!("{origin}/api/orders/{{id}}"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::RuledOut,
                reason: "403 enforced".into(),
                artifact_hashes: [art_hash.clone()].into(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: Some("Tenant RBAC guard".into()),
                recorded_by: worker_id.into(),
                updated_at_revision: 0,
            }],
            axes_evaluated: vec![(
                FiveDimOperationKey::new(origin, "/api/orders/{id}", "GET", "*", 0),
                [RequiredAxis::ParamErrorOracle].into(),
                [art_hash.clone()].into(),
            )],
            dead_ends: vec![DeadEnd {
                fingerprint: format!("fp-{worker_id}"),
                target: format!("{origin}/api/orders/{{id}}"),
                reason: "RBAC check blocks cross-user ID".into(),
                artifact_hashes: [art_hash.clone()].into(),
                recorded_at_revision: 0,
            }],
            gaps: vec![Gap {
                id: format!("gap-{worker_id}"),
                target: origin.into(),
                target_invariant_id: None,
                description: "Need admin token to test staff override".into(),
                required_capability: "admin_jwt".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            }],
            deferred_directions: vec![DeferredDirection {
                id: format!("def-{worker_id}"),
                workstream: "Archive endpoint review".into(),
                kind: DeferralKind::Deferred,
                reason: "Deferred secondary check".into(),
                affected_scope: origin.into(),
                related_intent_ids: vec!["int-fence".into()],
                actor: ActorRole::Worker,
                created_at_ms: 2_500,
                updated_at_ms: 2_500,
                resolved: false,
            }],
            blocked_edges: vec![BlockedEdge {
                surface_key: format!("{origin}/api/internal"),
                required_capability: "mtls_client_cert".into(),
                reason: "Client cert required".into(),
                credential_epoch: 0,
                waived: false,
            }],
            anomaly_leads: vec![AnomalyLead {
                id: format!("anom-{worker_id}"),
                kind: AnomalyLeadKind::ErrorOracleFastVerify,
                surface_key: format!("{origin}/api/orders/{{id}}"),
                summary: "403 vs 404 differential".into(),
                evidence_artifact_hashes: [art_hash.clone()].into(),
                ..Default::default()
            }],
            recon_notes: vec![CognitionNote {
                id: format!("note-{worker_id}"),
                kind: NoteKind::Modeling,
                target: Some(origin.into()),
                content: "Order IDs use sequential integer keys".into(),
                artifact_hashes: [art_hash.clone()].into(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            }],
            evidence_links: vec![EvidenceLink {
                attempt_id: attempt_id.into(),
                execution_id: "exec-fence-wire-1".into(),
                artifact_hash: art_hash.clone(),
                relation: EvidenceRelation::NegativeControl,
                subject: EvidenceSubject::CoverageCell {
                    key: format!("{origin}|GET|/api/orders/{{id}}|idor_bac"),
                },
                note: Some("403 forbidden on cross-tenant read".into()),
            }],
        }
    };

    // 1. Zombie `worker-alpha` fails CAS cleanly with `Ok(None)` and ZERO partial mutations!
    let zombie_cas = store
        .commit_attempt_settlement_cas(ActorRole::Worker, "worker-alpha", |st| {
            Some(build_bundle("att-alpha", "worker-alpha", st))
        })
        .unwrap();
    assert!(
        zombie_cas.is_none(),
        "fenced-out zombie worker must return Ok(None)"
    );

    // Also prove direct `append_event` is rejected at `CaseState::apply` fencing gate with ZERO state mutation!
    let zombie_commit = build_bundle("att-alpha", "worker-alpha", &snapshot_before_zombie);
    let direct_err = store.append_event(
        snapshot_before_zombie.revision,
        ActorRole::Worker,
        "worker-alpha",
        Event::AttemptSettlementCommitted {
            commit: Box::new(zombie_commit),
        },
    );
    assert!(
        direct_err.is_err(),
        "direct AttemptSettlementCommitted from fenced-out worker must fail"
    );

    let after_zombie = store.read_arc().unwrap();
    assert_eq!(after_zombie.revision, snapshot_before_zombie.revision);
    assert!(after_zombie.risk_coverage.is_empty());
    assert!(after_zombie.dead_ends.is_empty());
    assert!(after_zombie.gaps.is_empty());
    assert!(after_zombie.deferred_directions.is_empty());
    assert!(after_zombie.blocked_edges.is_empty());
    assert!(after_zombie.anomaly_leads.is_empty());
    assert!(after_zombie.notes.is_empty());
    assert!(after_zombie.evidence_links.is_empty());
    assert_eq!(
        after_zombie.intents["int-fence"].status,
        IntentStatus::Claimed
    );
    assert_eq!(
        after_zombie.intents["int-fence"].claimed_by.as_deref(),
        Some("worker-beta")
    );

    // 2. Active lease owner `worker-beta` commits the entire bundle atomically in ONE revision!
    let committed = store
        .commit_attempt_settlement_cas(ActorRole::Worker, "worker-beta", |st| {
            Some(build_bundle("att-beta", "worker-beta", st))
        })
        .unwrap()
        .expect("valid lease owner must commit atomically");

    assert_eq!(committed.revision, snapshot_before_zombie.revision + 1);
    assert_eq!(
        committed.intents["int-fence"].status,
        IntentStatus::Completed
    );
    assert_eq!(
        committed.attempts["att-beta"].status,
        AttemptStatus::Succeeded
    );
    assert_eq!(committed.risk_coverage.len(), 1);
    assert_eq!(committed.dead_ends.len(), 1);
    assert_eq!(committed.gaps.len(), 1);
    assert_eq!(committed.deferred_directions.len(), 1);
    assert_eq!(committed.blocked_edges.len(), 1);
    assert_eq!(committed.anomaly_leads.len(), 1);
    assert_eq!(committed.notes.len(), 1);
    assert_eq!(committed.evidence_links.len(), 1);
    assert_eq!(
        committed
            .evidence_by_artifact
            .get(&art_hash)
            .map(Vec::len)
            .unwrap_or(0),
        1
    );

    // Cold reload from disk verifies deterministic replay of `AttemptSettlementCommitted`.
    let reopened = CaseStore::new(tmp.path()).read_arc().unwrap();
    assert_eq!(reopened.revision, committed.revision);
    assert_eq!(reopened.head_hash, committed.head_hash);
    assert_eq!(reopened.evidence_links.len(), 1);
    assert_eq!(reopened.evidence_by_artifact.get(&art_hash), Some(&vec![0]));
}

#[test]
fn hypothesis_deep_evidence_backing_and_finding_claim_hash_invalidation() {
    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());
    let origin = "https://app.example.test:8443";

    let art_pos = record_wire_http_exchange(
        &store,
        "exec-hyp-pos",
        origin,
        "GET",
        "/api/invoices/999",
        "attacker",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"id":999,"owner":"victim","total":4200}"#,
    );
    let art_neg = record_wire_http_exchange(
        &store,
        "exec-hyp-neg",
        origin,
        "GET",
        "/api/invoices/999",
        "anonymous",
        Some(401),
        EndpointSignal::AuthWall,
        &[],
        None,
        br#"{"error":"unauthorized"}"#,
    );

    // 1. HypothesisStatus::Inconclusive serde + `deep_required` evidence backing (`WP5`).
    let inconc_json = serde_json::to_string(&HypothesisStatus::Inconclusive).unwrap();
    assert_eq!(inconc_json, "\"inconclusive\"");

    let mk_hyp = |status: HypothesisStatus| Hypothesis {
        id: "hyp-deep-1".into(),
        target: format!("{origin}/api/invoices/{{id}}"),
        title: "Invoice read endpoint lacks tenant ownership check".into(),
        mechanism: "Controller queries invoice by primary key without tenant_id predicate".into(),
        conditions: Vec::new(),
        status,
        competing_hypothesis_ids: BTreeSet::new(),
        expected_observations: vec!["200 OK with victim invoice JSON".into()],
        falsification_conditions: vec!["403/404 for non-owner tenant".into()],
        product_model_ref: None,
        invariant_ref: None,
        assumption_ref: None,
        supporting_artifacts: BTreeSet::new(),
        contrary_artifacts: BTreeSet::new(),
        deep_required: true,
        updated_at_revision: 0,
    };

    // Deep `Supported` without supporting artifacts or `EvidenceLink` must be rejected!
    assert!(
        store
            .upsert_hypothesis(
                ActorRole::Worker,
                "worker-1",
                mk_hyp(HypothesisStatus::Supported),
            )
            .is_err()
    );

    // Link supporting `EvidenceLink` -> `Supported` now succeeds!
    store
        .link_evidence(
            ActorRole::Worker,
            "worker-1",
            vec![EvidenceLink {
                attempt_id: "att-h1".into(),
                execution_id: "exec-hyp-pos".into(),
                artifact_hash: art_pos.clone(),
                relation: EvidenceRelation::Supporting,
                subject: EvidenceSubject::Hypothesis {
                    id: "hyp-deep-1".into(),
                },
                note: Some("Attacker received victim invoice".into()),
            }],
        )
        .unwrap();
    store
        .upsert_hypothesis(
            ActorRole::Worker,
            "worker-1",
            mk_hyp(HypothesisStatus::Supported),
        )
        .unwrap();

    // Deep `Refuted` still fails until contrary/negative-control evidence is linked!
    assert!(
        store
            .upsert_hypothesis(
                ActorRole::Worker,
                "worker-1",
                mk_hyp(HypothesisStatus::Refuted),
            )
            .is_err()
    );
    store
        .link_evidence(
            ActorRole::Worker,
            "worker-1",
            vec![EvidenceLink {
                attempt_id: "att-h1".into(),
                execution_id: "exec-hyp-neg".into(),
                artifact_hash: art_neg,
                relation: EvidenceRelation::NegativeControl,
                subject: EvidenceSubject::Hypothesis {
                    id: "hyp-deep-1".into(),
                },
                note: Some("Negative control 401".into()),
            }],
        )
        .unwrap();
    store
        .upsert_hypothesis(
            ActorRole::Worker,
            "worker-1",
            mk_hyp(HypothesisStatus::Refuted),
        )
        .unwrap();

    // 2. `Finding::canonical_claim_hash()` & `FindingCurated` invalidation (`Phase 3` line 461).
    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/api/invoices/999"),
        headers: [("Authorization".into(), "Bearer attacker-tok".into())].into(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("\"owner\":\"victim\"".into()),
        expect_header_contains: None,
        negative_control_url: Some(format!("{origin}/api/invoices/999")),
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: Some("\"owner\":\"victim\"".into()),
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    let spec_hash = spec.canonical_hash();
    let finding = Finding {
        id: "find-claim-1".into(),
        title: "Cross-tenant invoice disclosure".into(),
        class: FindingClass::BrokenAccessControl,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-639".into()),
        target: format!("{origin}/api/invoices/999"),
        summary: "Initial summary".into(),
        impact: "Attacker reads victim invoice".into(),
        remediation: Some("Enforce tenant_id filter".into()),
        hypothesis_id: Some("hyp-deep-1".into()),
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art_pos].into(),
        verification: spec,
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
        claim_kind: Some(FindingClaimKind::Read),
        attempt_id: Some("att-h1".into()),
        claim: Some("tenant-B user reads tenant-A invoice #999".into()),
    };
    let initial_claim_hash = finding.canonical_claim_hash();
    store
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap();

    let ver_art = store
        .store_artifact(
            ActorRole::Verifier,
            "verifier-1",
            "application/json",
            "verify:find-claim-1",
            br#"{"verified":true}"#,
        )
        .unwrap();

    // Mismatched `claim_hash` on `VerificationReceipt` must NOT verify the finding!
    let bad_receipt = VerificationReceipt {
        id: "ver-bad-claim".into(),
        finding_id: "find-claim-1".into(),
        verifier_id: "verifier-1".into(),
        verifier_model: None,
        verification_hash: Some(spec_hash.clone()),
        claim_hash: Some("0".repeat(64)),
        outcome: VerificationOutcome::Verified,
        expired: false,
        summary: "Stale claim hash".into(),
        repair_hint: None,
        max_severity: None,
        assurance_level: None,
        artifact_hashes: [ver_art.hash.clone()].into(),
        verified_at_ms: 1_500,
    };
    let st_after_bad = store
        .verify_finding(ActorRole::Verifier, "verifier-1", bad_receipt)
        .unwrap();
    assert_eq!(
        st_after_bad.findings["find-claim-1"].status,
        FindingStatus::Candidate,
        "mismatched receipt.claim_hash must not promote Candidate to Verified"
    );

    // Matching `claim_hash` promotes finding to `Verified`.
    let good_receipt = VerificationReceipt {
        id: "ver-good-claim".into(),
        finding_id: "find-claim-1".into(),
        verifier_id: "verifier-1".into(),
        verifier_model: None,
        verification_hash: Some(spec_hash),
        claim_hash: Some(initial_claim_hash.clone()),
        outcome: VerificationOutcome::Verified,
        expired: false,
        summary: "Verified exact claim contract".into(),
        repair_hint: None,
        max_severity: None,
        assurance_level: None,
        artifact_hashes: [ver_art.hash].into(),
        verified_at_ms: 1_600,
    };
    let st_verified = store
        .verify_finding(ActorRole::Verifier, "verifier-1", good_receipt)
        .unwrap();
    assert_eq!(
        st_verified.findings["find-claim-1"].status,
        FindingStatus::Verified
    );
    assert!(
        st_verified.findings["find-claim-1"]
            .needs_verification_for_current_spec()
            .is_none()
    );

    // Editorial prose curation (`summary` only) preserves `canonical_claim_hash` and `Verified` status.
    let st_prose = store
        .curate_finding(
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "find-claim-1".into(),
                summary: Some("Polished report prose without changing claim".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        st_prose.findings["find-claim-1"].canonical_claim_hash(),
        initial_claim_hash
    );
    assert_eq!(
        st_prose.findings["find-claim-1"].status,
        FindingStatus::Verified
    );

    // Semantic `claim` mutation changes `canonical_claim_hash` and immediately demotes `Verified -> Candidate`!
    let st_mutated = store
        .curate_finding(
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "find-claim-1".into(),
                claim: Some("unauthenticated user mutates all invoices".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let f_after = &st_mutated.findings["find-claim-1"];
    assert_ne!(f_after.canonical_claim_hash(), initial_claim_hash);
    assert_eq!(
        f_after.status,
        FindingStatus::Candidate,
        "mutating claim must invalidate Verified status and require re-verification"
    );
    assert!(f_after.needs_verification_for_current_spec().is_some());

    // Cold ledger replay (`is_replay = true`) must produce identical `Candidate` demotion (`B1`).
    let cold_replayed = CaseStore::new(tmp.path()).read_arc().unwrap();
    assert_eq!(
        cold_replayed.findings["find-claim-1"].status,
        FindingStatus::Candidate,
        "cold replay of claim-only FindingCurated patch must match live demotion"
    );
    assert_eq!(
        cold_replayed.findings["find-claim-1"].canonical_claim_hash(),
        f_after.canonical_claim_hash()
    );
}

#[test]
fn wp8_b1_core_protocol_extractors_256_op_vector_overflow_dynamic_envelope_and_session_peers() {
    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());
    let origin = "https://app.example.test:8443";

    // 1. `OperationExtractorRule` & `OriginProtocolExtractors` validation.
    let bad_auth_hdr = OriginProtocolExtractors {
        operation_extractors: vec![OperationExtractorRule::Header {
            name: "Authorization".into(),
        }],
        code_pointer: None,
    };
    assert!(bad_auth_hdr.validate().is_err());

    let bad_deep_ptr = OriginProtocolExtractors {
        operation_extractors: vec![OperationExtractorRule::JsonPointer {
            pointer: "/a/b/c/d/e/f/g".into(),
        }],
        code_pointer: None,
    };
    assert!(bad_deep_ptr.validate().is_err());

    let valid_spec = OriginProtocolExtractors {
        operation_extractors: vec![
            OperationExtractorRule::Header {
                name: "X-Gateway-Op".into(),
            },
            OperationExtractorRule::JsonPointer {
                pointer: "/meta/opName".into(),
            },
        ],
        code_pointer: Some("/header/errCode".into()),
    };
    valid_spec.validate().unwrap();

    // Non-operator calibration without physical wire proof must be rejected!
    assert!(
        store
            .calibrate_origin_protocol(
                ActorRole::Worker,
                "worker-1",
                origin,
                valid_spec.clone(),
                BTreeSet::new(),
                Some("ungrounded".into()),
            )
            .is_err()
    );

    // Store physical `application/vnd.holmes.http+json` artifact matching the same origin + rules.
    let proto_wire = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("POST {origin}/gateway"),
            br#"{"request":{"url":"https://app.example.test:8443/gateway","headers":{"X-Gateway-Op":"Order.BatchRefund"},"body":"{\"meta\":{\"opName\":\"Order.BatchRefund\"}}"},"response":{"status":200,"body":"{\"header\":{\"errCode\":\"ERR_NO_PERM\"}}"}}"#,
        )
        .unwrap();
    let mut proto_obs = ledger_obs(
        "POST",
        "/gateway",
        "attacker",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    proto_obs.origin = origin.into();
    proto_obs.artifact_hash = Some(proto_wire.hash.clone());
    store
        .record_execution(ExecutionRecord {
            id: "exec-proto-anchor".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(format!("{origin}/gateway")),
            args_preview: "POST /gateway".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: [proto_wire.hash.clone()].into(),
            started_at_ms: 500,
            finished_at_ms: Some(510),
            intent_id: None,
            error: None,
            endpoint: Some(proto_obs),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let st_cal = store
        .calibrate_origin_protocol(
            ActorRole::Worker,
            "worker-1",
            origin,
            valid_spec.clone(),
            [proto_wire.hash].into(),
            Some("Verified gateway protocol".into()),
        )
        .unwrap();
    assert_eq!(
        st_cal.origin_protocol_extractors.get(origin),
        Some(&valid_spec)
    );

    // Verify `extract_operation_with_spec` precedence + gRPC/RPC headers + `classify_envelope_with_spec`.
    let hdrs: BTreeMap<String, String> =
        [("x-gateway-op".into(), "Order.BatchRefund".into())].into();
    assert_eq!(
        EndpointObservation::extract_operation_with_spec(
            "POST",
            "/gateway",
            Some(&hdrs),
            None,
            Some(&valid_spec)
        ),
        "hdr:Order.BatchRefund"
    );
    let grpc_hdrs: BTreeMap<String, String> =
        [("content-type".into(), "application/grpc+proto".into())].into();
    assert_eq!(
        EndpointObservation::extract_operation_with_spec(
            "POST",
            "/billing.RefundService/IssueRefund",
            Some(&grpc_hdrs),
            None,
            None
        ),
        "rpc:billing.RefundService/IssueRefund"
    );
    let (verdict, extracted_code) = EndpointObservation::classify_envelope_with_spec(
        200,
        Some("application/json"),
        br#"{"header":{"errCode":"E1007"}}"#,
        Some(&valid_spec),
        None,
    );
    assert_eq!(verdict, EnvelopeVerdict::Ambiguous);
    assert_eq!(extracted_code.as_deref(), Some("E1007"));

    // 2. `operation_from_vector` fidelity in BOTH `EndpointObservation` and `ImportedTrafficSummary`.
    assert_eq!(
        EndpointObservation::operation_from_vector("op:rpc:user.get"),
        "rpc:user.get"
    );
    assert_eq!(
        EndpointObservation::operation_from_vector("op:act:refund"),
        "act:refund"
    );
    assert_eq!(
        EndpointObservation::operation_from_vector("op:hdr:Order.Create"),
        "hdr:Order.Create"
    );
    assert_eq!(
        EndpointObservation::operation_from_vector("op:gql:Viewer"),
        "gql:Viewer"
    );
    assert_eq!(
        EndpointObservation::operation_from_vector("op:GetUser"),
        "gql:GetUser"
    );

    let imported = ImportedTrafficSummary {
        method: "POST".into(),
        origin: origin.into(),
        path: "/rpc".into(),
        path_template: String::new(),
        role: "owner".into(),
        vector: "op:rpc:ledger.transfer".into(),
        status: Some(200),
        content_type: Some("application/json".into()),
        body_len: 32,
        source_label: None,
        artifact_hash: None,
    };
    let imp_obs = imported.to_endpoint_observation(ActorRole::Operator, 1_000);
    assert_eq!(imp_obs.effective_operation(), "rpc:ledger.transfer");

    // 3. `256` `op:*` vector quota + `257th+` folding into `"op:__overflow__"` (ZERO silent drop!).
    for idx in 0..(MAX_OPERATION_VECTORS_PER_METHOD + 4) {
        let mut obs = ledger_obs(
            "POST",
            "/gateway",
            "owner",
            Some(200),
            EndpointSignal::Allowed,
            true,
        );
        obs.origin = origin.into();
        obs.operation = format!("rpc:Method_{idx:03}");
        obs.vector = String::new(); // Also verifies empty vector normalizes to `op:<effective_operation>`!
        ledger_exec(&store, 10_000 + idx as u32, obs);
    }

    let st_quota = store.read_arc().unwrap();
    let gw_key = format!("{origin}/gateway");
    let gw_mc = &st_quota.endpoints[&gw_key].methods["POST"];
    let op_keys: Vec<&String> = gw_mc
        .vectors
        .keys()
        .filter(|k: &&String| k.starts_with("op:"))
        .collect();
    assert_eq!(
        op_keys.len(),
        MAX_OPERATION_VECTORS_PER_METHOD + 1,
        "must hold 256 distinct op:* keys + op:__overflow__"
    );
    let overflow = gw_mc
        .vectors
        .get(OPERATION_VECTOR_OVERFLOW_KEY)
        .expect("257th..260th op:* vectors must fold into op:__overflow__");
    assert_eq!(overflow.roles["owner"].request_count, 4);

    let view = st_quota.endpoint_coverage_view(&EndpointCoverageFilter::default());
    let view_gw = view
        .endpoints
        .iter()
        .find(|n| n.path_template == "/gateway")
        .unwrap();
    assert_eq!(
        view_gw.methods["POST"]
            .vectors
            .get(OPERATION_VECTOR_OVERFLOW_KEY)
            .map(|v| v.roles["owner"].request_count),
        Some(4)
    );

    // 4. Dynamic envelope evaluation: uncalibrated Ambiguous -> Inconclusive;
    //    System1Advisory BusinessSuccess -> Reached; PhysicalAnchor BusinessDenied -> retroactively withdrawn!
    let mut soft_deny_obs = ledger_obs(
        "POST",
        "/api/transfer",
        "role_soft_denied",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    soft_deny_obs.origin = origin.into();
    soft_deny_obs.content_type = Some("application/json".into());
    soft_deny_obs.business_code = Some("E1007".into());
    soft_deny_obs.envelope_verdict = Some(EnvelopeVerdict::Ambiguous);
    soft_deny_obs.response_envelope_deny_hint = false;
    ledger_exec(&store, 20_001, soft_deny_obs);

    let st_uncalibrated = store.read_arc().unwrap();
    assert_eq!(
        st_uncalibrated.evaluate_surface_coverage_level(origin, "/api/transfer", "POST", "*", None),
        CoverageEvidenceLevel::Inconclusive,
        "uncalibrated Ambiguous 200 OK must evaluate to Inconclusive coverage"
    );

    // Promote `"E1007"` provisionally via `System1Advisory` -> `role_soft_denied` counts as live business 2xx (`Reached`).
    let st_before_deny_cal = store
        .record_origin_envelope_calibrated(
            ActorRole::Worker,
            "worker-1",
            origin,
            "E1007",
            EnvelopeVerdict::BusinessSuccess,
            CalibrationSource::System1Advisory,
            BTreeSet::new(),
        )
        .unwrap();
    assert!(
        st_before_deny_cal
            .live_2xx_auth_roles_for_origin(origin)
            .contains("role_soft_denied"),
        "while calibrated as BusinessSuccess, 200 OK counts as live business 2xx"
    );
    assert_eq!(
        st_before_deny_cal.evaluate_surface_coverage_level(
            origin,
            "/api/transfer",
            "POST",
            "*",
            None
        ),
        CoverageEvidenceLevel::Reached
    );

    // Now calibrate `"E1007"` as `BusinessDenied` via `PhysicalAnchor` -> retroactively withdraws `role_soft_denied`!
    let st_after_deny_cal = store
        .record_origin_envelope_calibrated(
            ActorRole::Operator,
            "operator",
            origin,
            "E1007",
            EnvelopeVerdict::BusinessDenied,
            CalibrationSource::PhysicalAnchor,
            BTreeSet::new(),
        )
        .unwrap();

    assert!(
        !st_after_deny_cal
            .live_2xx_auth_roles_for_origin(origin)
            .contains("role_soft_denied"),
        "after calibrating E1007 as BusinessDenied, role_soft_denied 200 OK must be withdrawn retroactively"
    );
    let transfer_op_key = FiveDimOperationKey::new(origin, "/api/transfer", "POST", "*", 0);
    assert!(
        !st_after_deny_cal.penetration_ledger[&transfer_op_key]
            .roles_2xx
            .contains("role_soft_denied"),
        "penetration_ledger roles_2xx must also withdraw retroactively soft-denied role"
    );
    assert_eq!(
        st_after_deny_cal.evaluate_surface_coverage_level(
            origin,
            "/api/transfer",
            "POST",
            "*",
            None
        ),
        CoverageEvidenceLevel::Inconclusive
    );

    // 5. `B1-Session` `BoundaryPolicy.origin_session_peers`: scope guard + auto-pruning on target removal.
    let st_added = store
        .update_targets_latest(
            vec![TargetSpec::WebOrigin {
                origin: "https://auth.example.test:8443".into(),
                notes: Some("SSO peer".into()),
            }],
            Vec::new(),
            "add SSO peer target",
        )
        .unwrap();

    let mut bad_peer_policy = BoundaryPolicy::default();
    bad_peer_policy.origin_session_peers.insert(
        origin.into(),
        ["https://evil-out-of-scope.test".to_string()].into(),
    );
    assert!(
        store
            .update_policy(st_added.revision, bad_peer_policy, "bad peer")
            .is_err(),
        "out-of-scope origin_session_peers must be rejected"
    );

    let mut good_peer_policy = BoundaryPolicy::default();
    good_peer_policy.origin_session_peers.insert(
        origin.into(),
        ["https://auth.example.test:8443".to_string()].into(),
    );
    let st_peers = store
        .update_policy(st_added.revision, good_peer_policy, "allow SSO peer")
        .unwrap();
    assert!(
        st_peers.are_origins_session_peers(origin, "https://auth.example.test:8443"),
        "symmetric in-scope origin_session_peers must authorize cross-origin session sharing"
    );

    let st_shrunk = store
        .update_targets_latest(
            Vec::new(),
            vec!["https://auth.example.test:8443".into()],
            "retire SSO target",
        )
        .unwrap();
    assert!(
        !st_shrunk.are_origins_session_peers(origin, "https://auth.example.test:8443"),
        "removing peer target must automatically prune stale origin_session_peers"
    );
}

#[test]
fn wp9_b4_greybox_ledger_isolation_8192_eviction_and_async_oob_e8_posture() {
    let tmp = tempdir().unwrap();
    let store = CaseStore::new(tmp.path());
    let origin = "https://app.example.test";
    store
        .open_case(
            "case-wp9",
            "Verify greybox static candidate isolation and async OOB E8 posture",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin.into(),
                    notes: None,
                },
                TargetSpec::RepoPath {
                    id: "frontend-repo".into(),
                    path: "/srv/repos/frontend".into(),
                    commit: None,
                    bound_web_origin: Some(origin.into()),
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();

    // 1. `B4` greybox static routes (`on_wire: false`) skip `penetration_ledger` and populate static counters.
    for (prov, path) in [
        ("greybox_sourcemap:bundle.js.map", "/api/hidden/debug"),
        ("greybox_repo:routes.ts", "/api/hidden/export"),
    ] {
        let mut static_obs =
            ledger_obs("GET", path, "none", None, EndpointSignal::Discovered, false);
        static_obs.origin = origin.into();
        static_obs.execution_id = Some(prov.into());
        let rev = store.read_arc().unwrap().revision;
        store
            .append_event(
                rev,
                ActorRole::Runtime,
                "runtime-broker",
                Event::EndpointsObserved {
                    observations: vec![static_obs],
                    source: prov.into(),
                },
            )
            .unwrap();
    }

    let st_static = store.read_arc().unwrap();
    assert!(
        st_static.penetration_ledger.is_empty(),
        "unprobed greybox_sourcemap / greybox_repo candidates must NOT bloat penetration_ledger"
    );
    let audit_static = st_static.completion_audit();
    assert_eq!(audit_static.raw_static_candidates_count, 2);
    assert_eq!(audit_static.verified_static_candidates_count, 0);
    assert_eq!(audit_static.unexamined_static_candidates_count, 2);
    assert_eq!(
        st_static.evaluate_surface_coverage_level(origin, "/api/hidden/debug", "GET", "*", None),
        CoverageEvidenceLevel::Discovered
    );

    // Probing `/api/hidden/debug` on-wire promotes it into `penetration_ledger` and `verified_static_candidates_count`.
    let _wire_hash = record_wire_http_exchange(
        &store,
        "exec-probe-static-1",
        origin,
        "GET",
        "/api/hidden/debug",
        "anonymous",
        Some(403),
        EndpointSignal::AuthWall,
        &[],
        None,
        br#"{"error":"denied"}"#,
    );
    let st_probed = store.read_arc().unwrap();
    assert_eq!(st_probed.penetration_ledger.len(), 1);
    let audit_probed = st_probed.completion_audit();
    assert_eq!(audit_probed.raw_static_candidates_count, 2);
    assert_eq!(audit_probed.verified_static_candidates_count, 1);
    assert_eq!(audit_probed.unexamined_static_candidates_count, 1);

    // 2. Deterministic `8,192` (`MAX_ENDPOINT_NODES * 2`) `penetration_ledger` eviction on live `on_wire`.
    let mut mem_state = (*st_probed).clone();
    mem_state.penetration_ledger.clear();
    let cap = MAX_ENDPOINT_NODES * 2;
    let oldest_key = FiveDimOperationKey::new(origin, "/api/unprobed/00000", "GET", "*", 0);
    for i in 0..cap {
        let key = FiveDimOperationKey::new(origin, format!("/api/unprobed/{i:05}"), "GET", "*", 0);
        mem_state.penetration_ledger.insert(
            key.clone(),
            OperationPenetrationRecord {
                key,
                depth: PenetrationDepth::Unprobed,
                wire_attempts: 0,
                last_updated_revision: 10 + (i as u64),
                ..Default::default()
            },
        );
    }
    assert_eq!(mem_state.penetration_ledger.len(), cap);

    let mut live_wire_obs = ledger_obs(
        "POST",
        "/api/live/evictor",
        "owner",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    live_wire_obs.origin = origin.into();
    mem_state.record_wire_observation_hypergraph(&live_wire_obs, None, false, None, 99_999);
    assert_eq!(mem_state.penetration_ledger.len(), cap);
    assert!(
        !mem_state.penetration_ledger.contains_key(&oldest_key),
        "oldest (last_updated_revision, key) Unprobed entry with wire_attempts == 0 must be deterministically evicted"
    );
    assert!(
        mem_state
            .penetration_ledger
            .contains_key(&FiveDimOperationKey::new(
                origin,
                "/api/live/evictor",
                "POST",
                "*",
                0
            ))
    );

    // 3. `HttpRace`, `AsyncOob`, `OobDaemonCapability`, and `E8` `WaitingAsyncOob` / `NeedsOperatorReview`.
    let race_spec = VerificationSpec::HttpRace {
        setup_steps: Vec::new(),
        race_requests: vec![
            HttpSequenceStep {
                method: "POST".into(),
                url: format!("{origin}/api/coupon/redeem"),
                body: Some("{\"code\":\"ONCE\"}".into()),
                expect_status: Some(200),
                ..Default::default()
            },
            HttpSequenceStep {
                method: "POST".into(),
                url: format!("{origin}/api/coupon/redeem"),
                body: Some("{\"code\":\"ONCE\"}".into()),
                expect_status: Some(200),
                ..Default::default()
            },
        ],
        repeat: 3,
        race_mode: HttpRaceMode::H2SinglePacket,
        settle_ms: 250,
        min_winning_responses: 2,
        verify_steps: vec![HttpSequenceStep {
            method: "GET".into(),
            url: format!("{origin}/api/wallet/balance"),
            expect_status: Some(200),
            expect_body_contains: Some("\"redeemed_count\":2".into()),
            ..Default::default()
        }],
    };
    race_spec.validate().unwrap();

    let oob_token = "oobtok_blindssrf_0001";
    let cb_art = store
        .store_artifact(
            ActorRole::Runtime,
            "oob-listener",
            "application/json",
            "oob:dns:oobtok_blindssrf_0001",
            br#"{"qname":"oobtok_blindssrf_0001.oob.test"}"#,
        )
        .unwrap();
    store
        .register_oob_canary(
            ActorRole::Runtime,
            "runtime-broker",
            OobCanaryRecord {
                token: oob_token.into(),
                attempt_id: None,
                intent_id: None,
                execution_id: None,
                delivery_artifact_hash: None,
                hypothesis_id: None,
                finding_id: Some("find-oob-1".into()),
                target_surface: Some(format!("{origin}/api/webhook/test")),
                registered_at_ms: 1_000,
                expires_at_ms: Some(901_000),
                hits: Vec::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    #[allow(clippy::disallowed_methods)]
    let cap_token = OobDaemonCapability::mint_internal_runtime_only();
    let st_oob_hit = store
        .record_verified_oob_hit(
            &cap_token,
            oob_token,
            OobHitSummary {
                hit_id: "oobhit-1".into(),
                protocol: "dns".into(),
                source_ip: "203.0.113.55".into(),
                observed_at_ms: 1_500,
                callback_artifact_hash: cb_art.hash,
                summary: Some("DNS A query for oobtok_blindssrf_0001".into()),
            },
        )
        .unwrap();
    assert_eq!(st_oob_hit.oob_canaries[oob_token].hits.len(), 1);

    // Build a clean minimal Case that satisfies all normal E8 completion gates so we isolate
    // the exact `WaitingAsyncOob` -> `NeedsOperatorReview` -> `Completed` state transitions (`14.4`).
    let oob_dir = tempdir().unwrap();
    let oob_store = CaseStore::new(oob_dir.path());
    oob_store
        .open_case(
            "case-e8-oob",
            "Test E8 async OOB waiting and expiry posture",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let trig_art = record_wire_http_exchange(
        &oob_store,
        "exec-oob-trig",
        origin,
        "POST",
        "/api/webhook/test",
        "anonymous",
        Some(202),
        EndpointSignal::Allowed,
        &[],
        Some("{\"callback\":\"https://oob.holmes.invalid/oobtok_blindssrf_0001\"}"),
        br#"{"queued":true}"#,
    );
    let op_key = FiveDimOperationKey::new(origin, "/api/webhook/test", "POST", "*", 0);
    let req_axes = oob_store.read_arc().unwrap().penetration_ledger[&op_key]
        .required_axes
        .clone();
    if !req_axes.is_empty() {
        oob_store
            .record_operation_axes_evaluated(
                ActorRole::Worker,
                "worker-1",
                op_key,
                req_axes,
                [trig_art.clone()].into(),
            )
            .unwrap();
    }
    oob_store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-done".into(),
                title: "Test webhook SSRF".into(),
                description: "Send async webhook callback".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Completed,
                priority: 80,
                target: Some(format!("{origin}/api/webhook/test")),
                ..Default::default()
            },
        )
        .unwrap();
    for area in [
        "idor_bac",
        "authn_session",
        "business_logic",
        "sqli",
        "ssrf",
        "xss",
    ] {
        oob_store
            .record_risk_coverage(
                ActorRole::Worker,
                "worker-1",
                RiskCoverageEntry {
                    surface_key: origin.into(),
                    risk_area: area.into(),
                    outcome: RiskCoverageOutcome::RuledOut,
                    reason: "Assessed".into(),
                    artifact_hashes: [trig_art.clone()].into(),
                    finding_id: None,
                    owner_control_artifact_hash: None,
                    readback_artifact_hash: None,
                    inferred_guard_mechanism: Some("Strict outbound allowlist".into()),
                    recorded_by: "worker-1".into(),
                    updated_at_revision: 0,
                },
            )
            .unwrap();
    }
    oob_store
        .record_note(
            ActorRole::Lead,
            "lead-1",
            CognitionNote {
                id: crate::COMPLETION_GATE_SETTLED_NOTE_ID.into(),
                kind: NoteKind::Strategy,
                target: Some(origin.into()),
                content: "All synchronous surfaces audited".into(),
                artifact_hashes: [trig_art.clone()].into(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();

    let pre_oob_audit = oob_store.read_arc().unwrap().completion_audit();
    assert_eq!(
        pre_oob_audit.phase,
        CaseExecutionPhase::Completed,
        "pre_oob_audit: {pre_oob_audit:?}"
    );

    let async_spec = VerificationSpec::AsyncOob {
        token: oob_token.into(),
        trigger_spec: Box::new(VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/api/webhook/test"),
            headers: BTreeMap::new(),
            body: Some("{\"url\":\"http://oob.invalid/oobtok_blindssrf_0001\"}".into()),
            expect_status: Some(202),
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
        }),
        min_hits: 1,
        sync_wait_secs: 5,
    };
    async_spec.validate().unwrap();
    let async_spec_hash = async_spec.canonical_hash();

    let oob_finding = Finding {
        id: "find-oob-1".into(),
        title: "Blind async webhook SSRF".into(),
        class: FindingClass::ServerSideRequestForgery,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-918".into()),
        target: format!("{origin}/api/webhook/test"),
        summary: "Async worker fetches user-supplied callback URL".into(),
        impact: "Internal metadata SSRF".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [trig_art].into(),
        verification: async_spec,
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
        claim_kind: None,
        attempt_id: None,
        claim: Some("blind async webhook dispatches outbound HTTP request".into()),
    };
    let oob_claim_hash = oob_finding.canonical_claim_hash();
    oob_store
        .propose_finding(ActorRole::Worker, "worker-1", oob_finding)
        .unwrap();

    let oob_ver_art = oob_store
        .store_artifact(
            ActorRole::Verifier,
            "verifier-1",
            "application/json",
            "verify:find-oob-1",
            br#"{"status":"pending_async_oob"}"#,
        )
        .unwrap();

    // Unexpired `PendingAsyncOob` -> `pending_verifications_count == 0` AND `phase == WaitingAsyncOob`!
    let st_waiting = oob_store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-oob-wait".into(),
                finding_id: "find-oob-1".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(async_spec_hash.clone()),
                claim_hash: Some(oob_claim_hash.clone()),
                outcome: VerificationOutcome::PendingAsyncOob,
                expired: false,
                summary: "Awaiting OOB callback within TTL".into(),
                repair_hint: None,
                max_severity: None,
                assurance_level: None,
                artifact_hashes: [oob_ver_art.hash.clone()].into(),
                verified_at_ms: 2_000,
            },
        )
        .unwrap();
    let audit_waiting = st_waiting.completion_audit();
    assert_eq!(
        audit_waiting.pending_verifications_count, 0,
        "unexpired PendingAsyncOob must NOT spin-loop E3 via pending_verifications_count"
    );
    assert_eq!(audit_waiting.pending_async_oob_findings_count, 1);
    assert_eq!(audit_waiting.expired_async_oob_findings_count, 0);
    assert_eq!(audit_waiting.phase, CaseExecutionPhase::WaitingAsyncOob);

    // Expired `PendingAsyncOob { expired: true }` without `accept_pending_async_oob_risk` -> `NeedsOperatorReview`!
    let st_expired = oob_store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-oob-expired".into(),
                finding_id: "find-oob-1".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(async_spec_hash),
                claim_hash: Some(oob_claim_hash),
                outcome: VerificationOutcome::PendingAsyncOob,
                expired: true,
                summary: "Async OOB TTL expired with 0 hits".into(),
                repair_hint: None,
                max_severity: None,
                assurance_level: None,
                artifact_hashes: [oob_ver_art.hash].into(),
                verified_at_ms: 950_000,
            },
        )
        .unwrap();
    let audit_expired = st_expired.completion_audit();
    assert_eq!(audit_expired.expired_async_oob_findings_count, 1);
    assert_eq!(audit_expired.phase, CaseExecutionPhase::NeedsOperatorReview);

    // Explicit `accept_pending_async_oob_risk = true` allows clean `Completed`.
    let accept_pol = BoundaryPolicy {
        accept_pending_async_oob_risk: true,
        ..Default::default()
    };
    let st_accepted = oob_store
        .update_policy(
            st_expired.revision,
            accept_pol,
            "accept pending async OOB risk",
        )
        .unwrap();
    assert_eq!(
        st_accepted.completion_audit().phase,
        CaseExecutionPhase::Completed
    );
}

#[test]
fn wp6_projection_sqlite_index_delete_and_rebuild_and_atomic_watermark() {
    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());
    let origin = "https://app.example.test:8443";

    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-sql-1".into(),
                title: "Index query test".into(),
                description: "Verify SQLite secondary index reconstruction".into(),
                kind: IntentKind::Explore,
                status: IntentStatus::Open,
                priority: 70,
                ..Default::default()
            },
        )
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-sql-1".into(),
                intent_id: "int-sql-1".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "claude-sonnet-4-5".into(),
                started_at_ms: 1_000,
                status: AttemptStatus::Running,
                turn_budget: 10,
                ..Default::default()
            },
        )
        .unwrap();

    let art_hash = record_wire_http_exchange(
        &store,
        "exec-sql-1",
        origin,
        "GET",
        "/api/profile",
        "owner",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"id":1,"role":"user"}"#,
    );
    let mut linked_obs = ledger_obs(
        "POST",
        "/api/profile",
        "owner",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    linked_obs.origin = origin.into();
    linked_obs.intent_id = Some("int-sql-1".into());
    store
        .record_execution(ExecutionRecord {
            id: "exec-sql-2".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(format!("{origin}/api/profile")),
            args_preview: "POST /api/profile".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: [art_hash.clone()].into(),
            started_at_ms: 1_100,
            finished_at_ms: Some(1_120),
            intent_id: Some("int-sql-1".into()),
            error: None,
            endpoint: Some(linked_obs),
            intel_usage: None,
            denial_kind: None,
            attempt_id: Some("att-sql-1".into()),
            capability_receipts: Vec::new(),
        })
        .unwrap();

    store
        .link_evidence(
            ActorRole::Worker,
            "worker-1",
            vec![EvidenceLink {
                attempt_id: "att-sql-1".into(),
                execution_id: "exec-sql-2".into(),
                artifact_hash: art_hash.clone(),
                relation: EvidenceRelation::OwnerBaseline,
                subject: EvidenceSubject::Finding {
                    id: "find-sql-1".into(),
                },
                note: Some("Owner baseline capture".into()),
            }],
        )
        .unwrap();

    let state1 = store.read_arc().unwrap();
    let idx = ProjectionSqliteIndex::sync_from_store(&store).unwrap();
    assert_eq!(
        idx.watermark().unwrap(),
        Some((state1.revision, state1.head_hash.clone()))
    );
    let counts1 = idx.table_counts().unwrap();
    assert_eq!(counts1.attempts, 1);
    assert_eq!(counts1.executions, 2);
    assert_eq!(counts1.endpoints, 1);
    assert_eq!(counts1.evidence_links, 1);

    assert_eq!(
        idx.query_executions_for_attempt("att-sql-1").unwrap().len(),
        1
    );
    assert_eq!(
        idx.query_executions_for_intent("int-sql-1").unwrap().len(),
        1
    );
    assert_eq!(idx.query_attempts_for_intent("int-sql-1").unwrap().len(), 1);
    assert_eq!(
        idx.query_evidence_for_subject(
            &EvidenceSubject::Finding {
                id: "find-sql-1".into(),
            },
            Some(EvidenceRelation::OwnerBaseline),
        )
        .unwrap()
        .len(),
        1
    );
    assert_eq!(idx.query_evidence_for_artifact(&art_hash).unwrap().len(), 1);
    assert_eq!(idx.query_endpoints_for_origin(origin).unwrap().len(), 1);

    // 1. Pre-commit error inside transaction MUST roll back and NEVER advance `last_successful_revision`!
    store
        .finish_attempt(
            ActorRole::Worker,
            "worker-1",
            "att-sql-1",
            AttemptOutcome::Completed,
            AttemptTokenUsage::default(),
            1,
            None,
        )
        .unwrap();
    let state2 = store.read_arc().unwrap();
    assert_eq!(state2.revision, state1.revision + 1);

    let err_res = idx.sync_state_with_hook(&state2, || {
        Err(crate::Error::Io(std::io::Error::other(
            "simulated SQLITE_BUSY / disk full before meta commit",
        )))
    });
    assert!(err_res.is_err());
    assert_eq!(
        idx.watermark().unwrap(),
        Some((state1.revision, state1.head_hash.clone())),
        "failed sync must NEVER advance last_successful_revision"
    );
    assert_eq!(
        idx.query_attempts_for_intent("int-sql-1").unwrap()[0].status,
        AttemptStatus::Running,
        "table rows must also roll back atomically with watermark"
    );

    // Normal sync now advances cleanly to `state2`.
    idx.sync(&store).unwrap();
    let digest_before_delete = idx.snapshot_digest().unwrap();
    assert_eq!(
        idx.watermark().unwrap(),
        Some((state2.revision, state2.head_hash.clone()))
    );

    // 2. Delete `projection_index.sqlite` (+ WAL/SHM sidecars) and rebuild 100% identically!
    let db_path = idx.db_path().to_path_buf();
    std::fs::remove_file(&db_path).unwrap();
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db_path.display()));
    }
    assert!(!db_path.exists());

    let rebuilt = ProjectionSqliteIndex::sync_from_store(&store).unwrap();
    assert!(db_path.exists());
    assert_eq!(
        rebuilt.watermark().unwrap(),
        Some((state2.revision, state2.head_hash.clone()))
    );
    assert_eq!(rebuilt.table_counts().unwrap(), idx.table_counts().unwrap());
    assert_eq!(
        rebuilt.snapshot_digest().unwrap(),
        digest_before_delete,
        "rebuilt projection_index.sqlite must match original snapshot digest 100% identically"
    );
}

#[test]
fn wp10_experience_telemetry_store_idempotence_replay_skip_and_readonly_summary() {
    let tmp = tempdir().unwrap();
    let evo_dir = tmp.path().join("evolution");
    let evo_store = PlatformEvolutionStore::new(&evo_dir);
    let snap_before = evo_store.load_snapshot().unwrap();
    let playbooks_before = snap_before.playbooks.clone();

    let telem_store = ExperienceTelemetryStore::new(&evo_dir);

    let row1 = ExperienceTelemetry {
        asset_id: "bola-id-swap".into(),
        content_digest: "digest-v1".into(),
        case_id: "case-telem-1".into(),
        attempt_id: "att-1".into(),
        intent_id: "int-1".into(),
        model_route: "claude-sonnet-4-5".into(),
        target_features: [("api_style".into(), "rest_json".into())].into(),
        mission_phase: "hypothesis_verify".into(),
        mounted_card_ids: ["bola-id-swap".into()].into(),
        explicitly_cited_card_ids: ["bola-id-swap".into()].into(),
        coverage_delta: 3,
        unlocked_gap_count: 1,
        duplicate_probe_count: 0,
        token_cost: 4_200,
        elapsed_ms: 1_800,
        verified_signed_outcome: Some("verified".into()),
        false_narrowed: false,
        pending_async: false,
        stage: "attempt_settled".into(),
        idempotency_key: None,
        recorded_at_ms: 10_000,
    };

    // 1. Replay mode (`is_replay = true`) must perform ZERO writes.
    assert!(!telem_store.record_live(row1.clone(), true).unwrap());
    assert!(!telem_store.telemetry_path().exists());

    // 2. Live recording is idempotent by `blake3(case_id || attempt_id || asset_id || content_digest || stage)`.
    assert!(telem_store.record_live(row1.clone(), false).unwrap());
    assert!(
        !telem_store.record_live(row1.clone(), false).unwrap(),
        "duplicate live emit for same (case_id, attempt_id, asset_id, content_digest, stage) must be deduplicated"
    );

    // Reopening a fresh `ExperienceTelemetryStore` preserves ring deduplication on disk.
    let reopened_telem = ExperienceTelemetryStore::new(&evo_dir);
    assert!(!reopened_telem.record_live(row1, false).unwrap());

    // 3. `pending_async == true` incurs ZERO `falsified_count` penalty (`14.6`).
    let row_pending_async = ExperienceTelemetry {
        asset_id: "bola-id-swap".into(),
        content_digest: "digest-v1".into(),
        case_id: "case-telem-2".into(),
        attempt_id: "att-2".into(),
        intent_id: "int-2".into(),
        model_route: "claude-sonnet-4-5".into(),
        target_features: BTreeMap::new(),
        mission_phase: "hypothesis_verify".into(),
        mounted_card_ids: ["bola-id-swap".into()].into(),
        explicitly_cited_card_ids: BTreeSet::new(),
        coverage_delta: 1,
        unlocked_gap_count: 0,
        duplicate_probe_count: 0,
        token_cost: 2_000,
        elapsed_ms: 900,
        verified_signed_outcome: Some("falsified".into()),
        false_narrowed: false,
        pending_async: true,
        stage: "attempt_settled".into(),
        idempotency_key: None,
        recorded_at_ms: 20_000,
    };
    assert!(reopened_telem.record(row_pending_async).unwrap());

    let all_rows = reopened_telem.read_all().unwrap();
    assert_eq!(all_rows.len(), 2);

    let summary = summarize_experience_telemetry(&all_rows);
    assert_eq!(summary.total_records, 2);
    let stats = &summary.assets["bola-id-swap@digest-v1"];
    assert_eq!(stats.exposure_count, 2);
    assert_eq!(stats.explicit_citation_count, 1);
    assert_eq!(stats.distinct_cases_count, 2);
    assert_eq!(stats.distinct_attempts_count, 2);
    assert_eq!(stats.verified_or_signed_count, 1);
    assert_eq!(stats.pending_async_count, 1);
    assert_eq!(
        stats.falsified_count, 0,
        "pending_async == true must incur zero falsified penalty"
    );

    // 4. Zero automatic mutation of default playbook ordering, `enabled`, or `Quarantine` flags!
    let snap_after = evo_store.load_snapshot().unwrap();
    assert_eq!(snap_after.playbooks, playbooks_before);
}

#[test]
fn wave0_g07_verifier_attempt_started_foreign_key_validation() {
    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());
    let origin = "https://app.example.test:8443";

    let art = record_wire_http_exchange(
        &store,
        "exec-g07-1",
        origin,
        "GET",
        "/api/invoices/77",
        "attacker",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"id":77,"owner":"victim"}"#,
    );

    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/api/invoices/77"),
        headers: [("Authorization".into(), "Bearer tok".into())].into(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("\"owner\":\"victim\"".into()),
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

    let finding = Finding {
        id: "find:g07.invoice_77".into(),
        title: "Cross-tenant invoice disclosure".into(),
        class: FindingClass::BrokenAccessControl,
        severity_candidate: SeverityCandidate::High,
        claim_kind: Some(FindingClaimKind::Read),
        claim: Some("attacker reads victim invoice 77".into()),
        cwe: Some("CWE-639".into()),
        target: format!("{origin}/api/invoices/77"),
        summary: "Tenant check missing on invoice fetch".into(),
        impact: "Cross-tenant invoice read".into(),
        remediation: None,
        attempt_id: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art.clone()].into(),
        verification: spec,
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: vec![FindingInstance {
            id: "inst-2".into(),
            location: format!("{origin}/api/invoices/78"),
            symptom: "Victim invoice 78 also exposed".into(),
            artifact_hashes: [art].into(),
            verification: None,
            status: InstanceVerificationStatus::Unverified,
            severity_candidate: None,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 0,
            proposed_at_ms: 0,
            verifications: Vec::new(),
        }],
        base_severity_candidate: None,
    };
    store
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap();

    // 1. Non-Verifier actor using `verify:<finding_id>` must still be rejected.
    let worker_err = store.start_attempt(
        ActorRole::Worker,
        "worker-1",
        Attempt {
            id: "att-g07-bad-actor".into(),
            intent_id: "verify:find:g07.invoice_77".into(),
            worker_id: "worker-1".into(),
            actor: ActorRole::Worker,
            started_at_ms: 100,
            status: AttemptStatus::Running,
            ..Default::default()
        },
    );
    assert!(worker_err.is_err());

    // 2. Verifier referencing a nonexistent finding must be rejected with `unknown intent`.
    let missing_err = store.start_attempt(
        ActorRole::Verifier,
        "verifier-1",
        Attempt {
            id: "att-g07-missing".into(),
            intent_id: "verify:nonexistent-finding".into(),
            worker_id: "verifier-1".into(),
            actor: ActorRole::Verifier,
            started_at_ms: 110,
            status: AttemptStatus::Running,
            ..Default::default()
        },
    );
    assert!(missing_err.is_err());

    // 3. Verifier `AttemptStarted` + `AttemptFinished` succeed for exact, `#instance_id`, and sanitized IDs!
    for (aid, verify_iid) in [
        ("att-g07-exact", "verify:find:g07.invoice_77"),
        ("att-g07-inst", "verify:find:g07.invoice_77#inst-2"),
        ("att-g07-sanitized", "verify:find:g07.invoice_77-inst-2"),
    ] {
        store
            .start_attempt(
                ActorRole::Verifier,
                "verifier-1",
                Attempt {
                    id: aid.into(),
                    intent_id: verify_iid.into(),
                    worker_id: "verifier-1".into(),
                    actor: ActorRole::Verifier,
                    model_route: "verifier-fast".into(),
                    started_at_ms: 200,
                    status: AttemptStatus::Running,
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .finish_attempt(
                ActorRole::Verifier,
                "verifier-1",
                aid,
                AttemptOutcome::Completed,
                AttemptTokenUsage::default(),
                2,
                None,
            )
            .unwrap();
    }

    let live = store.read_arc().unwrap();
    assert_eq!(
        live.attempts["att-g07-exact"].status,
        AttemptStatus::Succeeded
    );
    assert_eq!(
        live.attempts["att-g07-inst"].status,
        AttemptStatus::Succeeded
    );
    assert_eq!(
        live.attempts["att-g07-sanitized"].status,
        AttemptStatus::Succeeded
    );

    let replayed = CaseStore::new(tmp.path()).read_arc().unwrap();
    assert_eq!(replayed.revision, live.revision);
    assert_eq!(replayed.head_hash, live.head_hash);
}

#[test]
fn wave0_g05_scoped_blocked_edge_waiving_verified_only_gap_bridge_and_all_caps_wakeup() {
    let tmp = tempdir().unwrap();
    let store = CaseStore::new(tmp.path());
    let origin_a = "https://blog.example.test:8443";
    let origin_b = "https://pay.example.test:8443";
    let origin_peer = "https://checkout.example.test:8443";

    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.origin_session_peers
        .insert(origin_b.into(), BTreeSet::from([origin_peer.to_string()]));
    store
        .open_case(
            "case-wave0-g05",
            "Verify G-05 scoped BlockedEdge waiving, verified-only Gap bridging, and .all() wakeup",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin_a.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: origin_b.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: origin_peer.into(),
                    notes: None,
                },
            ],
            pol,
        )
        .unwrap();

    let art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "auth", b"tok")
        .unwrap();

    for (sk, cap) in [
        (format!("POST {origin_a}/api/comments"), "auth_session"),
        (format!("POST {origin_b}/api/transfer"), "auth_session"),
        (format!("POST {origin_peer}/api/confirm"), "auth_session"),
    ] {
        store
            .append_latest(
                ActorRole::Worker,
                "w1",
                Event::BlockedEdgeUpserted {
                    edge: BlockedEdge {
                        surface_key: sk,
                        required_capability: cap.into(),
                        reason: "Requires authenticated session".into(),
                        credential_epoch: 0,
                        waived: false,
                    },
                },
            )
            .unwrap();
    }

    store
        .upsert_gap(
            ActorRole::Strategist,
            "s1",
            Gap {
                id: "gap-pay-auth".into(),
                target: origin_b.into(),
                target_invariant_id: None,
                description: "Need payment portal auth session".into(),
                required_capability: "auth_session".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    store
        .upsert_intent(
            ActorRole::Strategist,
            "s1",
            Intent {
                id: "int-dep-setup".into(),
                title: "Prerequisite setup".into(),
                description: "Must finish before multi-cap intent wakes".into(),
                kind: IntentKind::Explore,
                target: Some(origin_b.into()),
                status: IntentStatus::Open,
                priority: 90,
                ..Default::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "s1",
            Intent {
                id: "int-multi-cap".into(),
                title: "Signed payment transfer test".into(),
                description: "Requires both auth_session and request_signer plus terminal dep"
                    .into(),
                kind: IntentKind::DeepDive,
                target: Some(origin_b.into()),
                status: IntentStatus::Parked,
                priority: 130,
                required_capabilities: BTreeSet::from([
                    "auth_session".to_string(),
                    "request_signer".to_string(),
                ]),
                depends_on_intent_ids: BTreeSet::from(["int-dep-setup".to_string()]),
                ..Default::default()
            },
        )
        .unwrap();

    // 1. Verified `auth_session` on `origin_a` waives ONLY `origin_a`'s BlockedEdge!
    let st_a = store
        .record_primitive(
            ActorRole::Worker,
            "w1",
            Primitive {
                id: "prim-blog-auth".into(),
                kind: "auth_session".into(),
                target: origin_a.into(),
                summary: "Blog session cookie".into(),
                artifact_hashes: [art.hash.clone()].into(),
                verified: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        st_a.blocked_edges[&format!("POST {origin_a}/api/comments")].waived,
        "same-origin BlockedEdge must be waived"
    );
    assert!(
        !st_a.blocked_edges[&format!("POST {origin_b}/api/transfer")].waived,
        "unrelated Origin B BlockedEdge must NOT be waived by Origin A primitive"
    );
    assert!(
        !st_a.blocked_edges[&format!("POST {origin_peer}/api/confirm")].waived,
        "Origin B session peer must NOT be waived by Origin A primitive"
    );

    // 2. Unverified (`verified: false`) primitive on `origin_b` keeps `gap-pay-auth` Open!
    let st_unver = store
        .record_primitive(
            ActorRole::Runtime,
            "telemetry",
            Primitive {
                id: "prim-pay-unverified".into(),
                kind: "auth_session".into(),
                target: origin_b.into(),
                summary: "Unverified passive cookie on pay portal".into(),
                artifact_hashes: [art.hash.clone()].into(),
                verified: false,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        st_unver.gaps["gap-pay-auth"].status,
        GapStatus::Open,
        "unverified primitive must NOT preempt GapStatus::Bridged"
    );
    assert!(
        !st_unver
            .intents
            .keys()
            .any(|id| id.starts_with("int-autochain-")),
        "unverified primitive must NOT spawn low-priority autochain"
    );

    // 3. Subsequent verified (`verified: true`) primitive on `origin_b`:
    //    - Waives `origin_b` AND authorized session-peer `origin_peer` BlockedEdges;
    //    - Bridges `gap-pay-auth` (`Open -> Bridged`) and synthesizes Band-1 `KernelAutoBridgedGapChain`;
    //    - Keeps `int-multi-cap` `Parked` because `request_signer` is still unsatisfied!
    let st_ver = store
        .record_primitive(
            ActorRole::Worker,
            "w1",
            Primitive {
                id: "prim-pay-verified".into(),
                kind: "auth_session".into(),
                target: origin_b.into(),
                summary: "Verified payment bearer session".into(),
                artifact_hashes: [art.hash.clone()].into(),
                verified: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(st_ver.blocked_edges[&format!("POST {origin_b}/api/transfer")].waived);
    assert!(
        st_ver.blocked_edges[&format!("POST {origin_peer}/api/confirm")].waived,
        "explicit origin_session_peers target must also be waived"
    );
    assert_eq!(st_ver.gaps["gap-pay-auth"].status, GapStatus::Bridged);
    let autochain = st_ver
        .intents
        .values()
        .find(|i| i.id.starts_with("int-autochain-"))
        .expect("verified Open->Bridged transition must synthesize Band-1 autochain");
    assert_eq!(autochain.priority, 200);
    assert_eq!(
        autochain.system1_origin,
        Some(System1IntentOrigin::KernelAutoBridgedGapChain)
    );
    assert_eq!(st_ver.intent_priority_band(autochain), 1);
    assert_eq!(
        st_ver.intents["int-multi-cap"].status,
        IntentStatus::Parked,
        "multi-capability intent must stay Parked when only 1 of 2 capabilities is satisfied"
    );

    // 4. Satisfy `request_signer` while `int-dep-setup` is still `Open` -> must stay `Parked`!
    let st_still_dep_blocked = store
        .record_primitive(
            ActorRole::Worker,
            "w1",
            Primitive {
                id: "prim-pay-signer-1".into(),
                kind: "request_signer".into(),
                target: origin_b.into(),
                summary: "Extracted HMAC signing key".into(),
                artifact_hashes: [art.hash.clone()].into(),
                verified: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        st_still_dep_blocked.intents["int-multi-cap"].status,
        IntentStatus::Parked,
        "Parked intent must not wake to Open while depends_on_intent_ids is non-terminal"
    );

    // 5. Complete `int-dep-setup` -> symmetric DAG wakeup immediately promotes `int-multi-cap`
    //    `Parked -> Open` without requiring any redundant `PrimitiveRecorded` event!
    let mut dep_done = st_still_dep_blocked.intents["int-dep-setup"].clone();
    dep_done.status = IntentStatus::Completed;
    let st_woken = store
        .upsert_intent(ActorRole::Worker, "w1", dep_done)
        .unwrap();
    assert_eq!(st_woken.intents["int-multi-cap"].status, IntentStatus::Open);
    assert!(st_woken.is_intent_dag_ready(&st_woken.intents["int-multi-cap"]));
}

#[test]
fn wave0_g02_completion_audit_coverage_levels_deep_hypotheses_and_incremental_sqlite() {
    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());
    let origin = "https://app.example.test:8443";

    let art_ok = record_wire_http_exchange(
        &store,
        "exec-g02-1",
        origin,
        "GET",
        "/api/ledger/summary",
        "owner",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"balance":1000}"#,
    );
    let art_deny = record_wire_http_exchange(
        &store,
        "exec-g02-2",
        origin,
        "GET",
        "/api/ledger/summary",
        "attacker",
        Some(403),
        EndpointSignal::AuthWall,
        &["authorization"],
        None,
        br#"{"error":"forbidden"}"#,
    );

    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-g02-1".into(),
                title: "Audit ledger summary".into(),
                description: "Verify tenant isolation on ledger summary".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin}/api/ledger/summary")),
                status: IntentStatus::Completed,
                priority: 120,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [art_deny.clone()].into(),
                    owner_control_artifact_hash: Some(art_ok.clone()),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism: "Tenant RBAC enforced".into(),
                    open_seams: Vec::new(),
                }),
                ..Default::default()
            },
        )
        .unwrap();

    // 1. Unresolved `deep_required` hypothesis forces `is_coverage_satisfied == false` and
    //    routes drain-time phase to `NeedsOperatorReview` (never premature `Completed`).
    let mk_hyp = |status: HypothesisStatus| Hypothesis {
        id: "hyp-g02-deep".into(),
        target: format!("{origin}/api/ledger/summary"),
        title: "Ledger summary leaks cross-tenant totals under header override".into(),
        mechanism: "Gateway trusts X-Tenant-Id before RBAC".into(),
        conditions: Vec::new(),
        status,
        competing_hypothesis_ids: BTreeSet::new(),
        expected_observations: vec!["200 with victim balance".into()],
        falsification_conditions: vec!["403 regardless of X-Tenant-Id".into()],
        product_model_ref: None,
        invariant_ref: None,
        assumption_ref: None,
        supporting_artifacts: BTreeSet::new(),
        contrary_artifacts: BTreeSet::new(),
        deep_required: true,
        updated_at_revision: 0,
    };
    store
        .upsert_hypothesis(
            ActorRole::Worker,
            "worker-1",
            mk_hyp(HypothesisStatus::Active),
        )
        .unwrap();

    let st_blocked = store.read_arc().unwrap();
    let audit_blocked = st_blocked.completion_audit();
    assert!(
        !audit_blocked.coverage_level_counts.is_empty(),
        "completion_audit must exercise evaluate_surface_coverage_level across audited surfaces"
    );
    assert_eq!(audit_blocked.unresolved_deep_hypotheses_count, 1);
    assert_eq!(
        audit_blocked.unresolved_deep_hypotheses,
        vec!["hyp-g02-deep".to_string()]
    );
    assert!(!audit_blocked.is_coverage_satisfied);
    assert_eq!(audit_blocked.phase, CaseExecutionPhase::NeedsOperatorReview);

    // 2. Initial `ProjectionSqliteIndex` build (`full_rebuild == true`) + new query helpers.
    let idx = ProjectionSqliteIndex::for_store(&store);
    let stats1 = idx.sync_with_stats(&store).unwrap();
    assert!(stats1.full_rebuild);
    assert_eq!(
        idx.query_unresolved_deep_hypotheses()
            .unwrap()
            .iter()
            .map(|h| h.id.as_str())
            .collect::<Vec<_>>(),
        vec!["hyp-g02-deep"]
    );
    assert!(ProjectionSqliteIndex::open_if_fresh(&store).is_some());

    // 3. Mutate Case (`Finding` + `EvidenceLink` + `HypothesisStatus::Refuted`) and verify
    //    incremental revision-delta sync (`full_rebuild == false`) + 100% delete-and-rebuild equivalence!
    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/api/ledger/summary"),
        headers: [("Authorization".into(), "Bearer owner".into())].into(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("\"balance\":1000".into()),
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
    let finding = Finding {
        id: "find-g02-1".into(),
        title: "Sample finding for SQLite summary".into(),
        class: FindingClass::SensitiveDataExposure,
        severity_candidate: SeverityCandidate::Low,
        claim_kind: Some(FindingClaimKind::Read),
        claim: Some("owner balance summary metadata".into()),
        cwe: None,
        target: format!("{origin}/api/ledger/summary"),
        summary: "Summary endpoint metadata".into(),
        impact: "Low metadata visibility".into(),
        remediation: None,
        attempt_id: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art_ok.clone()].into(),
        verification: spec,
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: None,
    };
    let claim_hash = finding.canonical_claim_hash();
    store
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap();
    store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-g02-1".into(),
                finding_id: "find-g02-1".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(spec_hash),
                claim_hash: Some(claim_hash),
                outcome: VerificationOutcome::Verified,
                expired: false,
                summary: "Verified reproducible".into(),
                repair_hint: None,
                max_severity: None,
                assurance_level: None,
                artifact_hashes: [art_ok].into(),
                verified_at_ms: 500,
            },
        )
        .unwrap();

    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-g02-neg".into(),
                intent_id: "int-g02-1".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                started_at_ms: 400,
                status: AttemptStatus::Running,
                ..Default::default()
            },
        )
        .unwrap();
    store
        .link_evidence(
            ActorRole::Worker,
            "worker-1",
            vec![EvidenceLink {
                attempt_id: "att-g02-neg".into(),
                execution_id: "exec-g02-2".into(),
                artifact_hash: art_deny,
                relation: EvidenceRelation::NegativeControl,
                subject: EvidenceSubject::Hypothesis {
                    id: "hyp-g02-deep".into(),
                },
                note: Some("403 enforced under X-Tenant-Id override".into()),
            }],
        )
        .unwrap();
    store
        .upsert_hypothesis(
            ActorRole::Worker,
            "worker-1",
            mk_hyp(HypothesisStatus::Refuted),
        )
        .unwrap();

    assert!(
        ProjectionSqliteIndex::open_if_fresh(&store).is_none(),
        "stale projection index must return None from open_if_fresh before sync"
    );
    let stats2 = idx.sync_with_stats(&store).unwrap();
    assert!(
        !stats2.full_rebuild,
        "revision delta sync must execute incremental upserts instead of full table wipe"
    );
    assert!(stats2.rows_upserted >= 3);
    assert!(ProjectionSqliteIndex::open_if_fresh(&store).is_some());

    assert!(idx.query_unresolved_deep_hypotheses().unwrap().is_empty());
    let fsum = idx.query_findings_summary().unwrap();
    assert_eq!(fsum.total, 1);
    assert_eq!(fsum.verified, 1);
    assert_eq!(fsum.findings[0].id, "find-g02-1");

    let st_resolved = store.read_arc().unwrap();
    let audit_resolved = st_resolved.completion_audit();
    assert_eq!(audit_resolved.unresolved_deep_hypotheses_count, 0);
    assert!(audit_resolved.is_coverage_satisfied);
    assert_eq!(audit_resolved.phase, CaseExecutionPhase::Completed);

    let incremental_digest = idx.snapshot_digest().unwrap();
    let incremental_counts = idx.table_counts().unwrap();

    let db_path = idx.db_path().to_path_buf();
    std::fs::remove_file(&db_path).unwrap();
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db_path.display()));
    }
    let rebuilt = ProjectionSqliteIndex::sync_from_store(&store).unwrap();
    assert_eq!(rebuilt.table_counts().unwrap(), incremental_counts);
    assert_eq!(
        rebuilt.snapshot_digest().unwrap(),
        incremental_digest,
        "incremental revision-delta sync must match full delete-and-rebuild digest 100% identically"
    );
}

#[test]
fn wave0_g06_experience_telemetry_lifecycle_join_false_narrowed_and_baseline_unexposed() {
    let base_settled = ExperienceTelemetry {
        asset_id: "bola-id-swap".into(),
        content_digest: "digest-v1".into(),
        case_id: "case-g06-1".into(),
        attempt_id: "att-g06-1".into(),
        intent_id: "int-g06-1".into(),
        model_route: "claude-sonnet-4-5".into(),
        target_features: BTreeMap::new(),
        mission_phase: "deep_dive".into(),
        mounted_card_ids: ["bola-id-swap".into()].into(),
        explicitly_cited_card_ids: ["bola-id-swap".into()].into(),
        coverage_delta: 4,
        unlocked_gap_count: 1,
        duplicate_probe_count: 0,
        token_cost: 4_500,
        elapsed_ms: 2_100,
        verified_signed_outcome: Some("falsified".into()),
        false_narrowed: false,
        pending_async: true,
        stage: "attempt_settled".into(),
        idempotency_key: None,
        recorded_at_ms: 1_000,
    };
    let stage_verified = ExperienceTelemetry {
        coverage_delta: 0,
        unlocked_gap_count: 0,
        token_cost: 0,
        elapsed_ms: 0,
        verified_signed_outcome: Some("verified".into()),
        pending_async: false,
        stage: "finding_verified:f-1".into(),
        recorded_at_ms: 2_000,
        ..base_settled.clone()
    };
    let stage_signed = ExperienceTelemetry {
        coverage_delta: 0,
        unlocked_gap_count: 0,
        token_cost: 0,
        elapsed_ms: 0,
        verified_signed_outcome: Some("signed".into()),
        pending_async: false,
        stage: "finding_signed:f-1".into(),
        recorded_at_ms: 3_000,
        ..base_settled.clone()
    };
    let stage_false_narrowed = ExperienceTelemetry {
        coverage_delta: 0,
        unlocked_gap_count: 0,
        token_cost: 0,
        elapsed_ms: 0,
        verified_signed_outcome: None,
        false_narrowed: true,
        pending_async: false,
        stage: "attempt_false_narrowed".into(),
        recorded_at_ms: 4_000,
        ..base_settled.clone()
    };
    let baseline_row = ExperienceTelemetry {
        asset_id: BASELINE_UNEXPOSED_ASSET_ID.into(),
        content_digest: String::new(),
        case_id: "case-g06-1".into(),
        attempt_id: "att-g06-baseline".into(),
        intent_id: "int-g06-2".into(),
        model_route: "claude-sonnet-4-5".into(),
        target_features: BTreeMap::new(),
        mission_phase: "explore".into(),
        mounted_card_ids: [BASELINE_UNEXPOSED_ASSET_ID.into()].into(),
        explicitly_cited_card_ids: BTreeSet::new(),
        coverage_delta: 2,
        unlocked_gap_count: 0,
        duplicate_probe_count: 0,
        token_cost: 1_800,
        elapsed_ms: 900,
        verified_signed_outcome: None,
        false_narrowed: false,
        pending_async: false,
        stage: "attempt_settled".into(),
        idempotency_key: None,
        recorded_at_ms: 5_000,
    };
    baseline_row.validate().unwrap();

    let rows = vec![
        base_settled,
        stage_verified,
        stage_signed,
        stage_false_narrowed,
        baseline_row,
    ];
    let summary = summarize_experience_telemetry(&rows);
    assert_eq!(summary.total_records, 5);
    assert_eq!(summary.distinct_cases, 1);
    assert_eq!(summary.distinct_attempts, 2);

    let card_stats = &summary.assets["bola-id-swap@digest-v1"];
    assert_eq!(
        card_stats.exposure_count, 1,
        "multi-stage lifecycle for one (case_id, attempt_id, asset) must count as 1 exposure"
    );
    assert_eq!(card_stats.explicit_citation_count, 1);
    assert_eq!(card_stats.distinct_cases_count, 1);
    assert_eq!(card_stats.distinct_attempts_count, 1);
    assert_eq!(card_stats.total_coverage_delta, 4);
    assert_eq!(card_stats.total_unlocked_gaps, 1);
    assert_eq!(card_stats.total_token_cost, 4_500);
    assert_eq!(card_stats.total_elapsed_ms, 2_100);
    assert_eq!(card_stats.verified_or_signed_count, 1);
    assert_eq!(card_stats.falsified_count, 0);
    assert_eq!(card_stats.pending_async_count, 0);
    assert_eq!(card_stats.false_narrowed_count, 1);

    let base_key = format!("{BASELINE_UNEXPOSED_ASSET_ID}@baseline");
    let base_stats = &summary.assets[&base_key];
    assert_eq!(base_stats.exposure_count, 1);
    assert_eq!(base_stats.explicit_citation_count, 0);
    assert_eq!(base_stats.total_token_cost, 1_800);
}

#[test]
fn wave3_v4_5_mechanism_template_validation_and_wire_plan_nonce_window() {
    use crate::mind_palace::{
        EpisodicCard, MechanismTemplate, MindPalaceKind, MindPalaceSearchQuery, MindPalaceStore,
    };
    use crate::wire_plan::{
        StepAssertion, WireExtractor, WirePlanExecution, WirePlanExecutionStatus, WirePlanSpec,
        WirePlanStep, WirePlanStepReceipt, WireRequestTemplate,
    };

    let tmp = tempdir().unwrap();
    let palace = MindPalaceStore::new(tmp.path().join("palace-v45"));

    let clean_skel = WirePlanSpec {
        plan_id: "skel-approve-payout".into(),
        steps: vec![
            WirePlanStep {
                step_id: "s0_csrf".into(),
                request: WireRequestTemplate {
                    method: "GET".into(),
                    url: "https://api.example.test/csrf".into(),
                    headers: BTreeMap::new(),
                    body: None,
                    follow_redirects: false,
                    ..Default::default()
                },
                auth_profile: Some("user_b".into()),
                via_browser_slot: None,
                when: None,
                extractors: vec![WireExtractor::HtmlCsrf {
                    var: "csrf".into(),
                    selector_name: "csrf-token".into(),
                }],
                assertions: vec![],
                idempotent_replay_safe: true,
                allow_mutating_rerun: false,
            },
            WirePlanStep {
                step_id: "s1_approve".into(),
                request: WireRequestTemplate {
                    method: "POST".into(),
                    url: "https://api.example.test/rpc/gateway".into(),
                    headers: [
                        (
                            "Authorization".to_string(),
                            "Bearer {{auth_tok}}".to_string(),
                        ),
                        ("X-CSRF-Token".to_string(), "{{s0_csrf.csrf}}".to_string()),
                        ("Content-Type".to_string(), "application/json".to_string()),
                    ]
                    .into(),
                    body: Some(
                        r#"{"action":"op:ApprovePayout","payout_id":"{{payout_id}}"}"#.into(),
                    ),
                    follow_redirects: false,
                    ..Default::default()
                },
                auth_profile: Some("user_b".into()),
                via_browser_slot: None,
                when: None,
                extractors: vec![],
                assertions: vec![StepAssertion::StatusIn {
                    statuses: vec![200],
                }],
                idempotent_replay_safe: false,
                allow_mutating_rerun: false,
            },
        ],
        terminal_concurrency_cohort: None,
        session_slot: None,
        idempotency_key: None,
    };

    let clean_card = EpisodicCard {
        id: "card-rpc-bola-v45".into(),
        title: "Multi-op RPC gateway cross-tenant approval".into(),
        class: FindingClass::BrokenAccessControl,
        mechanism: "op:ApprovePayout skips tenant ownership check behind unified /rpc/gateway"
            .into(),
        invariant_pattern: "Payout approver must match payout tenant owner".into(),
        signals: vec!["op:ApprovePayout".into()],
        verification_hint: "Compare owner vs cross-tenant user on /rpc/gateway".into(),
        tags: ["rpc".into(), "bola".into()].into(),
        source_case_id: "case-src".into(),
        published_at_ms: 10_000,
        mechanism_template: Some(MechanismTemplate {
            route_pattern: "/rpc/gateway".into(),
            protocol_extractors: Some(OriginProtocolExtractors {
                operation_extractors: vec![OperationExtractorRule::JsonPointer {
                    pointer: "/action".into(),
                }],
                code_pointer: Some("/err_code".into()),
            }),
            invariant_kind: Some("cross_actor_isolation".into()),
            required_header_names: vec!["X-CSRF-Token".into()],
            wire_plan_skeleton: Some(clean_skel.clone()),
        }),
    };
    clean_card
        .validate()
        .expect("clean MechanismTemplate must validate");
    let hit = palace
        .publish(
            MindPalaceKind::EpisodicCard,
            clean_card.clone(),
            None,
            BTreeSet::new(),
            30,
        )
        .unwrap();
    assert_eq!(hit.mechanism_template, clean_card.mechanism_template);
    let search_hits = palace
        .search_for_case("case-consumer", &MindPalaceSearchQuery::default())
        .unwrap();
    assert_eq!(search_hits.hits.len(), 1);
    assert_eq!(
        search_hits.hits[0]
            .mechanism_template
            .as_ref()
            .unwrap()
            .route_pattern,
        "/rpc/gateway"
    );

    // Reject inline credentials in `route_pattern` and `wire_plan_skeleton`.
    let mut dirty_route_card = clean_card.clone();
    dirty_route_card
        .mechanism_template
        .as_mut()
        .unwrap()
        .route_pattern = "/rpc/gateway?api_key=sk_live_9876543210abcdef".into();
    assert!(
        dirty_route_card.validate().is_err(),
        "inline api_key in route_pattern must be rejected"
    );

    let mut dirty_hdr_card = clean_card.clone();
    dirty_hdr_card
        .mechanism_template
        .as_mut()
        .unwrap()
        .wire_plan_skeleton
        .as_mut()
        .unwrap()
        .steps[1]
        .request
        .headers
        .insert(
            "Authorization".into(),
            "Bearer secret_jwt_token_123456".into(),
        );
    assert!(
        dirty_hdr_card.validate().is_err(),
        "inline Bearer secret in wire_plan_skeleton header must be rejected"
    );

    // 6-step `WirePlanExecution` where `s0_csrf` (`GET`) mints ephemeral `csrf` (`refreshable_nonce_vars`),
    // `s1..s3` mint frozen entity IDs (`cart_id`, `item_id`, `lock_id`), `s4_attack` references
    // `{{s0_csrf.csrf}}` + `{{cart_id}}` + `{{lock_id}}`, and `s5_readback` reads `/orders/{{cart_id}}`.
    let mk_step = |id: &str,
                   method: &str,
                   url: &str,
                   hdrs: BTreeMap<String, String>,
                   exts: Vec<WireExtractor>| WirePlanStep {
        step_id: id.into(),
        request: WireRequestTemplate {
            method: method.into(),
            url: url.into(),
            headers: hdrs,
            body: None,
            follow_redirects: false,
            ..Default::default()
        },
        auth_profile: Some("user_a".into()),
        via_browser_slot: None,
        when: None,
        extractors: exts,
        assertions: vec![],
        idempotent_replay_safe: matches!(method, "GET" | "HEAD"),
        allow_mutating_rerun: false,
    };

    let six_step_spec = WirePlanSpec {
        plan_id: "plan-6step-csrf-retain".into(),
        steps: vec![
            mk_step(
                "s0_csrf",
                "GET",
                "https://shop.example.test/csrf",
                BTreeMap::new(),
                vec![WireExtractor::Header {
                    var: "csrf".into(),
                    header_name: "X-CSRF-Token".into(),
                }],
            ),
            mk_step(
                "s1_cart",
                "POST",
                "https://shop.example.test/api/cart",
                BTreeMap::new(),
                vec![WireExtractor::JsonPointer {
                    var: "cart_id".into(),
                    pointer: "/cart_id".into(),
                }],
            ),
            mk_step(
                "s2_item",
                "POST",
                "https://shop.example.test/api/cart/{{s1_cart.cart_id}}/items",
                BTreeMap::new(),
                vec![WireExtractor::JsonPointer {
                    var: "item_id".into(),
                    pointer: "/item_id".into(),
                }],
            ),
            mk_step(
                "s3_lock",
                "POST",
                "https://shop.example.test/api/cart/{{s1_cart.cart_id}}/lock",
                BTreeMap::new(),
                vec![WireExtractor::JsonPointer {
                    var: "lock_id".into(),
                    pointer: "/lock_id".into(),
                }],
            ),
            mk_step(
                "s4_checkout",
                "POST",
                "https://shop.example.test/api/cart/{{cart_id}}/checkout?lock={{s3_lock.lock_id}}&item={{s2_item.item_id}}",
                [("X-CSRF-Token".to_string(), "{{s0_csrf.csrf}}".to_string())].into(),
                vec![],
            ),
            mk_step(
                "s5_readback",
                "GET",
                "https://shop.example.test/api/orders/{{cart_id}}",
                BTreeMap::new(),
                vec![],
            ),
        ],
        terminal_concurrency_cohort: None,
        session_slot: None,
        idempotency_key: None,
    };

    let wpe = WirePlanExecution {
        id: "wpe-6step-1".into(),
        attempt_id: Some("att-1".into()),
        intent_id: Some("int-1".into()),
        plan_id: six_step_spec.plan_id.clone(),
        spec_hash: six_step_spec.canonical_spec_hash(),
        spec: six_step_spec.clone(),
        resolved_bindings_artifact_hash: None,
        frozen_bindings: [
            ("cart_id".to_string(), "cart_77".to_string()),
            ("s1_cart.cart_id".to_string(), "cart_77".to_string()),
            ("item_id".to_string(), "itm_09".to_string()),
            ("s2_item.item_id".to_string(), "itm_09".to_string()),
            ("lock_id".to_string(), "lck_55".to_string()),
            ("s3_lock.lock_id".to_string(), "lck_55".to_string()),
        ]
        .into(),
        refreshable_nonce_vars: ["csrf".to_string(), "s0_csrf.csrf".to_string()].into(),
        status: WirePlanExecutionStatus::Succeeded,
        current_step_id: None,
        step_receipts: six_step_spec
            .steps
            .iter()
            .map(|s| WirePlanStepReceipt {
                step_id: s.step_id.clone(),
                method: s.request.method.clone(),
                resolved_url: s.request.url.clone(),
                status_code: Some(200),
                assertions_passed: true,
                ..Default::default()
            })
            .collect(),
        cohort_artifact_hashes: vec![],
        cohort_winning_responses: 0,
        readback_receipts: vec![],
        idempotency_key: None,
        created_at_ms: 1_000,
        finished_at_ms: Some(1_500),
    };

    let compiled = wpe
        .compile_frozen_verification_spec()
        .expect("6-step plan with prefix GET csrf must compile into valid <=4-step HttpSequence");
    match compiled {
        VerificationSpec::HttpSequence { steps } => {
            assert!(steps.len() <= 4, "HttpSequence cannot exceed 4 steps");
            assert_eq!(steps[0].method, "GET");
            assert_eq!(steps[0].url, "https://shop.example.test/csrf");
            assert_eq!(
                steps[0]
                    .extract_json_pointers
                    .get("csrf")
                    .map(String::as_str),
                Some("header:X-CSRF-Token"),
                "prerequisite GET nonce-minting step must be prepended at window[0]"
            );
            let checkout_step = steps
                .iter()
                .find(|s| s.url.contains("/checkout"))
                .expect("attack checkout step must remain in window");
            assert_eq!(
                checkout_step.url,
                "https://shop.example.test/api/cart/cart_77/checkout?lock=lck_55&item=itm_09",
                "dropped prefix entity outputs must be frozen cleanly"
            );
            assert_eq!(
                checkout_step
                    .headers
                    .get("X-CSRF-Token")
                    .map(String::as_str),
                Some("{{csrf}}"),
                "ephemeral csrf placeholder must bind cleanly to window[0] extractor"
            );
        }
        other => panic!("expected HttpSequence, got {other:?}"),
    }
}

#[test]
fn wave3_v4_5_capability_ttl_typed_gap_autochain_cross_endpoint_denial_and_oob_audit() {
    use crate::capability::{
        CapabilityContract, CapabilityFamily, CapabilityPredicate, PrerequisiteSet, TargetScope,
    };
    use crate::cognition::OpaqueBlockerKind;
    use crate::workflow_state::{
        CrossEndpointInvariant, EntityLifecycleNode, WorkflowStateGraph, WorkflowTransitionEdge,
    };

    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());
    let origin = "https://app.example.test:8443";

    // 1. Typed `Gap` + `CapabilityContract` with `expires_at_ms`:
    //    - Verify deterministic `entry.timestamp_ms` bridging + Band-1 `int-autochain-*` synthesis;
    //    - Verify cold replay `head_hash` invariance;
    //    - Verify `next_claimable_intents` rejects intents gated by an expired `CapabilityContract`.
    let art_prim = record_wire_http_exchange(
        &store,
        "exec-cap-ttl-1",
        origin,
        "POST",
        "/api/auth/token",
        "owner",
        Some(200),
        EndpointSignal::Allowed,
        &["content-type"],
        Some(r#"{"grant_type":"client_credentials"}"#),
        br#"{"ok":true,"token":"issued"}"#,
    );
    store
        .upsert_gap(
            ActorRole::Lead,
            "lead-1",
            Gap {
                id: "gap-typed-pay".into(),
                target: format!("{origin}/api/payments/settle"),
                target_invariant_id: None,
                required_capability: "auth_session".into(),
                description: "Requires tenant_a payments:write session".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let prereqs = PrerequisiteSet {
        all_of: vec![CapabilityPredicate {
            family: CapabilityFamily::AuthSession,
            target_scope: Some(TargetScope::ExactOrigin {
                origin: origin.into(),
                path_prefix: None,
            }),
            required_attributes: [("oauth_scope".to_string(), "payments:write".to_string())].into(),
            require_verified: true,
        }],
    };
    store
        .bind_prerequisite_set(
            ActorRole::Lead,
            "lead-1",
            "gap",
            "gap-typed-pay",
            prereqs.clone(),
        )
        .unwrap();

    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-gated-by-ttl".into(),
                title: "Probe settlement with short-lived session".into(),
                description: "Requires active unexpired payments:write capability".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Open,
                target: Some(format!("{origin}/api/payments/settle")),
                prerequisites: prereqs,
                ..Default::default()
            },
        )
        .unwrap();

    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-short-ttl".into(),
                kind: "auth_session".into(),
                target: origin.into(),
                summary: "Short-lived OAuth bearer token".into(),
                artifact_hashes: [art_prim.clone()].into(),
                verified: true,
                ..Default::default()
            },
        )
        .unwrap();
    let cur_epoch = store.read_arc().unwrap().credential_epoch;
    let expires_at = crate::unix_millis() + 60_000;
    let st_after_bind = store
        .bind_capability_contract(
            ActorRole::Worker,
            "worker-1",
            "prim-short-ttl",
            CapabilityContract {
                family: CapabilityFamily::AuthSession,
                target_scope: TargetScope::ExactOrigin {
                    origin: origin.into(),
                    path_prefix: None,
                },
                attributes: [("oauth_scope".to_string(), "payments:write".to_string())].into(),
                material_ref: None,
                verified: true,
                credential_epoch: cur_epoch,
                expires_at_ms: Some(expires_at),
                layer: None,
                principal: None,
                verification_stage: None,
                proof_kind: None,
                proof_artifacts: std::collections::BTreeSet::new(),
                bypass_proof: None,
                tactical_recipe: None,
                revoked_reason: None,
                created_by_actor: None,
                created_at_revision: 0,
            },
        )
        .unwrap();

    assert_eq!(
        st_after_bind.gaps["gap-typed-pay"].status,
        GapStatus::Bridged,
        "unexpired CapabilityContract at entry.timestamp_ms must bridge typed Gap"
    );
    let autochain = st_after_bind
        .intents
        .values()
        .find(|i| {
            i.id.starts_with("int-autochain-") && i.fills_gap_ids.contains("gap-typed-pay")
        })
        .expect("typed Gap Open -> Bridged transition must deterministically synthesize Band-1 int-autochain-*");
    assert_eq!(autochain.kind, IntentKind::Chain);
    assert_eq!(autochain.priority, 200);
    assert_eq!(autochain.created_by_role, Some(ActorRole::Runtime));
    assert_eq!(
        autochain.system1_origin,
        Some(System1IntentOrigin::KernelAutoBridgedGapChain)
    );
    assert_eq!(st_after_bind.intent_priority_band(autochain), 1);

    // Before expiry: `int-gated-by-ttl` is claimable; at/after `expires_at`: excluded from `next_claimable_intents`!
    let claimable_before: Vec<&str> = st_after_bind
        .next_claimable_intents("worker-1", expires_at - 1, 20)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    assert!(claimable_before.contains(&"int-gated-by-ttl"));
    let claimable_after: Vec<&str> = st_after_bind
        .next_claimable_intents("worker-1", expires_at + 1, 20)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    assert!(
        !claimable_after.contains(&"int-gated-by-ttl"),
        "expired CapabilityContract must no longer satisfy prerequisites in next_claimable_intents"
    );

    // Cold replay must yield identical `(revision, head_hash)` and autochain intent set.
    let reopened = CaseStore::new(store.directory()).read_arc().unwrap();
    assert_eq!(reopened.head_hash, st_after_bind.head_hash);
    assert_eq!(
        reopened.intents.keys().collect::<Vec<_>>(),
        st_after_bind.intents.keys().collect::<Vec<_>>()
    );

    // 2. Cross-endpoint `Write-A -> Read-B` denial pairing on registered `WorkflowStateGraph`.
    let write_op = FiveDimOperationKey::new(origin, "/api/orders/{id}/cancel", "POST", "*", 0);
    let read_op = FiveDimOperationKey::new(origin, "/api/orders/{id}/status", "GET", "*", 0);
    let st_wf = store
        .upsert_workflow_state_graph(
            ActorRole::Worker,
            "worker-1",
            WorkflowStateGraph {
                workflow_id: "wf-order-cancel".into(),
                origin: origin.into(),
                entity_family: "order".into(),
                states: [(
                    "active".to_string(),
                    EntityLifecycleNode {
                        state_name: "active".into(),
                        readback_op: read_op.clone(),
                        state_json_pointer: "/status".into(),
                    },
                )]
                .into(),
                transitions: vec![WorkflowTransitionEdge {
                    from_state: "active".into(),
                    to_state: "cancelled".into(),
                    via_op: write_op.clone(),
                    required_handles: vec!["order_id".into()],
                }],
                invariants: vec![CrossEndpointInvariant::CrossActorIsolation {
                    mutation_op: write_op,
                    owner_readback_op: read_op,
                    protected_pointer: "/status".into(),
                }],
                updated_at_revision: 0,
            },
        )
        .unwrap();

    let mut owner_read_obs = ledger_obs(
        "GET",
        "/api/orders/ord-9/status",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    owner_read_obs.origin = origin.into();
    owner_read_obs.path_template = "/api/orders/{id}/status".into();

    let mut guard_write_obs = ledger_obs(
        "POST",
        "/api/orders/ord-9/cancel",
        "user_b",
        Some(403),
        EndpointSignal::AuthWall,
        true,
    );
    guard_write_obs.origin = origin.into();
    guard_write_obs.path_template = "/api/orders/{id}/cancel".into();

    assert_ne!(owner_read_obs.path, guard_write_obs.path);
    assert!(
        st_wf.verify_same_object_cross_role_denial_pair(&owner_read_obs, &guard_write_obs),
        "Write-A (guard 403) -> Read-B (owner 200) registered on WorkflowStateGraph must pass cross-role denial pairing"
    );

    // 3. `completion_audit`:
    //    (a) `Opaque(MissingOwnerControl)` on an ownerless 403 route does NOT block E8 into `NeedsOperatorReview`
    //        while keeping surface coverage `Inconclusive` (never `RuledOut`);
    //    (b) Unexpired `PendingAsyncOob` when active/open intents are drained surfaces `WaitingAsyncOob` even with `BlockedEdge`.
    let tmp_audit = tempdir().unwrap();
    let audit_store = open_default_case(tmp_audit.path());
    let art_ownerless_403 = record_wire_http_exchange(
        &audit_store,
        "exec-ownerless-403",
        origin,
        "POST",
        "/api/internal/reconcile",
        "user_b",
        Some(403),
        EndpointSignal::AuthWall,
        &["content-type"],
        Some(r#"{"batch_id":"b1"}"#),
        br#"{"error":"forbidden"}"#,
    );
    audit_store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-ownerless-1".into(),
                title: "Probe /api/internal/reconcile".into(),
                description: "No owner session yields 2xx on this surface".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Completed,
                target: Some(format!("{origin}/api/internal/reconcile")),
                settlement_verdict: Some(SettlementVerdict::Opaque {
                    blocker: OpaqueBlockerKind::MissingOwnerControl,
                    raw_hashes: [art_ownerless_403.clone()].into(),
                    pivot_plan: "Requires internal service principal".into(),
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let st_ownerless = audit_store.read_arc().unwrap();
    let cov_level = st_ownerless.evaluate_surface_coverage_level(
        origin,
        "/api/internal/reconcile",
        "POST",
        "*",
        None,
    );
    assert_eq!(
        cov_level,
        CoverageEvidenceLevel::Inconclusive,
        "Opaque(MissingOwnerControl) must remain Inconclusive and never become RuledOut"
    );
    let audit_ownerless = st_ownerless.completion_audit();
    assert!(
        audit_ownerless.opaque_surfaces.is_empty(),
        "Opaque(MissingOwnerControl) without authenticated owner 2xx baseline must not pollute opaque_surfaces"
    );
    assert!(audit_ownerless.is_coverage_satisfied);
    assert_eq!(audit_ownerless.phase, CaseExecutionPhase::Completed);

    // Add a `BlockedEdge` + an unexpired `PendingAsyncOob` finding (with active/open intents drained, no gate note):
    audit_store
        .upsert_blocked_edge(
            ActorRole::Worker,
            "worker-1",
            BlockedEdge {
                surface_key: format!("POST {origin}/api/mfa/rotate"),
                required_capability: "hardware_key".into(),
                reason: "WebAuthn hardware key required".into(),
                credential_epoch: 0,
                waived: false,
            },
        )
        .unwrap();
    let oob_spec = VerificationSpec::AsyncOob {
        token: "oobtok_v45audit_0001".into(),
        trigger_spec: Box::new(VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/api/internal/reconcile"),
            headers: BTreeMap::new(),
            body: Some(r#"{"cb":"http://oob.invalid/oobtok_v45audit_0001"}"#.into()),
            expect_status: Some(403),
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
        }),
        min_hits: 1,
        sync_wait_secs: 5,
    };
    let oob_spec_hash = oob_spec.canonical_hash();
    let oob_f = Finding {
        id: "find-oob-drain".into(),
        title: "Async webhook SSRF canary".into(),
        class: FindingClass::ServerSideRequestForgery,
        claim_kind: Some(FindingClaimKind::Read),
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-918".into()),
        status: FindingStatus::Candidate,
        target: format!("{origin}/api/internal/reconcile"),
        summary: "Async callback pending".into(),
        impact: "Internal SSRF".into(),
        remediation: None,
        artifact_hashes: [art_ownerless_403.clone()].into(),
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        verification: oob_spec,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: vec![],
        signoff: None,
        root_cause_key: None,
        granularity: FindingGranularity::EndpointLogic,
        appends_to: None,
        base_severity_candidate: None,
        instances: vec![],
        attempt_id: None,
        claim: Some("async webhook dispatches outbound HTTP request".into()),
    };
    let claim_h = oob_f.canonical_claim_hash();
    audit_store
        .propose_finding(ActorRole::Worker, "worker-1", oob_f)
        .unwrap();
    let st_oob_wait = audit_store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-oob-drain-1".into(),
                finding_id: "find-oob-drain".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(oob_spec_hash),
                claim_hash: Some(claim_h),
                outcome: VerificationOutcome::PendingAsyncOob,
                expired: false,
                summary: "Waiting for async OOB callback".into(),
                repair_hint: None,
                max_severity: None,
                assurance_level: None,
                artifact_hashes: [art_ownerless_403].into(),
                verified_at_ms: 5_000,
            },
        )
        .unwrap();
    assert_eq!(
        st_oob_wait.completion_audit().phase,
        CaseExecutionPhase::WaitingAsyncOob,
        "unexpired PendingAsyncOob with drained open/active intents must surface WaitingAsyncOob even when BlockedEdge exists"
    );
}

#[test]
fn wave3_v4_5_hypothesis_closure_autoprune_voi_scheduler_and_dr_challenger_gate() {
    use crate::capability::{CapabilityFamily, CapabilityPredicate, PrerequisiteSet};
    use crate::evolution::{
        ChallengerGenerationSpec, DEFAULT_CHAMPION_GENERATION, TuningOverrides,
        estimate_doubly_robust_asset_utility, join_attempt_lifecycle_records,
        route_case_evolution_generation,
    };
    use crate::workflow_state::{EntityLifecycleNode, WorkflowStateGraph, WorkflowTransitionEdge};

    let tmp = tempdir().unwrap();
    let store = open_default_case(tmp.path());
    let origin = "https://app.example.test:8443";

    let art_contra = record_wire_http_exchange(
        &store,
        "exec-hyp-contra",
        origin,
        "POST",
        "/api/coupons/apply",
        "attacker",
        Some(403),
        EndpointSignal::AuthWall,
        &["content-type"],
        Some(r#"{"code":"TENANT_A_ONLY"}"#),
        br#"{"error":"tenant_mismatch"}"#,
    );

    // 1. Hypothesis terminal closure auto-pruning:
    store
        .upsert_hypothesis(
            ActorRole::Strategist,
            "strat-1",
            Hypothesis {
                id: "hyp-coupon-1".into(),
                target: format!("{origin}/api/coupons/apply"),
                title: "Cross-tenant coupon reuse".into(),
                mechanism: "Coupon redemption ignores tenant_id".into(),
                conditions: vec![],
                status: HypothesisStatus::Active,
                competing_hypothesis_ids: ["hyp-coupon-2".into(), "hyp-coupon-3".into()].into(),
                expected_observations: vec![],
                falsification_conditions: vec![],
                product_model_ref: None,
                invariant_ref: None,
                assumption_ref: None,
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: BTreeSet::new(),
                deep_required: true,
                updated_at_revision: 0,
            },
        )
        .unwrap();

    store
        .upsert_gap(
            ActorRole::Lead,
            "lead-1",
            Gap {
                id: "gap-keep-alive".into(),
                target: origin.into(),
                target_invariant_id: None,
                required_capability: "auth_session".into(),
                description: "Still open gap".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // Residual unattempted Open intent -> MUST be auto-pruned on `HypothesisStatus::Refuted`.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-hyp-residual".into(),
                title: "Test coupon reuse vector B".into(),
                description: "Probe coupon code swap".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Open,
                priority: 140,
                target: Some(format!("{origin}/api/coupons/apply")),
                hypothesis_id: Some("hyp-coupon-1".into()),
                ..Default::default()
            },
        )
        .unwrap();
    // Gap-filling intent -> MUST NOT be auto-pruned.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-hyp-with-gap".into(),
                title: "Acquire coupon session".into(),
                description: "Bridges gap-keep-alive".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Open,
                priority: 140,
                target: Some(origin.into()),
                hypothesis_id: Some("hyp-coupon-1".into()),
                fills_gap_ids: ["gap-keep-alive".into()].into(),
                ..Default::default()
            },
        )
        .unwrap();
    // Operator P0 intent -> MUST NOT be auto-pruned.
    store
        .upsert_intent(
            ActorRole::Operator,
            "operator",
            Intent {
                id: "int-hyp-op-p0".into(),
                title: "Operator forced re-check".into(),
                description: "Operator override".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Open,
                priority: 300,
                target: Some(format!("{origin}/api/coupons/apply")),
                hypothesis_id: Some("hyp-coupon-1".into()),
                ..Default::default()
            },
        )
        .unwrap();

    // Before refutation: active `deep_required` hypothesis with 2 competing hypotheses boosts VoI score
    // ahead of an otherwise identical peer intent without a hypothesis!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-plain-peer".into(),
                title: "Test coupon reuse vector A".into(),
                description: "Plain probe without active hypothesis".into(),
                kind: IntentKind::DeepDive,
                status: IntentStatus::Open,
                priority: 140,
                target: Some(format!("{origin}/api/coupons/apply")),
                ..Default::default()
            },
        )
        .unwrap();
    let st_pre_close = store.read_arc().unwrap();
    assert!(
        st_pre_close.intent_search_score_at(&st_pre_close.intents["int-hyp-residual"], 10_000)
            > st_pre_close.intent_search_score_at(&st_pre_close.intents["int-plain-peer"], 10_000),
        "deep_required active hypothesis with competing_hypothesis_ids must receive positive VoI boost"
    );

    // Refute `hyp-coupon-1` with evidence link -> auto-prunes `int-hyp-residual`!
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-refute-1".into(),
                intent_id: "int-plain-peer".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                started_at_ms: 1_000,
                status: AttemptStatus::Succeeded,
                finished_at_ms: Some(2_000),
                tokens_used: AttemptTokenUsage {
                    prompt_tokens: 90_000,
                    completion_tokens: 6_000,
                    cached_tokens: 0,
                    total_tokens: 96_000,
                },
                ..Default::default()
            },
        )
        .unwrap();
    store
        .link_evidence(
            ActorRole::Worker,
            "worker-1",
            vec![EvidenceLink {
                attempt_id: "att-refute-1".into(),
                execution_id: "exec-hyp-contra".into(),
                artifact_hash: art_contra.clone(),
                relation: EvidenceRelation::NegativeControl,
                subject: EvidenceSubject::Hypothesis {
                    id: "hyp-coupon-1".into(),
                },
                note: Some("Tenant check enforced".into()),
            }],
        )
        .unwrap();
    let st_closed = store
        .upsert_hypothesis(
            ActorRole::Worker,
            "worker-1",
            Hypothesis {
                id: "hyp-coupon-1".into(),
                target: format!("{origin}/api/coupons/apply"),
                title: "Cross-tenant coupon reuse".into(),
                mechanism: "Coupon redemption ignores tenant_id".into(),
                conditions: vec![],
                status: HypothesisStatus::Refuted,
                competing_hypothesis_ids: ["hyp-coupon-2".into(), "hyp-coupon-3".into()].into(),
                expected_observations: vec![],
                falsification_conditions: vec![],
                product_model_ref: None,
                invariant_ref: None,
                assumption_ref: None,
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: [art_contra].into(),
                deep_required: true,
                updated_at_revision: 0,
            },
        )
        .unwrap();
    assert_eq!(
        st_closed.intents["int-hyp-residual"].status,
        IntentStatus::Pruned
    );
    assert!(st_closed.intents["int-hyp-residual"].prune_reason.is_some());
    assert_eq!(
        st_closed.intents["int-hyp-with-gap"].status,
        IntentStatus::Open
    );
    assert_eq!(
        st_closed.intents["int-hyp-op-p0"].status,
        IntentStatus::Open
    );

    // Guard `is_intent_claimable_open` even if a synthetic Open intent references a closed hypothesis:
    let mut st_mut = (*st_closed).clone();
    let mut synthetic_open = st_mut.intents["int-hyp-residual"].clone();
    synthetic_open.status = IntentStatus::Open;
    st_mut
        .intents
        .insert(synthetic_open.id.clone(), synthetic_open.clone());
    assert!(!st_mut.is_intent_claimable_open(&synthetic_open));

    // 2. VoI Empirical-Bayes token cost, pause-aware Phase-3 aging, and `WorkflowTransitionCoverage` `mu_impact >= 0.55`:
    let eb_cost =
        st_closed.estimate_intent_expected_cost(&st_closed.intents["int-plain-peer"], Some(origin));
    // n = 1, sum_tokens = 96_000 -> (96_000 + 32_000) / (2 * 32_000) = 2.0
    assert!(
        (eb_cost - 2.0).abs() < 1e-6,
        "expected EB cost 2.0, got {eb_cost}"
    );
    let probe_synth_dummy = Intent {
        id: "int-unseen-kind".into(),
        kind: IntentKind::ProbeSynthesis,
        target: Some(origin.into()),
        ..Default::default()
    };
    assert!(
        (st_closed.estimate_intent_expected_cost(&probe_synth_dummy, Some(origin)) - 1.0).abs()
            < 1e-6,
        "n == 0 must yield neutral EB expected_cost == 1.0"
    );

    // Pause-aware Phase 3 aging:
    let mut p3_state = (*st_closed).clone();
    let p3_intent = Intent {
        id: "int-p3-hygiene".into(),
        title: "Check security headers & CSP".into(),
        description: "Verify X-Frame-Options".into(),
        kind: IntentKind::DeepDive,
        risk_area: Some("cors_misconfig".into()),
        target: Some(origin.into()),
        created_at_ms: 10_000,
        ..Default::default()
    };
    p3_state.active_clock.record_suspend(20_000);
    p3_state.active_clock.record_resume(900_000);
    assert_eq!(
        p3_state.effective_tactical_phase(&p3_intent, 920_000),
        crate::cognition::TacticalPhase::Phase3PerimeterHygiene,
        "paused wall-clock time must be deducted before promoting Phase3 -> Phase2"
    );
    assert_eq!(
        p3_state.effective_tactical_phase(&p3_intent, 1_800_000),
        crate::cognition::TacticalPhase::Phase2CoreImpact,
        "once active elapsed >= 900_000ms, Phase3 ages into Phase2"
    );

    // Untested `WorkflowTransitionCoverage` keeps `ids_frontier_score` `mu_impact >= 0.55` even when `PenetrationDepth::Evaluated`:
    let wf_op = FiveDimOperationKey::new(origin, "/api/cart/redeem", "POST", "*", 0);
    let st_with_wf = store
        .upsert_workflow_state_graph(
            ActorRole::Worker,
            "worker-1",
            WorkflowStateGraph {
                workflow_id: "wf-cart-redeem".into(),
                origin: origin.into(),
                entity_family: "cart".into(),
                states: [(
                    "locked".to_string(),
                    EntityLifecycleNode {
                        state_name: "locked".into(),
                        readback_op: FiveDimOperationKey::new(origin, "/api/wallet", "GET", "*", 0),
                        state_json_pointer: "/balance".into(),
                    },
                )]
                .into(),
                transitions: vec![WorkflowTransitionEdge {
                    from_state: "locked".into(),
                    to_state: "redeemed".into(),
                    via_op: wf_op.clone(),
                    required_handles: vec!["lock_token".into()],
                }],
                invariants: vec![],
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let mut converged_no_wf = (*st_closed).clone();
    let eval_rec = OperationPenetrationRecord {
        key: wf_op.clone(),
        depth: PenetrationDepth::Evaluated,
        wire_attempts: 4,
        ..Default::default()
    };
    converged_no_wf
        .penetration_ledger
        .insert(wf_op.clone(), eval_rec.clone());
    let mut converged_with_wf = (*st_with_wf).clone();
    converged_with_wf
        .penetration_ledger
        .insert(wf_op.clone(), eval_rec);
    let score_no_wf = converged_no_wf.ids_frontier_score(&wf_op, None, None, false, 1.0);
    let score_with_wf = converged_with_wf.ids_frontier_score(&wf_op, None, None, false, 1.0);
    assert!(
        score_with_wf >= score_no_wf + 0.50,
        "Untested Tier-1 WorkflowTransitionCoverage perturbations must keep mu_impact >= 0.55 (with_wf={score_with_wf}, no_wf={score_no_wf})"
    );

    // Downstream `PrerequisiteSet` unlock count:
    let mut unlock_st = (*st_closed).clone();
    unlock_st.intents.insert(
        "int-parked-downstream".into(),
        Intent {
            id: "int-parked-downstream".into(),
            status: IntentStatus::Parked,
            prerequisites: PrerequisiteSet {
                all_of: vec![CapabilityPredicate {
                    family: CapabilityFamily::AuthSession,
                    target_scope: None,
                    required_attributes: BTreeMap::new(),
                    require_verified: true,
                }],
            },
            ..Default::default()
        },
    );
    let auth_unlock_intent = Intent {
        id: "int-auth-acq".into(),
        risk_area: Some("authn_session".into()),
        ..Default::default()
    };
    assert!(unlock_st.estimate_downstream_prerequisite_unlock_count(&auth_unlock_intent) >= 1);

    // 3. `AttemptLifecycleJoiner`, Doubly-Robust Estimator (maturity window + Case-cluster SE),
    //    `route_case_evolution_generation`, and `Champion/Challenger` promotion gate!
    let evo_dir = tmp.path().join("platform/evolution");
    let evo_store = PlatformEvolutionStore::new(&evo_dir);
    let init_snap = evo_store.ensure_seeded().unwrap();
    assert_eq!(
        init_snap.manifest.champion_generation,
        DEFAULT_CHAMPION_GENERATION
    );
    assert!(init_snap.manifest.challenger_generation.is_none());

    // Non-Operator staging MUST be denied.
    assert!(
        evo_store
            .stage_challenger_generation(
                ActorRole::Strategist,
                ChallengerGenerationSpec {
                    generation_id: "gen-challenger-v4.5-rc1".into(),
                    holdout_ratio: 0.20,
                    benchmark_passed: false,
                    ..Default::default()
                },
            )
            .is_err()
    );

    let staged_manifest = evo_store
        .stage_challenger_generation(
            ActorRole::Operator,
            ChallengerGenerationSpec {
                generation_id: "gen-challenger-v4.5-rc1".into(),
                holdout_ratio: 0.90, // Must clamp to 0.50!
                playbooks_digest: None,
                tuning_overrides: Some(TuningOverrides {
                    max_mounted_playbooks: Some(4),
                    ..Default::default()
                }),
                staged_by: "operator".into(),
                staged_at_ms: 10_000,
                benchmark_passed: false,
            },
        )
        .unwrap();
    let staged_chall = staged_manifest.challenger_generation.as_ref().unwrap();
    assert!((staged_chall.holdout_ratio - 0.50).abs() < 1e-9);

    // Deterministic Case routing (`blake3(case_id || challenger_id)`):
    let mut routed_chall = 0usize;
    let mut routed_champ = 0usize;
    for idx in 0..40 {
        let cid = format!("case-holdout-{idx}");
        let (g1, p1) = route_case_evolution_generation(&cid, &staged_manifest);
        let (g2, p2) = route_case_evolution_generation(&cid, &staged_manifest);
        assert_eq!((&g1, p1.to_bits()), (&g2, p2.to_bits()));
        assert!((p1 - 0.50).abs() < 1e-9);
        if g1 == "gen-challenger-v4.5-rc1" {
            routed_chall += 1;
        } else {
            assert_eq!(g1, DEFAULT_CHAMPION_GENERATION);
            routed_champ += 1;
        }
    }
    assert!(routed_chall > 5 && routed_champ > 5);

    // Record multi-Case mature treated vs control telemetry + 1 recent immature unsettled sample:
    let telem_store = ExperienceTelemetryStore::new(&evo_dir);
    let now_eval_ms = 1_000_000u64;
    for idx in 0..4 {
        let treated_case = format!("case-dr-treated-{idx}");
        let mut tf = BTreeMap::new();
        tf.insert(
            "evolution_generation".into(),
            "gen-challenger-v4.5-rc1".into(),
        );
        tf.insert("propensity_score".into(), "0.50".into());
        tf.insert("protocol_family".into(), "rpc".into());
        telem_store
            .record(ExperienceTelemetry {
                asset_id: "01-workflow-bola".into(),
                content_digest: "dig-v45".into(),
                case_id: treated_case.clone(),
                attempt_id: format!("att-t-{idx}"),
                intent_id: "int-1".into(),
                model_route: "claude-sonnet-4-5".into(),
                target_features: tf.clone(),
                mission_phase: "deep_dive".into(),
                mounted_card_ids: ["01-workflow-bola".into()].into(),
                explicitly_cited_card_ids: ["01-workflow-bola".into()].into(),
                coverage_delta: 3,
                unlocked_gap_count: 1,
                token_cost: 12_000,
                elapsed_ms: 1_500,
                stage: "attempt_settled".into(),
                recorded_at_ms: 100_000,
                ..Default::default()
            })
            .unwrap();
        telem_store
            .record(ExperienceTelemetry {
                asset_id: "01-workflow-bola".into(),
                content_digest: "dig-v45".into(),
                case_id: treated_case,
                attempt_id: format!("att-t-{idx}"),
                intent_id: "int-1".into(),
                model_route: "claude-sonnet-4-5".into(),
                target_features: tf,
                mission_phase: "deep_dive".into(),
                mounted_card_ids: ["01-workflow-bola".into()].into(),
                explicitly_cited_card_ids: ["01-workflow-bola".into()].into(),
                verified_signed_outcome: Some("signed".into()),
                stage: format!("finding_signed:f-{idx}"),
                recorded_at_ms: 120_000,
                ..Default::default()
            })
            .unwrap();

        let ctrl_case = format!("case-dr-ctrl-{idx}");
        let mut cf = BTreeMap::new();
        cf.insert(
            "evolution_generation".into(),
            DEFAULT_CHAMPION_GENERATION.into(),
        );
        cf.insert("propensity_score".into(), "0.50".into());
        cf.insert("protocol_family".into(), "rpc".into());
        telem_store
            .record(ExperienceTelemetry {
                asset_id: BASELINE_UNEXPOSED_ASSET_ID.into(),
                content_digest: String::new(),
                case_id: ctrl_case,
                attempt_id: format!("att-c-{idx}"),
                intent_id: "int-2".into(),
                model_route: "claude-sonnet-4-5".into(),
                target_features: cf,
                mission_phase: "deep_dive".into(),
                mounted_card_ids: [BASELINE_UNEXPOSED_ASSET_ID.into()].into(),
                coverage_delta: 0,
                unlocked_gap_count: 0,
                token_cost: 28_000,
                elapsed_ms: 2_000,
                stage: "attempt_settled".into(),
                recorded_at_ms: 100_000,
                ..Default::default()
            })
            .unwrap();
    }

    // Add 1 immature recent sample (`recorded_at_ms = 995_000`, within `300_000ms` of `1_000_000`):
    let mut imm_tf = BTreeMap::new();
    imm_tf.insert(
        "evolution_generation".into(),
        "gen-challenger-v4.5-rc1".into(),
    );
    imm_tf.insert("protocol_family".into(), "rpc".into());
    telem_store
        .record(ExperienceTelemetry {
            asset_id: "01-workflow-bola".into(),
            content_digest: "dig-v45".into(),
            case_id: "case-dr-immature".into(),
            attempt_id: "att-imm-1".into(),
            intent_id: "int-imm".into(),
            model_route: "claude-sonnet-4-5".into(),
            target_features: imm_tf,
            mission_phase: "deep_dive".into(),
            mounted_card_ids: ["01-workflow-bola".into()].into(),
            coverage_delta: 0,
            token_cost: 40_000,
            stage: "attempt_settled".into(),
            recorded_at_ms: 995_000,
            ..Default::default()
        })
        .unwrap();

    let all_rows = telem_store.read_all().unwrap();
    let joined = join_attempt_lifecycle_records(&all_rows);
    assert_eq!(joined.len(), 9);
    let dr_map = estimate_doubly_robust_asset_utility(&joined, now_eval_ms, 300_000);
    let chall_est = &dr_map["gen-challenger-v4.5-rc1"];
    assert_eq!(
        chall_est.immature_excluded_count, 1,
        "recent unsettled/unsigned sample within maturity window must be excluded rather than counted negative"
    );
    assert_eq!(chall_est.treated_count, 4);
    assert_eq!(chall_est.control_count, 4);
    assert_eq!(chall_est.cluster_count, 8);
    assert!(
        chall_est.lcb_95 > 0.0,
        "expected positive LCB, got {chall_est:?}"
    );
    assert!(chall_est.false_narrowed_delta <= 0.0);

    // Gate check: `benchmark_passed == false` MUST block promotion even with `lcb_95 > 0.0`!
    assert!(
        evo_store
            .promote_challenger_generation(ActorRole::Operator, None, now_eval_ms, 300_000)
            .is_err(),
        "challenger with benchmark_passed=false must be rejected by promote_challenger_generation"
    );

    // Re-stage with `benchmark_passed = true` -> Operator promotion succeeds!
    evo_store
        .stage_challenger_generation(
            ActorRole::Operator,
            ChallengerGenerationSpec {
                generation_id: "gen-challenger-v4.5-rc1".into(),
                holdout_ratio: 0.15,
                playbooks_digest: None,
                tuning_overrides: Some(TuningOverrides {
                    max_mounted_playbooks: Some(4),
                    ..Default::default()
                }),
                staged_by: "operator".into(),
                staged_at_ms: 200_000,
                benchmark_passed: true,
            },
        )
        .unwrap();
    let promoted = evo_store
        .promote_challenger_generation(ActorRole::Operator, None, now_eval_ms, 300_000)
        .unwrap();
    assert_eq!(promoted.champion_generation, "gen-challenger-v4.5-rc1");
    assert!(promoted.challenger_generation.is_none());
    assert_eq!(
        evo_store
            .load_snapshot()
            .unwrap()
            .tuning
            .max_mounted_playbooks,
        4
    );
    assert!(
        evo_store
            .verify_audit_chain()
            .unwrap()
            .iter()
            .any(|a| a.action == "challenger_promoted")
    );
}
