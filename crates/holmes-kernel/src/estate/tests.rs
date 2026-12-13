use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use rusqlite::Connection;
use tempfile::TempDir;

use crate::Error;
use crate::cognition::{
    CognitiveBasis, DeadEnd, Invariant, Primitive, ProductModel, ProductModelEntry,
    ProductModelEntryKind, RequirementSource, VersionedObjectRef,
};
use crate::events::{Event, LedgerEntry};
use crate::mind_palace::{EpisodicCard, MindPalaceEntry, MindPalaceKind, MindPalaceStore};
use crate::model::{
    ActorRole, ArtifactMeta, AssetConfidence, AssetPromotionStatus, BoundaryPolicy,
    DiscoveredAsset, EndpointObservation, EndpointSignal, Finding, FindingClass,
    FindingGranularity, FindingStatus, SeverityCandidate, TargetSpec, VerificationOutcome,
    VerificationReceipt, VerificationSpec, WebIntelPolicy,
};
use crate::program::AssetProgram;
use crate::state::CaseState;

use super::{
    ESTATE_PRIOR_BANNER, EmbeddedEstateGraph, EstateEdgeKind, EstateEdgeRecord, EstateGraphStore,
    EstateNodeKind, EstateNodeRecord, EstateScopeFilter,
};

fn sample_hash(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn append_test_event(
    state: &mut CaseState,
    entries: &mut Vec<LedgerEntry>,
    actor: ActorRole,
    actor_id: &str,
    ts_ms: u64,
    event: Event,
) {
    let rev = state.revision + 1;
    let prev_hash = if state.head_hash.is_empty() {
        LedgerEntry::GENESIS_PREV_HASH.to_string()
    } else {
        state.head_hash.clone()
    };
    let hash =
        LedgerEntry::compute_hash(rev, ts_ms, &prev_hash, actor, actor_id, &event).expect("hash");
    let entry = LedgerEntry {
        revision: rev,
        timestamp_ms: ts_ms,
        prev_hash,
        hash,
        actor,
        actor_id: actor_id.to_string(),
        event,
    };
    state.apply(&entry).expect("fold event cleanly");
    entries.push(entry);
}

#[test]
fn issue_101_slice5_embedded_estate_graph_projection_watermark_and_restart_hydration() {
    let tmp = TempDir::new().expect("tempdir");
    let graph_dir = tmp.path().join("estate");

    let mut state = CaseState::default();
    let mut entries = Vec::new();
    let now_ms = 1_760_000_000_000u64;

    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Operator,
        "op-1",
        now_ms,
        Event::CaseOpened {
            case_id: "case-alpha".into(),
            objective: "Audit ACME multi-origin commerce estate".into(),
            targets: vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.acme.test".into(),
                    exclude_hosts: Vec::new(),
                    notes: Some("Wildcard scope".into()),
                },
                TargetSpec::WebOrigin {
                    origin: "https://shop.acme.test".into(),
                    notes: Some("Storefront API".into()),
                },
                TargetSpec::WebOrigin {
                    origin: "https://billing.acme.test".into(),
                    notes: Some("Billing portal".into()),
                },
            ],
            policy: BoundaryPolicy::default(),
            program_id: Some("prog-acme".into()),
            program_name: Some("ACME Security Program".into()),
            focus_targets: vec!["https://shop.acme.test".into()],
        },
    );

    let wire_hash = sample_hash(0x11);
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Runtime,
        "broker",
        now_ms + 10,
        Event::ArtifactRegistered {
            meta: ArtifactMeta {
                hash: wire_hash.clone(),
                media_type: "application/http".into(),
                byte_len: 512,
                label: "GET /api/v1/orders/42".into(),
                captured_by: "worker-1".into(),
                captured_at_ms: now_ms + 10,
            },
        },
    );

    // Record measured HTTP executions on both origins under shared role `corp_sso`.
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Verifier,
        "verifier-1",
        now_ms + 15,
        Event::ExecutionRecorded {
            record: crate::model::ExecutionRecord {
                id: "exec-1".into(),
                actor: ActorRole::Verifier,
                actor_id: "verifier-1".into(),
                tool: "http_request".into(),
                target: Some("https://shop.acme.test".into()),
                args_preview: "GET https://shop.acme.test/api/v1/orders/42".into(),
                status: crate::model::ExecutionStatus::Succeeded,
                exit_code: Some(0),
                artifact_hashes: [wire_hash.clone()].into(),
                started_at_ms: now_ms + 12,
                finished_at_ms: Some(now_ms + 15),
                intent_id: None,
                error: None,
                endpoint: Some(EndpointObservation {
                    method: "GET".into(),
                    origin: "https://shop.acme.test".into(),
                    path: "/api/v1/orders/42".into(),
                    path_template: "/api/v1/orders/{id}".into(),
                    operation: EndpointObservation::default_operation(),
                    role: "corp_sso".into(),
                    vector: String::new(),
                    status: Some(200),
                    signal: EndpointSignal::Allowed,
                    content_type: Some("application/json".into()),
                    body_len: 240,
                    actor: ActorRole::Verifier,
                    execution_id: Some("exec-1".into()),
                    artifact_hash: Some(wire_hash.clone()),
                    intent_id: None,
                    on_wire: true,
                    observed_at_ms: now_ms + 15,
                    req_header_names: std::collections::BTreeSet::new(),
                    req_body_keys: std::collections::BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: None,
                }),
                intel_usage: None,
                denial_kind: None,
                attempt_id: None,
            },
        },
    );
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Verifier,
        "verifier-1",
        now_ms + 18,
        Event::ExecutionRecorded {
            record: crate::model::ExecutionRecord {
                id: "exec-2".into(),
                actor: ActorRole::Verifier,
                actor_id: "verifier-1".into(),
                tool: "http_request".into(),
                target: Some("https://billing.acme.test".into()),
                args_preview: "GET https://billing.acme.test/api/v1/invoices/99".into(),
                status: crate::model::ExecutionStatus::Succeeded,
                exit_code: Some(0),
                artifact_hashes: [wire_hash.clone()].into(),
                started_at_ms: now_ms + 16,
                finished_at_ms: Some(now_ms + 18),
                intent_id: None,
                error: None,
                endpoint: Some(EndpointObservation {
                    method: "GET".into(),
                    origin: "https://billing.acme.test".into(),
                    path: "/api/v1/invoices/99".into(),
                    path_template: "/api/v1/invoices/{id}".into(),
                    operation: EndpointObservation::default_operation(),
                    role: "corp_sso".into(),
                    vector: String::new(),
                    status: Some(200),
                    signal: EndpointSignal::Allowed,
                    content_type: Some("application/json".into()),
                    body_len: 180,
                    actor: ActorRole::Verifier,
                    execution_id: Some("exec-2".into()),
                    artifact_hash: Some(wire_hash.clone()),
                    intent_id: None,
                    on_wire: true,
                    observed_at_ms: now_ms + 18,
                    req_header_names: std::collections::BTreeSet::new(),
                    req_body_keys: std::collections::BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: None,
                }),
                intel_usage: None,
                denial_kind: None,
                attempt_id: None,
            },
        },
    );

    // Promoted OSINT asset vs Pending asset (Pending must NOT become an estate vertex).
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Worker,
        "worker-1",
        now_ms + 20,
        Event::AssetDiscovered {
            asset: DiscoveredAsset {
                id: "asset-partner".into(),
                source_target_key: "org:acme".into(),
                target: TargetSpec::WebOrigin {
                    origin: "https://partner.acme-subsidiary.test".into(),
                    notes: None,
                },
                confidence: AssetConfidence::High,
                attribution_evidence: "CT log SAN match".into(),
                source: "crt.sh".into(),
                artifact_hashes: [wire_hash.clone()].into(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-1".into(),
                discovered_at_revision: 1,
                decision_reason: None,
            },
        },
    );
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Operator,
        "op-1",
        now_ms + 25,
        Event::AssetDecisionRecorded {
            asset_id: "asset-partner".into(),
            approve: true,
            reason: "In scope".into(),
        },
    );
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Worker,
        "worker-1",
        now_ms + 30,
        Event::AssetDiscovered {
            asset: DiscoveredAsset {
                id: "asset-unpromoted".into(),
                source_target_key: "org:acme".into(),
                target: TargetSpec::WebOrigin {
                    origin: "https://unpromoted-vendor.test".into(),
                    notes: None,
                },
                confidence: AssetConfidence::Low,
                attribution_evidence: "Unverified CNAME".into(),
                source: "passive-dns".into(),
                artifact_hashes: [wire_hash.clone()].into(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-1".into(),
                discovered_at_revision: 1,
                decision_reason: None,
            },
        },
    );

    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Worker,
        "worker-1",
        now_ms + 35,
        Event::ProductModelUpserted {
            model: ProductModel {
                id: "pm-orders".into(),
                target: "https://shop.acme.test".into(),
                version: 1,
                entries: vec![ProductModelEntry {
                    id: "ent-order".into(),
                    kind: ProductModelEntryKind::Entity,
                    statement: "Order belongs to buyer tenant".into(),
                    basis: CognitiveBasis::Observed,
                    artifact_hashes: [wire_hash.clone()].into(),
                }],
                updated_at_revision: 1,
            },
        },
    );
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Worker,
        "worker-1",
        now_ms + 40,
        Event::InvariantUpserted {
            invariant: Invariant {
                id: "inv-order-owner".into(),
                target: "https://shop.acme.test".into(),
                version: 1,
                product_model_ref: VersionedObjectRef {
                    object_id: "pm-orders".into(),
                    version: 1,
                },
                subjects: vec!["ent-order".into()],
                statement: "Cross-tenant buyers cannot read orders".into(),
                conditions: Vec::new(),
                requirement_source: RequirementSource::ObservableContract,
                artifact_hashes: [wire_hash.clone()].into(),
                updated_at_revision: 1,
            },
        },
    );
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Worker,
        "worker-1",
        now_ms + 45,
        Event::PrimitiveRecorded {
            primitive: Primitive {
                id: "prim-sso".into(),
                kind: "auth_session".into(),
                target: "https://shop.acme.test".into(),
                summary: "Shared SSO session valid across ACME origins".into(),
                conditions: vec!["boundary:acme_sso".into()],
                artifact_hashes: [wire_hash.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 1,
            },
        },
    );
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Worker,
        "worker-1",
        now_ms + 50,
        Event::DeadEndRecorded {
            dead_end: DeadEnd {
                fingerprint: "waf-sqli-orders".into(),
                target: "https://shop.acme.test".into(),
                reason: "Parameterized query + strict integer cast".into(),
                artifact_hashes: [wire_hash.clone()].into(),
                recorded_at_revision: 1,
            },
        },
    );

    let vspec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://shop.acme.test/api/v1/orders/42".into(),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("order_total".into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: Some("path:-1".into()),
        sentinel_object_id: Some("99999999".into()),
    };
    let vhash = vspec.canonical_hash();
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Worker,
        "worker-1",
        now_ms + 55,
        Event::FindingProposed {
            finding: Finding {
                id: "find-idor-orders".into(),
                title: "Cross-tenant IDOR on /api/v1/orders/{id}".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-639".into()),
                target: "https://shop.acme.test".into(),
                summary: "Any corp_sso user can read arbitrary tenant orders".into(),
                impact: "Full order PII exposure".into(),
                remediation: Some("Enforce tenant_id check".into()),
                hypothesis_id: None,
                primitive_ids: ["prim-sso".to_string()].into(),
                artifact_hashes: [wire_hash.clone()].into(),
                verification: vspec,
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::NamespacePolicy,
                root_cause_key: Some("ns://https://shop.acme.test/api/v1/orders#bola".into()),
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        },
    );
    append_test_event(
        &mut state,
        &mut entries,
        ActorRole::Verifier,
        "verifier-1",
        now_ms + 60,
        Event::FindingVerified {
            receipt: VerificationReceipt {
                id: "vr-1".into(),
                finding_id: "find-idor-orders".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(vhash),
                outcome: VerificationOutcome::Verified,
                summary: "Reproduced 200 OK cross-tenant order read".into(),
                repair_hint: None,
                artifact_hashes: [wire_hash.clone()].into(),
                verified_at_ms: now_ms + 60,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        },
    );

    {
        let graph = EmbeddedEstateGraph::open(&graph_dir).expect("open embedded estate graph");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&graph_dir).unwrap().permissions().mode() & 0o777;
            let db_mode = std::fs::metadata(graph.db_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "estate directory must be 0700");
            assert_eq!(db_mode, 0o600, "estate_graph.db must be 0600");
        }

        let applied = graph
            .apply_case_delta("prog-acme", &state, &entries)
            .expect("initial apply_case_delta");
        assert!(applied > 0);
        assert_eq!(
            graph
                .case_projected_revision("prog-acme", "case-alpha")
                .expect("watermark"),
            state.revision
        );
        // Watermark idempotency: re-applying same revision is a zero-write no-op.
        assert_eq!(
            graph
                .apply_case_delta("prog-acme", &state, &entries)
                .expect("idempotent delta"),
            0
        );
        assert_eq!(
            graph
                .sync_case_state("prog-acme", &state)
                .expect("idempotent sync"),
            0
        );
    }

    // Reopen from disk to prove cold SQLite -> hot petgraph hydration!
    let reopened = EmbeddedEstateGraph::open(&graph_dir).expect("reopen estate graph");
    assert_eq!(
        reopened
            .case_projected_revision("prog-acme", "case-alpha")
            .unwrap(),
        state.revision
    );

    // Fail-closed empty program_id guard on all queries.
    let bad_scope = EstateScopeFilter::new("   ", Some("case-alpha".into()), now_ms + 100);
    assert!(matches!(
        reopened.query_neighborhood(&bad_scope, &["https://shop.acme.test".into()], 2, 32),
        Err(Error::Denied(_))
    ));
    assert!(matches!(
        reopened.shortest_attack_paths(&bad_scope, "https://billing.acme.test", "finding", 5, 4),
        Err(Error::Denied(_))
    ));

    let scope = EstateScopeFilter::new("prog-acme", Some("case-alpha".into()), now_ms + 100);

    // 2-hop undirected neighborhood from shop.acme.test reaches billing.acme.test & partner.acme.test
    // (via shared Domain `acme.test` and shared AuthBoundary `auth:role:corp_sso`), NOT unpromoted!
    let sub = reopened
        .query_neighborhood(
            &scope,
            &["https://shop.acme.test".into(), "org:acme".into()],
            2,
            64,
        )
        .expect("neighborhood");
    assert_eq!(sub.prior_banner, ESTATE_PRIOR_BANNER);
    let keys: BTreeSet<&str> = sub.nodes.iter().map(|n| n.canonical_key.as_str()).collect();
    assert!(keys.contains("https://shop.acme.test"));
    assert!(keys.contains("https://billing.acme.test"));
    assert!(keys.contains("https://partner.acme-subsidiary.test"));
    assert!(
        !keys.contains("https://unpromoted-vendor.test"),
        "pending OSINT asset must never be projected"
    );
    let brief = sub.formatted_prior_brief(480);
    assert!(brief.starts_with(ESTATE_PRIOR_BANNER));
    assert!(brief.chars().count() <= 480);

    // Shared boundary siblings from billing.acme.test surfaces shop.acme.test (rank 0 AuthBoundary first).
    let siblings = reopened
        .find_shared_boundary_siblings(&scope, "https://billing.acme.test", 16)
        .expect("siblings");
    assert_eq!(
        siblings.first().map(|n| n.canonical_key.as_str()),
        Some("https://shop.acme.test")
    );

    // Shortest attack path: billing.acme.test -> AuthBoundary(corp_sso) -> shop.acme.test -> /api/v1/orders/{id} -> FindingRootCause!
    let paths = reopened
        .shortest_attack_paths(
            &scope,
            "https://billing.acme.test",
            "finding_rc:ns://https://shop.acme.test/api/v1/orders#bola",
            6,
            4,
        )
        .expect("attack paths");
    assert!(
        !paths.is_empty(),
        "expected multi-hop attack path across shared auth boundary"
    );
    assert_eq!(paths[0].prior_banner, ESTATE_PRIOR_BANNER);
    assert!(paths[0].hops <= 4);

    // Punctuation-safe FTS5 search with `/`, `{`, `}`, `:`, `*`, `-`.
    let hits = reopened
        .search_estate(&scope, "/api/v1/orders/{id} -syntax*error:check", None, 10)
        .expect("fts5 punctuation-safe query must not fail");
    assert!(hits.is_empty());

    let order_hits = reopened
        .search_estate(
            &scope,
            "/api/v1/orders/{id}",
            Some(EstateNodeKind::EndpointTemplate),
            10,
        )
        .expect("fts5 endpoint search");
    assert!(!order_hits.is_empty());
    assert_eq!(
        order_hits[0].node.canonical_key,
        "https://shop.acme.test/api/v1/orders/{id}"
    );
}

#[test]
fn issue_101_slice5_legacy_program_and_mind_palace_migration_with_acl_and_secret_redaction() {
    let tmp = TempDir::new().expect("tempdir");
    let palace_dir = tmp.path().join("mind_palace");
    let graph_dir = tmp.path().join("estate");
    let now_ms = 1_760_100_000_000u64;

    let palace = MindPalaceStore::new(&palace_dir);
    let make_card = |id: &str, title: &str, hint: &str| EpisodicCard {
        id: id.into(),
        title: title.into(),
        class: FindingClass::BrokenAccessControl,
        mechanism: "Async worker skips tenant check after gateway JWT parse".into(),
        invariant_pattern: "Worker must re-verify tenant_id against resource owner".into(),
        signals: vec!["202 Accepted".into()],
        verification_hint: hint.into(),
        tags: ["async".to_string(), "bola".to_string()].into(),
        source_case_id: "case-origin".into(),
        published_at_ms: now_ms - 10_000,
        mechanism_template: None,
    };

    // 1. Restricted card: visible ONLY to `case-allowed`, carries raw secret headers to test redaction.
    palace
        .upsert_entry(MindPalaceEntry {
            id: "card-restricted".into(),
            kind: MindPalaceKind::EpisodicCard,
            target_hint: Some("https://api.prog-a.test".into()),
            card: make_card(
                "card-restricted",
                "Restricted Async BOLA Mechanism",
                "Replay with Authorization: Bearer secret_jwt_xyz_123456 and Cookie: sid=raw_secret_cookie_999",
            ),
            allowed_case_ids: ["case-allowed".to_string()].into(),
            published_at_ms: now_ms - 10_000,
            expires_at_ms: now_ms + 86_400_000,
            revoked: false,
        })
        .expect("upsert restricted card");

    // 2. Expired card: must NEVER surface at `now_ms`.
    palace
        .upsert_entry(MindPalaceEntry {
            id: "card-expired".into(),
            kind: MindPalaceKind::EpisodicCard,
            target_hint: Some("https://api.prog-a.test".into()),
            card: make_card("card-expired", "Expired Async Mechanism", "Legacy hint"),
            allowed_case_ids: BTreeSet::new(),
            published_at_ms: now_ms - 200_000,
            expires_at_ms: now_ms - 1_000,
            revoked: false,
        })
        .expect("upsert expired card");

    // 3. Revoked card: must NEVER surface.
    palace
        .upsert_entry(MindPalaceEntry {
            id: "card-revoked".into(),
            kind: MindPalaceKind::EpisodicCard,
            target_hint: Some("https://api.prog-a.test".into()),
            card: make_card("card-revoked", "Revoked Mechanism", "Revoked hint"),
            allowed_case_ids: BTreeSet::new(),
            published_at_ms: now_ms - 50_000,
            expires_at_ms: now_ms + 86_400_000,
            revoked: true,
        })
        .expect("upsert revoked card");

    // 4. Unrestricted active card: visible to all Cases in `prog-a`.
    palace
        .upsert_entry(MindPalaceEntry {
            id: "card-public".into(),
            kind: MindPalaceKind::EpisodicCard,
            target_hint: Some("https://api.prog-a.test".into()),
            card: make_card("card-public", "Public Async Mechanism", "Safe public hint"),
            allowed_case_ids: BTreeSet::new(),
            published_at_ms: now_ms - 10_000,
            expires_at_ms: now_ms + 86_400_000,
            revoked: false,
        })
        .expect("upsert public card");

    let mut targets_a = BTreeMap::new();
    let origin_a = TargetSpec::WebOrigin {
        origin: "https://api.prog-a.test".into(),
        notes: Some("Leaked header Authorization: Bearer secret_jwt_xyz_123456".into()),
    };
    targets_a.insert(origin_a.canonical_key(), origin_a);
    let sibling_a = TargetSpec::WebOrigin {
        origin: "https://sso.prog-a.test".into(),
        notes: None,
    };
    targets_a.insert(sibling_a.canonical_key(), sibling_a);

    let mut prims_a = BTreeMap::new();
    prims_a.insert(
        "prim-cookie".into(),
        Primitive {
            id: "prim-cookie".into(),
            kind: "auth_session".into(),
            target: "https://api.prog-a.test".into(),
            summary: "Session minted via Cookie: sid=raw_secret_cookie_999".into(),
            conditions: Vec::new(),
            artifact_hashes: [sample_hash(0x22)].into(),
            reusable_tool_id: None,
            verified: true,
            invalidated: false,
            invalidated_reason: None,
            recorded_at_revision: 1,
        },
    );

    let prog_a = AssetProgram {
        id: "prog-a".into(),
        name: "Program Alpha".into(),
        description: "Alpha tenant with Authorization: Bearer secret_jwt_xyz_123456".into(),
        created_at_ms: now_ms - 100_000,
        updated_at_ms: now_ms,
        targets: targets_a,
        suppressed_target_keys: BTreeSet::new(),
        rejected_asset_ids: BTreeSet::new(),
        promoted_asset_ids: BTreeSet::new(),
        auto_promote_high_confidence_assets: false,
        osint_allowed_hosts: Vec::new(),
        web_intel: WebIntelPolicy::default(),
        ignore_risk_approvals: false,
        discovered_assets: BTreeMap::new(),
        product_models: BTreeMap::new(),
        invariants: BTreeMap::new(),
        primitives: prims_a,
        dead_ends: BTreeMap::new(),
        source_cases: ["case-allowed".to_string(), "case-other".to_string()].into(),
    };

    let mut targets_b = BTreeMap::new();
    let origin_b = TargetSpec::WebOrigin {
        origin: "https://vault.prog-b.test".into(),
        notes: Some("Tenant B isolated surface".into()),
    };
    targets_b.insert(origin_b.canonical_key(), origin_b);
    let sibling_b = TargetSpec::WebOrigin {
        origin: "https://admin.prog-b.test".into(),
        notes: None,
    };
    targets_b.insert(sibling_b.canonical_key(), sibling_b);

    let prog_b = AssetProgram {
        id: "prog-b".into(),
        name: "Program Beta".into(),
        description: "Strictly isolated tenant B".into(),
        created_at_ms: now_ms - 100_000,
        updated_at_ms: now_ms,
        targets: targets_b,
        suppressed_target_keys: BTreeSet::new(),
        rejected_asset_ids: BTreeSet::new(),
        promoted_asset_ids: BTreeSet::new(),
        auto_promote_high_confidence_assets: false,
        osint_allowed_hosts: Vec::new(),
        web_intel: WebIntelPolicy::default(),
        ignore_risk_approvals: false,
        discovered_assets: BTreeMap::new(),
        product_models: BTreeMap::new(),
        invariants: BTreeMap::new(),
        primitives: BTreeMap::new(),
        dead_ends: BTreeMap::new(),
        source_cases: BTreeSet::new(),
    };

    let graph = EmbeddedEstateGraph::open(&graph_dir).expect("open graph");
    graph
        .import_legacy_program_and_palace(&prog_a, Some(&palace), now_ms)
        .expect("import prog-a");
    graph
        .import_legacy_program_and_palace(&prog_b, None, now_ms)
        .expect("import prog-b");

    // Case ACL + TTL + Revocation checks on `prog-a`:
    let scope_allowed = EstateScopeFilter::new("prog-a", Some("case-allowed".into()), now_ms);
    let scope_other = EstateScopeFilter::new("prog-a", Some("case-other".into()), now_ms);
    let scope_anon = EstateScopeFilter::new("prog-a", None, now_ms);

    let sub_allowed = graph
        .query_neighborhood(&scope_allowed, &["https://api.prog-a.test".into()], 2, 64)
        .expect("sub allowed");
    let allowed_keys: BTreeSet<&str> = sub_allowed
        .nodes
        .iter()
        .map(|n| n.canonical_key.as_str())
        .collect();
    assert!(allowed_keys.contains("episodic:card-restricted"));
    assert!(allowed_keys.contains("episodic:card-public"));
    assert!(!allowed_keys.contains("episodic:card-expired"));
    assert!(!allowed_keys.contains("episodic:card-revoked"));

    for denied_scope in [&scope_other, &scope_anon] {
        let sub = graph
            .query_neighborhood(denied_scope, &["https://api.prog-a.test".into()], 2, 64)
            .expect("sub other");
        let keys: BTreeSet<&str> = sub.nodes.iter().map(|n| n.canonical_key.as_str()).collect();
        assert!(
            !keys.contains("episodic:card-restricted"),
            "restricted card must NEVER leak to unauthorized case"
        );
        assert!(keys.contains("episodic:card-public"));
        assert!(!keys.contains("episodic:card-expired"));
        assert!(!keys.contains("episodic:card-revoked"));

        let fts_hits = graph
            .search_estate(
                denied_scope,
                "Mechanism",
                Some(EstateNodeKind::EpisodicMechanism),
                20,
            )
            .expect("fts search");
        assert!(
            fts_hits
                .iter()
                .all(|h| h.node.canonical_key == "episodic:card-public"),
            "FTS5 search must also enforce Case ACL, TTL, and revocation"
        );
    }

    // Strict Cross-Program Tenant Isolation across all 4 query methods (`prog-a` vs `prog-b`)!
    assert!(
        graph
            .query_neighborhood(&scope_allowed, &["https://vault.prog-b.test".into()], 3, 64)
            .unwrap()
            .nodes
            .is_empty()
    );
    assert!(
        graph
            .shortest_attack_paths(
                &scope_allowed,
                "https://api.prog-a.test",
                "https://vault.prog-b.test",
                6,
                10
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        graph
            .find_shared_boundary_siblings(&scope_allowed, "https://vault.prog-b.test", 16)
            .unwrap()
            .is_empty()
    );
    assert!(
        graph
            .search_estate(&scope_allowed, "prog-b", None, 20)
            .unwrap()
            .is_empty()
    );

    // Raw Secret Redaction Verification across both hydrated structs AND raw SQLite + FTS5 tables!
    for node in &sub_allowed.nodes {
        let dump = serde_json::to_string(node).unwrap();
        assert!(!dump.contains("secret_jwt_xyz_123456"));
        assert!(!dump.contains("raw_secret_cookie_999"));
    }

    let raw_conn = Connection::open(graph.db_path()).expect("open raw sqlite");
    let mut stmt = raw_conn
        .prepare("SELECT label, summary, metadata_json FROM estate_nodes UNION ALL SELECT label, summary, canonical_key FROM estate_fts")
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            Ok(format!(
                "{} | {} | {}",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?
            ))
        })
        .unwrap();
    for r in rows {
        let text = r.unwrap();
        assert!(
            !text.contains("secret_jwt_xyz_123456"),
            "raw bearer token leaked into SQLite/FTS5: {text}"
        );
        assert!(
            !text.contains("raw_secret_cookie_999"),
            "raw cookie secret leaked into SQLite/FTS5: {text}"
        );
    }
}

#[test]
fn issue_101_slice5_hundred_thousand_edges_traversal_latency_benchmark() {
    let tmp = TempDir::new().expect("tempdir");
    let graph = EmbeddedEstateGraph::open(tmp.path().join("bench")).expect("open bench graph");

    const NUM_NODES: usize = 25_000;
    const OUT_DEGREE: usize = 4; // 25_000 * 4 = 100_000 edges
    let now_ms = 1_760_200_000_000u64;

    let mut nodes = Vec::with_capacity(NUM_NODES);
    for i in 0..NUM_NODES {
        let kind = if i % 5 == 0 {
            EstateNodeKind::WebOrigin
        } else {
            EstateNodeKind::EndpointTemplate
        };
        let key = format!("bench_node_{i}");
        nodes.push(EstateNodeRecord::new(
            "prog-bench",
            kind,
            &key,
            &key,
            format!("Synthetic scale vertex {i}"),
            serde_json::Value::Null,
            now_ms,
        ));
    }

    // Build exactly 100,000 unique directed edges including a clean 6-hop chain:
    // bench_node_0 -> bench_node_1 -> bench_node_2 -> bench_node_3 -> bench_node_4 -> bench_node_5 -> bench_node_6
    let mut edges = Vec::with_capacity(NUM_NODES * OUT_DEGREE);
    let kind_of = |i: usize| {
        if i.is_multiple_of(5) {
            EstateNodeKind::WebOrigin
        } else {
            EstateNodeKind::EndpointTemplate
        }
    };
    for i in 0..NUM_NODES {
        let offsets = [1usize, 97, 997, 4_999];
        for &off in &offsets {
            let dst = (i + off) % NUM_NODES;
            edges.push(EstateEdgeRecord::new(
                "prog-bench",
                kind_of(i),
                format!("bench_node_{i}"),
                kind_of(dst),
                format!("bench_node_{dst}"),
                EstateEdgeKind::ExposesEndpoint,
                None,
                now_ms,
            ));
        }
    }
    assert_eq!(edges.len(), 100_000);

    graph
        .bulk_upsert_raw("prog-bench", &nodes, &edges)
        .expect("bulk upsert 25k nodes + 100k edges");

    let st = graph.stats("prog-bench").expect("stats");
    assert_eq!(st.total_nodes, 25_000);
    assert_eq!(st.total_edges, 100_000);

    let scope = EstateScopeFilter::new("prog-bench", Some("case-bench".into()), now_ms);

    let t0 = Instant::now();
    let paths = graph
        .shortest_attack_paths(&scope, "bench_node_0", "bench_node_6", 6, 4)
        .expect("6-hop shortest_attack_paths");
    let path_elapsed = t0.elapsed();

    let t1 = Instant::now();
    let neighborhood = graph
        .query_neighborhood(&scope, &["bench_node_0".into()], 3, 64)
        .expect("3-hop query_neighborhood");
    let nbr_elapsed = t1.elapsed();

    let combined = path_elapsed + nbr_elapsed;
    eprintln!(
        "[estate-bench 25kN/100kE] 6-hop shortest_attack_paths={:?}, 3-hop query_neighborhood={:?}, combined={:?}",
        path_elapsed, nbr_elapsed, combined
    );

    assert!(!paths.is_empty(), "must discover 6-hop path");
    assert_eq!(paths[0].hops, 6);
    assert_eq!(paths[0].nodes.len(), 7);
    assert_eq!(neighborhood.nodes.len(), 64);
    assert!(
        combined.as_millis() < 50,
        "expected combined 6-hop path + 3-hop neighborhood traversal + hydration < 50ms, got {:?}",
        combined
    );
}
