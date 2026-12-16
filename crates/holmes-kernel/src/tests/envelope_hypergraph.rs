use std::collections::BTreeSet;

use super::common::{ledger_exec, ledger_obs, open_default_case, record_wire_http_exchange};
use crate::cognition::{Intent, IntentKind, IntentStatus, Primitive};
use crate::events::Event;
use crate::model::{
    ActorRole, BoundaryPolicy, EndpointObservation, EndpointSignal, TargetSpec,
    endpoint_path_template, endpoint_vector, graphql_root_field, is_static_asset_path,
};
use crate::projection::{EndpointCoverageFilter, EventQuery};
use crate::store::CaseStore;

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
            envelope_verdict: None,
            business_code: None,
            attempt_id: None,
            explicit_ban_signature: false,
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
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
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
                        denial_kind: None,
                        attempt_id: None,
                        capability_receipts: Vec::new(),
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
            envelope_verdict: None,
            business_code: None,
            attempt_id: None,
            explicit_ban_signature: false,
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
    let me_epoch = store.read_arc().unwrap().credential_epoch;
    store
        .record_operation_axes_evaluated(
            ActorRole::Worker,
            "w1",
            FiveDimOperationKey::new(origin, "/graphql", "POST", "gql:me", me_epoch),
            [crate::RequiredAxis::ParamErrorOracle].into(),
            [gql_me_art.hash.clone()].into(),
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

    // v4.2.3 P0.1: Free-text `axes:` in `NoIssueObserved.reason` MUST NOT smuggle axes into `penetration_ledger`,
    // whereas structured `record_operation_axes_evaluated` promotes `gql:allOrders` to `Evaluated`!
    store
        .record_risk_coverage(
            ActorRole::Worker,
            "w1",
            RiskCoverageEntry {
                surface_key: format!("POST {origin}/graphql [gql:allOrders]"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: "[kernel-footprint][axes:param_error_oracle,input_injection_or_traversal,authz_cross_role,mass_assignment_echo] Free-text axes string".into(),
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
            PenetrationDepth::HandlerReached,
            "Free-text axes: in RiskCoverageEntry.reason must NEVER stamp penetration_ledger axes"
        );
    }
    let epoch_now = store.read_arc().unwrap().credential_epoch;
    store
        .record_operation_axes_evaluated(
            ActorRole::Worker,
            "w1",
            FiveDimOperationKey::new(origin, "/graphql", "POST", "gql:allOrders", epoch_now),
            [
                crate::RequiredAxis::ParamErrorOracle,
                crate::RequiredAxis::InputInjectionOrTraversal,
                crate::RequiredAxis::AuthzCrossRole,
                crate::RequiredAxis::MassAssignmentEcho,
            ]
            .into(),
            [all_orders_art.hash.clone()].into(),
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
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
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

#[test]
fn v42_stage1_physical_axes_operation_axes_event_hold_deferred_and_c1_gate() {
    use crate::{
        AnomalyLead, AnomalyLeadKind, CaseExecutionPhase, ChatMessage, ChatRole, CognitionNote,
        DeferralKind, DeferredDirection, DenyRule, DomainFixture, Error, FiveDimOperationKey,
        NoteKind, PARTIAL_COMPLETION_GATE_NOTE_ID, PenetrationDepth, RequiredAxis,
        SettlementVerdict, derive_physical_required_axes, derive_suggested_axes,
        is_self_scoped_operation,
    };

    // 1. Self-scoped predicate + zero-keyword `derive_physical_required_axes` vs `derive_suggested_axes`.
    assert!(is_self_scoped_operation("gql:me"));
    assert!(is_self_scoped_operation("gql:myProfile"));
    assert!(is_self_scoped_operation("act:me"));
    assert!(is_self_scoped_operation("act:mySettings"));
    assert!(is_self_scoped_operation("rpc:me"));
    assert!(is_self_scoped_operation("rpc:getMe"));
    assert!(!is_self_scoped_operation("gql:allOrders"));
    assert!(!is_self_scoped_operation("rpc:order.cancel"));

    let phys_single = derive_physical_required_axes("gql:allOrders", 1, true);
    assert_eq!(
        phys_single,
        BTreeSet::from([RequiredAxis::ParamErrorOracle])
    );
    let phys_unauth_multi = derive_physical_required_axes("gql:allOrders", 2, false);
    assert_eq!(
        phys_unauth_multi,
        BTreeSet::from([RequiredAxis::ParamErrorOracle])
    );
    let phys_self_multi = derive_physical_required_axes("gql:myProfile", 2, true);
    assert_eq!(
        phys_self_multi,
        BTreeSet::from([RequiredAxis::ParamErrorOracle])
    );
    let phys_multi_2xx = derive_physical_required_axes("gql:allOrders", 2, true);
    assert_eq!(
        phys_multi_2xx,
        BTreeSet::from([RequiredAxis::ParamErrorOracle, RequiredAxis::AuthzCrossRole])
    );

    let suggested = derive_suggested_axes(
        "POST",
        "/api/v1/integrations/webhook",
        &BTreeSet::new(),
        &["callback_url".to_string(), "amount".to_string()].into(),
        2,
    );
    assert!(!suggested.contains(&RequiredAxis::ParamErrorOracle));
    assert!(suggested.contains(&RequiredAxis::OutboundUrlFetch));
    assert!(suggested.contains(&RequiredAxis::NumericSignBoundary));
    assert!(suggested.contains(&RequiredAxis::MassAssignmentEcho));
    assert!(suggested.contains(&RequiredAxis::AuthzCrossRole));

    // 2. `Event::OperationAxesEvaluated` persistence, replay, idempotency, and multi-role demotion.
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-v42-stage1");
    let store = CaseStore::new(&case_dir);
    let origin_a = "https://alpha.acme.test";
    let origin_b = "https://beta.acme.test";
    store
        .open_case(
            "case-v42-stage1",
            "Holmes v4.2 Stage 1 kernel contract verification",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin_a.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: origin_b.into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let art_1 = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "webhook-probe",
            br#"{"ok":true}"#,
        )
        .unwrap();

    // Single authenticated role `user_a` hits `POST /api/v1/webhook [act:sync]` with `callback_url` body key:
    // physical `required_axes` MUST ONLY be `{ParamErrorOracle}` (zero keyword guessing!), while
    // `suggested_axes` captures `{OutboundUrlFetch, MassAssignmentEcho}`.
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![EndpointObservation {
                    method: "POST".into(),
                    origin: origin_a.into(),
                    path: "/api/v1/webhook".into(),
                    path_template: "/api/v1/webhook".into(),
                    operation: "act:sync".into(),
                    role: "user_a".into(),
                    vector: String::new(),
                    status: Some(200),
                    signal: EndpointSignal::Allowed,
                    content_type: Some("application/json".into()),
                    body_len: 32,
                    actor: ActorRole::Worker,
                    execution_id: None,
                    artifact_hash: Some(art_1.hash.clone()),
                    intent_id: None,
                    on_wire: true,
                    observed_at_ms: 1_000,
                    req_header_names: BTreeSet::new(),
                    req_body_keys: ["callback_url".to_string()].into(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: None,
                    explicit_ban_signature: false,
                }],
            },
        )
        .unwrap();

    let op_sync = FiveDimOperationKey::new(origin_a, "/api/v1/webhook", "POST", "act:sync", 0);
    {
        let st = store.read_arc().unwrap();
        let rec = &st.penetration_ledger[&op_sync];
        assert_eq!(rec.depth, PenetrationDepth::HandlerReached);
        assert_eq!(
            rec.required_axes,
            BTreeSet::from([RequiredAxis::ParamErrorOracle])
        );
        assert!(rec.suggested_axes.contains(&RequiredAxis::OutboundUrlFetch));
        // `incomplete_non_wildcard_ops` surfaces the operation with an extractable `https://` origin token.
        let audit = st.completion_audit();
        assert_eq!(audit.incomplete_non_wildcard_ops.len(), 1);
        assert!(
            audit.incomplete_non_wildcard_ops[0]
                .split_whitespace()
                .any(|tok| tok.starts_with("https://alpha.acme.test/"))
        );
        // `phi_suggested` adds non-negative exploration gain before `Evaluated`.
        let score_with_suggested = st.ids_frontier_score(&op_sync, None, None, false, 1.0);
        assert!(score_with_suggested > 0.0);
    }

    // Evaluating ONLY `ParamErrorOracle` promotes `act:sync` to `Evaluated` (never blocked by `suggested_axes`!)
    // and repeated `record_operation_axes_evaluated` is idempotent!
    let after_eval = store
        .record_operation_axes_evaluated(
            ActorRole::Worker,
            "w1",
            op_sync.clone(),
            BTreeSet::from([RequiredAxis::ParamErrorOracle]),
            BTreeSet::from([art_1.hash.clone()]),
        )
        .unwrap();
    let rev_after_eval = after_eval.revision;
    assert_eq!(
        after_eval.penetration_ledger[&op_sync].depth,
        PenetrationDepth::Evaluated
    );
    let idempotent_eval = store
        .record_operation_axes_evaluated(
            ActorRole::Worker,
            "w1",
            op_sync.clone(),
            BTreeSet::from([RequiredAxis::ParamErrorOracle]),
            BTreeSet::from([art_1.hash.clone()]),
        )
        .unwrap();
    assert_eq!(idempotent_eval.revision, rev_after_eval);

    // Cold replay preserves `Event::OperationAxesEvaluated` and `Evaluated` promotion.
    let replayed = CaseStore::new(&case_dir).read_arc().unwrap();
    assert_eq!(
        replayed.penetration_ledger[&op_sync].depth,
        PenetrationDepth::Evaluated
    );

    // When a second authenticated role (`user_b`) enters the Case via fixtures, `AuthzCrossRole` becomes
    // physically required on the already-2xx `act:sync` operation and demotes it back to `HandlerReached`!
    store
        .update_domain_fixtures(
            ActorRole::Worker,
            "w1",
            vec![
                DomainFixture {
                    entity_type: "account".into(),
                    owner_role: "user_a".into(),
                    id_value: "acc-1".into(),
                    created_by_holmes: false,
                    verified: true,
                    tombstoned: false,
                    credential_epoch: 0,
                },
                DomainFixture {
                    entity_type: "account".into(),
                    owner_role: "user_b".into(),
                    id_value: "acc-2".into(),
                    created_by_holmes: false,
                    verified: true,
                    tombstoned: false,
                    credential_epoch: 0,
                },
            ],
            BTreeSet::new(),
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let rec = &st.penetration_ledger[&op_sync];
        assert!(rec.required_axes.contains(&RequiredAxis::AuthzCrossRole));
        assert_eq!(rec.depth, PenetrationDepth::HandlerReached);
    }
    // Evaluating `AuthzCrossRole` re-promotes `act:sync` to `Evaluated`.
    let after_cross = store
        .record_operation_axes_evaluated(
            ActorRole::Worker,
            "w1",
            op_sync.clone(),
            BTreeSet::from([RequiredAxis::AuthzCrossRole]),
            BTreeSet::from([art_1.hash.clone()]),
        )
        .unwrap();
    assert_eq!(
        after_cross.penetration_ledger[&op_sync].depth,
        PenetrationDepth::Evaluated
    );

    // 3. `#11` Escalation tier 1 (`+4`) vs tier 2 (`+8`) bonus in `intent_search_score`.
    {
        let st = store.read_arc().unwrap();
        let base_i = Intent {
            id: "int-t0".into(),
            title: "Check status".into(),
            description: "Check endpoint".into(),
            escalation_tier: 0,
            ..Intent::default()
        };
        let mut t1_i = base_i.clone();
        t1_i.escalation_tier = 1;
        let mut t2_i = base_i.clone();
        t2_i.escalation_tier = 2;
        assert_eq!(
            st.intent_search_score(&t1_i) - st.intent_search_score(&base_i),
            4
        );
        assert_eq!(
            st.intent_search_score(&t2_i) - st.intent_search_score(&base_i),
            8
        );
    }

    // 4. `#6` Terminal Intent Reopen Guard: `Worker` & `Strategist` cannot reopen `Completed` or `Pruned` back to `Open`.
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-done".into(),
                title: "Settled exploration".into(),
                description: "Mapped alpha surface".into(),
                kind: IntentKind::Explore,
                target: Some(origin_a.into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::ReconMapped {
                    surface_artifact_hashes: [art_1.hash.clone()].into(),
                    summary: "Mapped alpha endpoints".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-pruned".into(),
                title: "Pruned branch".into(),
                description: "Duplicate intent".into(),
                target: Some(origin_a.into()),
                status: IntentStatus::Pruned,
                prune_reason: Some("duplicate".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    let strat_reopen_err = store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-done".into(),
                title: "Settled exploration".into(),
                description: "Accidental reopen".into(),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap_err();
    assert!(matches!(strat_reopen_err, Error::Denied(_)));
    let worker_reopen_err = store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-pruned".into(),
                title: "Pruned branch".into(),
                description: "Accidental reopen".into(),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap_err();
    assert!(matches!(worker_reopen_err, Error::Denied(_)));

    // 5. `#7` `HoldDeferred` + `FocusTargetsUpdated` auto-reopen (respecting `denied_by`) & `def-focus-*` resolution.
    store
        .update_focus_targets(
            ActorRole::Operator,
            "operator",
            vec![origin_a.into()],
            "Focus on alpha first",
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-beta-focus".into(),
                title: "Audit beta API".into(),
                description: "Test beta orders".into(),
                target: Some(format!("{origin_b}/api/orders")),
                status: IntentStatus::HoldDeferred,
                deferred_by_focus: true,
                hold_reason: Some("Out of focus while auditing alpha".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-beta-banned".into(),
                title: "Audit beta SMS".into(),
                description: "Test beta sendSms".into(),
                target: Some(format!("{origin_b}/sso/sendSms")),
                status: IntentStatus::HoldDeferred,
                deferred_by_focus: true,
                hold_reason: Some("Out of focus".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    let cur_rev = store.current_revision();
    store
        .add_deny_rule(
            cur_rev,
            DenyRule {
                id: "deny-sms".into(),
                label: "/sso/sendSms".into(),
                host: Some("beta.acme.test".into()),
                path_pattern: "/sso/sendSms".into(),
                reason: "Do not trigger SMS gateway".into(),
                source: "api".into(),
                created_at_ms: 2_000,
                active: true,
            },
        )
        .unwrap();
    store
        .record_deferred_direction(
            ActorRole::Lead,
            "lead-1",
            DeferredDirection {
                id: "def-focus-beta".into(),
                workstream: "Beta origin testing".into(),
                kind: DeferralKind::Deferred,
                reason: "Focus narrowed to alpha".into(),
                affected_scope: origin_b.into(),
                related_intent_ids: vec!["int-beta-focus".into()],
                actor: ActorRole::Lead,
                created_at_ms: 2_000,
                updated_at_ms: 2_000,
                resolved: false,
            },
        )
        .unwrap();

    // Out-of-focus `deferred_by_focus` intents must NOT count against active-focus `hold_deferred_intents_count`!
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.completion_audit().hold_deferred_intents_count, 0);
    }

    // Clearing `focus_targets` auto-reopens `int-beta-focus` (and resolves `def-focus-beta`), while
    // keeping `int-beta-banned` in `HoldDeferred` because its URL is denied by `policy.denied_by`!
    let widened = store
        .update_focus_targets(
            ActorRole::Operator,
            "operator",
            Vec::new(),
            "Expand focus to all scope origins",
        )
        .unwrap();
    assert_eq!(widened.intents["int-beta-focus"].status, IntentStatus::Open);
    assert!(!widened.intents["int-beta-focus"].deferred_by_focus);
    assert!(widened.intents["int-beta-focus"].hold_reason.is_none());
    assert!(widened.deferred_directions["def-focus-beta"].resolved);
    assert_eq!(
        widened.intents["int-beta-banned"].status,
        IntentStatus::HoldDeferred
    );

    // Prune those two beta intents and place an in-focus intent into explicit `HoldDeferred` (`deferred_by_focus = false`)
    // to verify `C1` `NeedsOperatorReview` quiescence & Operator wakeup!
    for id in ["int-beta-focus", "int-beta-banned"] {
        let mut pruned = widened.intents[id].clone();
        pruned.status = IntentStatus::Pruned;
        pruned.prune_reason = Some("cleanup for C1 check".into());
        store
            .upsert_intent(ActorRole::Operator, "operator", pruned)
            .unwrap();
    }
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-held-op".into(),
                title: "Destructive refund flow".into(),
                description: "Awaiting operator confirmation before refund probe".into(),
                target: Some(origin_a.into()),
                status: IntentStatus::HoldDeferred,
                deferred_by_focus: false,
                hold_reason: Some("Awaiting operator confirmation".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        assert!(
            st.next_claimable_intents("w1", 10_000, 10)
                .iter()
                .all(|i| i.id != "int-held-op")
        );
        let audit = st.completion_audit();
        assert_eq!(audit.hold_deferred_intents_count, 1);
        assert!(!audit.is_coverage_satisfied);
        assert!(
            audit
                .gate_blocked_intents
                .iter()
                .any(|s| s.contains("int-held-op") && s.contains("[hold_deferred]"))
        );
    }

    // 6. `C1` Gate Note Cutoff: record `PARTIAL_COMPLETION_GATE_NOTE_ID` -> enters `NeedsOperatorReview`;
    //    passive `EndpointsObserved` + `AnomalyLeadRecorded` stay quiescent in `NeedsOperatorReview`;
    //    Operator `ChatMessageRecorded` and `bump_credential_epoch` wake back to `Active`!
    store
        .record_note(
            ActorRole::Runtime,
            "runtime-gate",
            CognitionNote {
                id: PARTIAL_COMPLETION_GATE_NOTE_ID.into(),
                kind: NoteKind::Strategy,
                target: None,
                content: "Paused pending operator review of held intent".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().completion_audit().phase,
        CaseExecutionPhase::NeedsOperatorReview
    );

    // Passive `EndpointsObserved` & `AnomalyLeadRecorded` by Worker/Runtime MUST NOT wake `NeedsOperatorReview`!
    store
        .append_latest(
            ActorRole::Runtime,
            "runtime-1",
            Event::EndpointsObserved {
                source: "runtime".into(),
                observations: vec![EndpointObservation {
                    method: "GET".into(),
                    origin: origin_a.into(),
                    path: "/api/v1/ping".into(),
                    path_template: "/api/v1/ping".into(),
                    operation: "*".into(),
                    role: "user_a".into(),
                    vector: String::new(),
                    status: Some(200),
                    signal: EndpointSignal::Allowed,
                    content_type: Some("application/json".into()),
                    body_len: 12,
                    actor: ActorRole::Worker,
                    execution_id: None,
                    artifact_hash: Some(art_1.hash.clone()),
                    intent_id: None,
                    on_wire: true,
                    observed_at_ms: 3_000,
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: None,
                    explicit_ban_signature: false,
                }],
            },
        )
        .unwrap();
    store
        .record_anomaly_lead(
            ActorRole::Worker,
            "w1",
            AnomalyLead {
                id: "lead-passive-1".into(),
                kind: AnomalyLeadKind::ErrorOracleFastVerify,
                surface_key: format!("GET {origin_a}/api/v1/ping"),
                summary: "Passive stack hint".into(),
                evidence_artifact_hashes: [art_1.hash.clone()].into(),
                ..AnomalyLead::default()
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().completion_audit().phase,
        CaseExecutionPhase::NeedsOperatorReview,
        "Passive EndpointsObserved / AnomalyLeadRecorded must keep NeedsOperatorReview quiescent!"
    );

    // Operator chat message advances `last_operator_action_revision` and wakes `NeedsOperatorReview` -> `Active`!
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ChatMessage {
                id: "msg-op-1".into(),
                role: ChatRole::Operator,
                content: "Proceed with the refund check using sandbox card".into(),
                steering: true,
                timestamp_ms: 4_000,
                artifact_hashes: BTreeSet::new(),
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().completion_audit().phase,
        CaseExecutionPhase::Active,
        "Operator ChatMessageRecorded must wake NeedsOperatorReview back to Active!"
    );

    // Re-settle gate note -> `NeedsOperatorReview`, then verify `bump_credential_epoch` also wakes to `Active`!
    store
        .record_note(
            ActorRole::Runtime,
            "runtime-gate",
            CognitionNote {
                id: PARTIAL_COMPLETION_GATE_NOTE_ID.into(),
                kind: NoteKind::Strategy,
                target: None,
                content: "Paused again".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().completion_audit().phase,
        CaseExecutionPhase::NeedsOperatorReview
    );
    let mut cloned_state = (*store.read_arc().unwrap()).clone();
    let next_rev = cloned_state.revision + 1;
    cloned_state.bump_credential_epoch(next_rev);
    assert_eq!(
        cloned_state.completion_audit().phase,
        CaseExecutionPhase::Active,
        "bump_credential_epoch must advance last_operator_action_revision and wake NeedsOperatorReview to Active!"
    );
}

#[test]
fn stage2_envelope_calibration_pending_chat_hold_and_state_flow_hardening() {
    use super::common::intel_finding;
    use crate::{
        AssetConfidence, AssetPromotionStatus, CalibrationSource, CaseOperationalState, DenialKind,
        DiscoveredAsset, EnvelopeVerdict, Error, ExecutionRecord, ExecutionStatus, FindingInstance,
        InstanceVerificationStatus, LedgerEntry, PendingChatHold, SeverityCandidate,
        VerificationOutcome, VerificationReceipt, is_broad_root_ban_prefix,
        normalize_pending_chat_hold,
    };

    // -------------------------------------------------------------------------
    // 1. `classify_envelope_physical`: structural zero-keyword JSON envelope verdicts
    // -------------------------------------------------------------------------
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            200,
            Some("application/json"),
            br#"{"code": 1, "data": {"id": 9}}"#,
        ),
        (EnvelopeVerdict::Ambiguous, Some("1".into()))
    );
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            200,
            Some("application/json"),
            br#"{"code": "S0000", "data": {"token": "abc"}}"#,
        ),
        (EnvelopeVerdict::Ambiguous, Some("S0000".into()))
    );
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            200,
            Some("application/json"),
            br#"{"code": 0, "msg": "ok"}"#,
        ),
        (EnvelopeVerdict::BusinessSuccess, Some("0".into()))
    );
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            200,
            Some("application/json"),
            br#"{"ok": false, "code": 1, "msg": "denied"}"#,
        ),
        (EnvelopeVerdict::BusinessDenied, Some("1".into()))
    );
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            200,
            Some("application/json"),
            br#"{"code": -1, "msg": "bad request"}"#,
        ),
        (EnvelopeVerdict::BusinessDenied, Some("-1".into()))
    );
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            200,
            Some("application/json"),
            br#"{"error": "denied"}"#,
        ),
        (EnvelopeVerdict::BusinessDenied, None)
    );
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            200,
            Some("application/json"),
            br#"{"msg": "processed"}"#,
        ),
        (EnvelopeVerdict::Ambiguous, None)
    );
    assert_eq!(
        EndpointObservation::classify_envelope_physical(
            403,
            Some("application/json"),
            br#"{"code": 0}"#,
        ),
        (EnvelopeVerdict::BusinessDenied, None)
    );

    // -------------------------------------------------------------------------
    // 2. Anchor B, Anchor A, Canary Blacklist & `System1Advisory` invariants
    // -------------------------------------------------------------------------
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-stage2");
    let store = CaseStore::new(&case_dir);
    let origin = "https://portal.acme.test";
    store
        .open_case(
            "case-stage2",
            "Holmes v4.2 Stage 2 kernel invariants",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Uncalibrated custom positive code `1` starts `Ambiguous` (not yet `BusinessSuccess`).
    let auth_ambig_hash = record_wire_http_exchange(
        &store,
        "exec-s2-usera-1",
        origin,
        "GET",
        "/api/v1/profile",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"code": 1, "data": {"id": 9}}"#,
    );
    {
        let st = store.read_arc().unwrap();
        let obs = st
            .resolve_observation_by_artifact(&auth_ambig_hash)
            .unwrap();
        assert_eq!(obs.envelope_verdict, Some(EnvelopeVerdict::Ambiguous));
        assert_eq!(obs.business_code.as_deref(), Some("1"));
        assert_eq!(
            st.effective_obs_envelope_verdict(&obs),
            EnvelopeVerdict::Ambiguous
        );
        assert!(!st.is_obs_default_business_success(&obs));
    }

    // Anchor B: `anon` gets `401` on `/api/v1/profile` -> promotes `"1"` to `PhysicalAnchor` `BusinessSuccess`!
    let _ = record_wire_http_exchange(
        &store,
        "exec-s2-anon-401",
        origin,
        "GET",
        "/api/v1/profile",
        "anon",
        Some(401),
        EndpointSignal::AuthWall,
        &[],
        None,
        br#"{"error": "login required"}"#,
    );
    {
        let st = store.read_arc().unwrap();
        let cal = &st.origin_envelope_calibrations[origin];
        assert_eq!(
            cal.success_codes.get("1"),
            Some(&CalibrationSource::PhysicalAnchor)
        );
        let obs = st
            .resolve_observation_by_artifact(&auth_ambig_hash)
            .unwrap();
        assert_eq!(
            st.effective_obs_envelope_verdict(&obs),
            EnvelopeVerdict::BusinessSuccess
        );
        assert!(st.is_obs_default_business_success(&obs));
    }

    // Anchor A: `POST /api/login` returns `200 {"code":"S0000","token":"t"}` -> promoted once auth role hits protected route.
    let login_hash = record_wire_http_exchange(
        &store,
        "exec-s2-login",
        origin,
        "POST",
        "/api/login",
        "anon",
        Some(200),
        EndpointSignal::Allowed,
        &["content-type"],
        Some(r#"{"user":"alice"}"#),
        br#"{"code":"S0000","token":"jwt-xyz"}"#,
    );
    let _ = record_wire_http_exchange(
        &store,
        "exec-s2-protected",
        origin,
        "GET",
        "/api/v1/orders",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"id":"ord-9"}"#,
    );
    {
        let st = store.read_arc().unwrap();
        let login_obs = st.resolve_observation_by_artifact(&login_hash).unwrap();
        assert_eq!(
            st.effective_obs_envelope_verdict(&login_obs),
            EnvelopeVerdict::BusinessSuccess
        );
    }

    // Layer 1 `System1Advisory` is physically forbidden from calibrating any code to `BusinessDenied`.
    let sys1_deny_err = store
        .record_origin_envelope_calibrated(
            ActorRole::Runtime,
            "system1-advisory",
            origin,
            "2001",
            EnvelopeVerdict::BusinessDenied,
            CalibrationSource::System1Advisory,
            BTreeSet::from([auth_ambig_hash.clone()]),
        )
        .unwrap_err();
    assert!(matches!(sys1_deny_err, Error::Denied(_)));

    // `System1Advisory` can advise `BusinessSuccess` on `"9999"`, but `CanaryBlacklist` overrides it permanently!
    store
        .record_origin_envelope_calibrated(
            ActorRole::Runtime,
            "system1-advisory",
            origin,
            "9999",
            EnvelopeVerdict::BusinessSuccess,
            CalibrationSource::System1Advisory,
            BTreeSet::from([auth_ambig_hash.clone()]),
        )
        .unwrap();
    let canary_body = br#"{"code": 9999, "msg": "route missing"}"#;
    store
        .calibrate_origin_baseline(
            ActorRole::Runtime,
            "canary-probe",
            origin,
            200,
            canary_body.len() as u64,
            Some("route missing".into()),
            Some("200 soft-fault canary".into()),
        )
        .unwrap();
    let canary_obs_hash = record_wire_http_exchange(
        &store,
        "exec-s2-canary-hit",
        origin,
        "GET",
        "/api/v1/nonexistent_canary",
        "anon",
        Some(200),
        EndpointSignal::Allowed,
        &[],
        None,
        canary_body,
    );
    // Re-sending `System1Advisory` `BusinessSuccess` on `"9999"` must NOT override Canary blacklist!
    store
        .record_origin_envelope_calibrated(
            ActorRole::Runtime,
            "system1-advisory",
            origin,
            "9999",
            EnvelopeVerdict::BusinessSuccess,
            CalibrationSource::System1Advisory,
            BTreeSet::from([canary_obs_hash.clone()]),
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let cal = &st.origin_envelope_calibrations[origin];
        assert!(cal.denied_codes.contains("9999"));
        assert!(!cal.success_codes.contains_key("9999"));
        let c_obs = st
            .resolve_observation_by_artifact(&canary_obs_hash)
            .unwrap();
        assert_eq!(
            st.effective_obs_envelope_verdict(&c_obs),
            EnvelopeVerdict::BusinessDenied
        );
    }

    // Also verify `DenialKind` round-trips cleanly on denied `ExecutionRecord`.
    store
        .record_execution(ExecutionRecord {
            id: "exec-s2-denied-hold".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(origin.into()),
            args_preview: "GET https://portal.acme.test/api/v1/sms".into(),
            status: ExecutionStatus::Denied,
            exit_code: None,
            artifact_hashes: BTreeSet::new(),
            started_at_ms: 5_000,
            finished_at_ms: Some(5_001),
            intent_id: None,
            error: Some("held by pending chat hold".into()),
            endpoint: None,
            intel_usage: None,
            denial_kind: Some(DenialKind::PendingChatHold),
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().executions["exec-s2-denied-hold"].denial_kind,
        Some(DenialKind::PendingChatHold)
    );

    // -------------------------------------------------------------------------
    // 3. `PendingChatHold` -> `HoldDeferred`, C2 TOCTOU auto-release, and broad `/api` guard
    // -------------------------------------------------------------------------
    assert!(is_broad_root_ban_prefix("/"));
    assert!(is_broad_root_ban_prefix("/*"));
    assert!(is_broad_root_ban_prefix("/API/*"));
    assert!(is_broad_root_ban_prefix("/v1"));
    assert!(!is_broad_root_ban_prefix("/api/v1/sms"));

    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-s2-sms-ro".into(),
                title: "Inspect output /api/v1/sms metadata".into(),
                description: "Read-only GET check on /api/v1/sms".into(),
                kind: IntentKind::Explore,
                target: Some(format!("{origin}/api/v1/sms")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    let rev_before_hold = store.current_revision();
    let hold_sms = normalize_pending_chat_hold(PendingChatHold {
        id: "hold-sms".into(),
        label: "/api/v1/sms".into(),
        host: Some("portal.acme.test".into()),
        path_pattern: "/api/v1/sms/".into(),
        reason: "Operator mentioned /api/v1/sms in chat".into(),
        msg_blake3: "MSG_HASH_SMS_1".into(),
        msg_path_count: 1,
        is_broad_root_prefix: false,
        created_at_ms: 10_000,
        active: true,
    });
    let st_held = store
        .add_pending_chat_hold_from_chat(rev_before_hold, hold_sms)
        .unwrap()
        .expect("fresh PendingChatHold must be appended");
    assert!(
        st_held
            .policy
            .held_by("portal.acme.test", "/api/v1/%73ms")
            .is_some(),
        "held_by must enforce percent-decoding anti-bypass parity with denied_by"
    );
    assert_eq!(
        st_held.intents["int-s2-sms-ro"].status,
        IntentStatus::HoldDeferred
    );
    assert!(!st_held.intents["int-s2-sms-ro"].deferred_by_focus);

    // TOCTOU Guard A: concurrent write intent (`POST`) targeting `/api/v1/sms` blocks `Runtime` auto-release!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-s2-sms-write".into(),
                title: "Trigger POST /api/v1/sms".into(),
                description: "Send SMS OTP".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("POST {origin}/api/v1/sms")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let st_blocked_rel = store
        .release_pending_chat_hold(
            ActorRole::Runtime,
            "chat-classifier",
            "/api/v1/sms",
            Some("portal.acme.test".into()),
            "msg_hash_sms_1",
            st_held.revision,
            "tier1",
            "high",
        )
        .unwrap();
    assert!(
        st_blocked_rel
            .policy
            .held_by("portal.acme.test", "/api/v1/sms")
            .is_some(),
        "C2 TOCTOU guard must refuse Runtime auto-release when an active write intent targets the held path"
    );
    assert_eq!(
        st_blocked_rel.intents["int-s2-sms-ro"].status,
        IntentStatus::HoldDeferred
    );

    // Prune the write intent -> now single-path read-only `Runtime` auto-release succeeds (`HoldDeferred -> Open`)!
    let mut pruned_write = st_blocked_rel.intents["int-s2-sms-write"].clone();
    pruned_write.status = IntentStatus::Pruned;
    pruned_write.prune_reason = Some("cancelled write probe".into());
    store
        .upsert_intent(ActorRole::Operator, "operator", pruned_write)
        .unwrap();

    let st_released = store
        .release_pending_chat_hold(
            ActorRole::Runtime,
            "chat-classifier",
            "/api/v1/sms",
            Some("portal.acme.test".into()),
            "msg_hash_sms_1",
            store.current_revision(),
            "tier1",
            "high",
        )
        .unwrap();
    assert!(
        st_released
            .policy
            .held_by("portal.acme.test", "/api/v1/sms")
            .is_none()
    );
    assert_eq!(
        st_released.intents["int-s2-sms-ro"].status,
        IntentStatus::Open
    );
    assert!(st_released.intents["int-s2-sms-ro"].hold_reason.is_none());

    // TOCTOU Guard B: multi-path chat message (`msg_path_count == 2`) blocks `Runtime` auto-release,
    // and once confirmed into a `DenyRule`, a late `Runtime` release is a strict idempotent No-op!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-s2-multi".into(),
                title: "GET /api/v1/export".into(),
                description: "Read export".into(),
                kind: IntentKind::Explore,
                target: Some(format!("{origin}/api/v1/export")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .add_pending_chat_hold_from_chat(
            store.current_revision(),
            PendingChatHold {
                id: "hold-export".into(),
                label: "/api/v1/export".into(),
                host: None,
                path_pattern: "/api/v1/export".into(),
                reason: "Multi-path chat mention".into(),
                msg_blake3: "msg_multi_2".into(),
                msg_path_count: 2,
                is_broad_root_prefix: false,
                created_at_ms: 12_000,
                active: true,
            },
        )
        .unwrap();
    let st_multi_noop = store
        .release_pending_chat_hold(
            ActorRole::Runtime,
            "chat-classifier",
            "/api/v1/export",
            None,
            "msg_multi_2",
            store.current_revision(),
            "tier1",
            "high",
        )
        .unwrap();
    assert!(
        st_multi_noop
            .policy
            .held_by("portal.acme.test", "/api/v1/export")
            .is_some()
    );
    let st_confirmed = store
        .confirm_pending_chat_hold(
            ActorRole::Lead,
            "lead-1",
            "hold-export",
            "Confirmed ban on bulk export",
        )
        .unwrap();
    assert!(
        st_confirmed
            .policy
            .denied_by("portal.acme.test", "/api/v1/export")
            .is_some()
    );
    assert_eq!(
        st_confirmed.intents["int-s2-multi"].status,
        IntentStatus::Pruned
    );
    // Late release arriving AFTER confirmation must be a strict No-op (never reopening Pruned intents!).
    let st_after_late_rel = store
        .release_pending_chat_hold(
            ActorRole::Runtime,
            "chat-classifier",
            "/api/v1/export",
            None,
            "msg_multi_2",
            st_multi_noop.revision,
            "tier1",
            "high",
        )
        .unwrap();
    assert_eq!(
        st_after_late_rel.intents["int-s2-multi"].status,
        IntentStatus::Pruned
    );

    // Broad root prefix (`/api`) confirmation requires `ActorRole::Operator` (`Lead` is rejected!).
    store
        .add_pending_chat_hold_from_chat(
            store.current_revision(),
            PendingChatHold {
                id: "hold-broad-api".into(),
                label: "/api".into(),
                host: Some("portal.acme.test".into()),
                path_pattern: "/api".into(),
                reason: "Broad /api mention".into(),
                msg_blake3: "msg_broad_api".into(),
                msg_path_count: 1,
                is_broad_root_prefix: true,
                created_at_ms: 15_000,
                active: true,
            },
        )
        .unwrap();
    assert!(
        store
            .confirm_pending_chat_hold(
                ActorRole::Lead,
                "lead-1",
                "hold-broad-api",
                "Lead trying to ban entire /api"
            )
            .is_err()
    );
    store
        .confirm_pending_chat_hold(
            ActorRole::Operator,
            "operator",
            "hold-broad-api",
            "Operator explicitly banned /api",
        )
        .unwrap();

    // -------------------------------------------------------------------------
    // 4. State-Flow Audit Hardening (`#3`, `#4`, `#8`, `#13`, `#14`)
    // -------------------------------------------------------------------------
    // `#4`: `Inconclusive` 1-retry cap + `has_exhausted_inconclusive_retries()`
    let poc_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/x-python",
            "poc.py",
            b"print('CONFIRMED')",
        )
        .unwrap();
    let mut f_inc = intel_finding(
        "f-s2-inc",
        std::slice::from_ref(&auth_ambig_hash),
        &poc_art.hash,
    );
    f_inc.target = origin.into();
    let spec_hash = f_inc.verification.canonical_hash();
    store
        .propose_finding(ActorRole::Worker, "worker-1", f_inc)
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let f = &st.findings["f-s2-inc"];
        assert_eq!(
            f.needs_verification_for_current_spec().as_deref(),
            Some(spec_hash.as_str())
        );
        assert!(!f.has_exhausted_inconclusive_retries());
    }
    for idx in 1..=2 {
        store
            .append_latest(
                ActorRole::Verifier,
                "verifier-1",
                Event::FindingVerified {
                    receipt: VerificationReceipt {
                        id: format!("vr-inc-{idx}"),
                        finding_id: "f-s2-inc".into(),
                        verifier_id: "verifier-1".into(),
                        outcome: VerificationOutcome::Inconclusive,
                        summary: format!("Transient timeout #{idx}"),
                        assurance_level: None,
                        artifact_hashes: [auth_ambig_hash.clone()].into(),
                        verified_at_ms: 20_000 + idx,
                        verification_hash: Some(spec_hash.clone()),
                        repair_hint: None,
                        verifier_model: None,
                        max_severity: None,
                        claim_hash: None,
                        expired: false,
                    },
                },
            )
            .unwrap();
        let st = store.read_arc().unwrap();
        let f = &st.findings["f-s2-inc"];
        if idx == 1 {
            assert_eq!(
                f.needs_verification_for_current_spec().as_deref(),
                Some(spec_hash.as_str()),
                "1st Inconclusive receipt must allow 1 automatic retry"
            );
            assert!(!f.has_exhausted_inconclusive_retries());
        } else {
            assert!(
                f.needs_verification_for_current_spec().is_none(),
                "2nd Inconclusive receipt must stop infinite verification retries"
            );
            assert!(f.has_exhausted_inconclusive_retries());
        }
    }

    // `#3`: `Signed` and `Rejected` findings are frozen against post-terminal verification / escalation!
    let mut f_freeze = intel_finding(
        "f-s2-freeze",
        std::slice::from_ref(&auth_ambig_hash),
        &poc_art.hash,
    );
    f_freeze.target = origin.into();
    let inst_spec = f_freeze.verification.clone();
    f_freeze.instances.push(FindingInstance {
        id: "inst-1".into(),
        location: format!("{origin}/api/v1/orders/2"),
        symptom: "sibling endpoint".into(),
        artifact_hashes: [auth_ambig_hash.clone()].into(),
        verification: Some(inst_spec.clone()),
        status: InstanceVerificationStatus::Unverified,
        severity_candidate: Some(SeverityCandidate::Critical),
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        proposed_at_ms: 0,
        verifications: Vec::new(),
    });
    store
        .propose_finding(ActorRole::Worker, "worker-1", f_freeze)
        .unwrap();
    store
        .append_latest(
            ActorRole::Verifier,
            "verifier-1",
            Event::FindingVerified {
                receipt: VerificationReceipt {
                    id: "vr-freeze-ok".into(),
                    finding_id: "f-s2-freeze".into(),
                    verifier_id: "verifier-1".into(),
                    outcome: VerificationOutcome::Verified,
                    summary: "Confirmed".into(),
                    assurance_level: None,
                    artifact_hashes: [auth_ambig_hash.clone()].into(),
                    verified_at_ms: 21_000,
                    verification_hash: Some(inst_spec.canonical_hash()),
                    repair_hint: None,
                    verifier_model: None,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Verifier,
            "verifier-1",
            Event::FindingInstanceVerified {
                finding_id: "f-s2-freeze".into(),
                instance_id: "inst-1".into(),
                receipt: VerificationReceipt {
                    id: "vr-inst-ok".into(),
                    finding_id: "f-s2-freeze".into(),
                    verifier_id: "verifier-1".into(),
                    outcome: VerificationOutcome::Verified,
                    summary: "Instance confirmed".into(),
                    assurance_level: None,
                    artifact_hashes: [auth_ambig_hash.clone()].into(),
                    verified_at_ms: 21_010,
                    verification_hash: Some(inst_spec.canonical_hash()),
                    repair_hint: None,
                    verifier_model: None,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            },
        )
        .unwrap();
    store
        .sign_finding_latest("f-s2-freeze", true, "Operator signed")
        .unwrap();

    // `FindingVerified` on `Signed` is frozen for both Verifier and Operator;
    // `FindingInstanceVerified` and `FindingSeverityEscalated` on `Signed` are frozen for non-Operator.
    for actor in [ActorRole::Verifier, ActorRole::Operator] {
        assert!(
            store
                .append_latest(
                    actor,
                    "verifier-2",
                    Event::FindingVerified {
                        receipt: VerificationReceipt {
                            id: "vr-after-sign".into(),
                            finding_id: "f-s2-freeze".into(),
                            verifier_id: "verifier-2".into(),
                            outcome: VerificationOutcome::Falsified,
                            summary: "Attempt mutate signed".into(),
                            assurance_level: None,
                            artifact_hashes: [auth_ambig_hash.clone()].into(),
                            verified_at_ms: 22_000,
                            verification_hash: Some(inst_spec.canonical_hash()),
                            repair_hint: None,
                            verifier_model: None,
                            max_severity: None,
                            claim_hash: None,
                            expired: false,
                        },
                    },
                )
                .is_err()
        );
    }
    assert!(
        store
            .append_latest(
                ActorRole::Verifier,
                "verifier-2",
                Event::FindingInstanceVerified {
                    finding_id: "f-s2-freeze".into(),
                    instance_id: "inst-1".into(),
                    receipt: VerificationReceipt {
                        id: "vr-inst-after-sign".into(),
                        finding_id: "f-s2-freeze".into(),
                        verifier_id: "verifier-2".into(),
                        outcome: VerificationOutcome::Falsified,
                        summary: "Attempt mutate signed instance".into(),
                        assurance_level: None,
                        artifact_hashes: [auth_ambig_hash.clone()].into(),
                        verified_at_ms: 22_005,
                        verification_hash: Some(inst_spec.canonical_hash()),
                        repair_hint: None,
                        verifier_model: None,
                        max_severity: None,
                        claim_hash: None,
                        expired: false,
                    },
                },
            )
            .is_err()
    );
    assert!(
        store
            .append_latest(
                ActorRole::Curator,
                "curator-1",
                Event::FindingSeverityEscalated {
                    finding_id: "f-s2-freeze".into(),
                    instance_id: "inst-1".into(),
                    from: SeverityCandidate::High,
                    to: SeverityCandidate::Critical,
                    reason: "Agent escalate signed".into(),
                },
            )
            .is_err()
    );

    // Reject `f-s2-inc` -> `FindingVerified`, `FindingInstanceVerified`, and `FindingSeverityEscalated` are frozen for ALL actors!
    store
        .sign_finding_latest("f-s2-inc", false, "False positive")
        .unwrap();
    assert!(
        store
            .append_latest(
                ActorRole::Operator,
                "operator",
                Event::FindingVerified {
                    receipt: VerificationReceipt {
                        id: "vr-after-rej".into(),
                        finding_id: "f-s2-inc".into(),
                        verifier_id: "operator".into(),
                        outcome: VerificationOutcome::Verified,
                        summary: "Verify rejected".into(),
                        assurance_level: None,
                        artifact_hashes: [auth_ambig_hash.clone()].into(),
                        verified_at_ms: 23_000,
                        verification_hash: None,
                        repair_hint: None,
                        verifier_model: None,
                        max_severity: None,
                        claim_hash: None,
                        expired: false,
                    },
                },
            )
            .is_err()
    );
    assert!(
        store
            .append_latest(
                ActorRole::Operator,
                "operator",
                Event::FindingInstanceVerified {
                    finding_id: "f-s2-inc".into(),
                    instance_id: "missing".into(),
                    receipt: VerificationReceipt {
                        id: "vr-inst-after-rej".into(),
                        finding_id: "f-s2-inc".into(),
                        verifier_id: "operator".into(),
                        outcome: VerificationOutcome::Verified,
                        summary: "Verify rejected inst".into(),
                        assurance_level: None,
                        artifact_hashes: [auth_ambig_hash.clone()].into(),
                        verified_at_ms: 23_001,
                        verification_hash: None,
                        repair_hint: None,
                        verifier_model: None,
                        max_severity: None,
                        claim_hash: None,
                        expired: false,
                    },
                },
            )
            .is_err()
    );
    assert!(
        store
            .append_latest(
                ActorRole::Operator,
                "operator",
                Event::FindingSeverityEscalated {
                    finding_id: "f-s2-inc".into(),
                    instance_id: "missing".into(),
                    from: SeverityCandidate::High,
                    to: SeverityCandidate::Critical,
                    reason: "Escalate rejected".into(),
                },
            )
            .is_err()
    );

    // `#8`: Rejecting the sole remaining authorized target via `AssetDecisionRecorded` is denied!
    let sole_key = store
        .read_arc()
        .unwrap()
        .targets
        .keys()
        .next()
        .unwrap()
        .clone();
    store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-1",
            DiscoveredAsset {
                id: "asset-sole-origin".into(),
                target: TargetSpec::WebOrigin {
                    origin: origin.into(),
                    notes: None,
                },
                source: "ct_log".into(),
                confidence: AssetConfidence::Medium,
                attribution_evidence: "same origin".into(),
                artifact_hashes: BTreeSet::new(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-1".into(),
                discovered_at_revision: 0,
                decision_reason: None,
                source_target_key: sole_key,
            },
        )
        .unwrap();
    let sole_reject_err = store
        .decide_discovered_asset_latest("asset-sole-origin", false, "try removing sole target")
        .unwrap_err();
    assert!(matches!(sole_reject_err, Error::Denied(_)));
    assert_eq!(store.read_arc().unwrap().targets.len(), 1);

    // `#14`: Duplicate `CasePaused` is denied when Case is not `Active`.
    store
        .append_latest(
            ActorRole::Operator,
            "operator",
            Event::CasePaused {
                reason: "Pause #1".into(),
            },
        )
        .unwrap();
    let dup_pause_err = store
        .append_latest(
            ActorRole::Operator,
            "operator",
            Event::CasePaused {
                reason: "Duplicate pause".into(),
            },
        )
        .unwrap_err();
    assert!(matches!(dup_pause_err, Error::Denied(_)));
    store
        .append_latest(
            ActorRole::Operator,
            "operator",
            Event::CaseResumed {
                reason: "Resume".into(),
            },
        )
        .unwrap();

    // `#13`: `Lead` `CaseStopped` is denied live, but accepted on historical `apply_replay`!
    let lead_stop_err = store
        .append_latest(
            ActorRole::Lead,
            "lead-1",
            Event::CaseStopped {
                reason: "Lead trying to stop case".into(),
            },
        )
        .unwrap_err();
    assert!(matches!(lead_stop_err, Error::Denied(_)));

    let mut replay_state = (*store.read_arc().unwrap()).clone();
    let stop_ev = Event::CaseStopped {
        reason: "Historical Lead stop".into(),
    };
    let next_rev = replay_state.revision + 1;
    let hash = LedgerEntry::compute_hash(
        next_rev,
        30_000,
        &replay_state.head_hash,
        ActorRole::Lead,
        "lead-1",
        &stop_ev,
    )
    .unwrap();
    let hist_entry = LedgerEntry {
        revision: next_rev,
        timestamp_ms: 30_000,
        prev_hash: replay_state.head_hash.clone(),
        hash,
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        event: stop_ev,
    };
    assert!(replay_state.apply(&hist_entry).is_err());
    replay_state
        .apply_replay(&hist_entry)
        .expect("historical Lead CaseStopped must replay cleanly");
    assert_eq!(
        replay_state.operational_state,
        CaseOperationalState::Stopped
    );
}
