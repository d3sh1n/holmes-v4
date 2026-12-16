use std::collections::BTreeSet;

use crate::cognition::AnomalyLeadKind;
use crate::events::Event;
use crate::evolution::{
    PlatformEvolutionStore, TacticalPlaybookSpec, builtin_seed_playbooks, compute_playbooks_digest,
    is_unmodified_legacy_builtin_playbook,
};
use crate::model::{
    ActorRole, BoundaryPolicy, EndpointObservation, EndpointSignal, TargetSpec,
    endpoint_path_template,
};
use crate::store::CaseStore;

fn mk_wire_obs(
    origin: &str,
    method: &str,
    path: &str,
    role: &str,
    status: u16,
    body_len: u64,
    signal: EndpointSignal,
) -> EndpointObservation {
    EndpointObservation {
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
        observed_at_ms: 1_000,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
    }
}

#[test]
fn v422_builtin_playbooks_validate_size_and_atomic_hot_upgrade() {
    // 1. Every built-in playbook must pass `validate()` and fit <= 1,400 bytes.
    let builtins = builtin_seed_playbooks();
    assert!(!builtins.is_empty());
    for pb in &builtins {
        pb.validate()
            .unwrap_or_else(|e| panic!("builtin playbook '{}' invalid: {e}", pb.id));
        assert!(
            pb.content.len() <= 1_400,
            "builtin playbook '{}' exceeded 1,400 bytes ({})",
            pb.id,
            pb.content.len()
        );
    }

    // 2. Seed a fresh EvolutionStore, overwrite `03b-auth-state-machine` with unmodified legacy v4.2.1
    //    content AND customize `04-client-crypto-bundle` with operator edits; `ensure_seeded()` must
    //    atomically upgrade `03b`, preserve customized `04`, and refresh `manifest.json` digest!
    let tmp = tempfile::tempdir().unwrap();
    let evo = PlatformEvolutionStore::new(tmp.path().join("evolution"));
    let snap0 = evo.ensure_seeded().unwrap();
    assert_eq!(
        snap0.manifest.playbooks_digest,
        compute_playbooks_digest(&snap0.playbooks)
    );

    let legacy_03b = TacticalPlaybookSpec {
        id: "03b-auth-state-machine".into(),
        title: "Auth, Signup & Invite State-Machine Assessment".into(),
        priority: 0,
        enabled: true,
        triggers: vec![
            "signup".into(),
            "register".into(),
            "invite".into(),
            "join".into(),
            "reset".into(),
            "auth".into(),
        ],
        content: "[TACTICAL PLAYBOOK — AUTH, SIGNUP & INVITE STATE-MACHINE ASSESSMENT]\n\
                 1. Inspect `extracted_api_contracts` / decoded frontend sources for state-switching payload fields and enum values (e.g. `signupMethod: \"join\"` + `orgId`, `inviteCode`, `orgId`, `role`) and send direct API requests testing unauthorized org join / privilege binding even if a frontend page route returns 500.\n\
                 2. Test identity normalization and duplicate-account boundaries (e.g. email case-sensitivity `User@` vs `user@`, whitespace, password-reset token reuse/account binding, and weak/empty JWT signing secrets)."
            .into(),
    };
    assert!(is_unmodified_legacy_builtin_playbook(&legacy_03b));
    std::fs::write(
        evo.playbooks_dir().join("03b-auth-state-machine.json"),
        serde_json::to_vec_pretty(&legacy_03b).unwrap(),
    )
    .unwrap();

    let mut custom_04 = builtins
        .iter()
        .find(|p| p.id == "04-client-crypto-bundle")
        .unwrap()
        .clone();
    custom_04
        .content
        .push_str("\n3. Operator custom note: check custom SM4 gateway header.");
    std::fs::write(
        evo.playbooks_dir().join("04-client-crypto-bundle.json"),
        serde_json::to_vec_pretty(&custom_04).unwrap(),
    )
    .unwrap();

    let snap_upgraded = evo.ensure_seeded().unwrap();
    let upgraded_03b = snap_upgraded
        .playbooks
        .iter()
        .find(|p| p.id == "03b-auth-state-machine")
        .unwrap();
    assert!(!is_unmodified_legacy_builtin_playbook(upgraded_03b));
    assert!(
        upgraded_03b.content.contains("empty `\"\"`")
            || upgraded_03b.content.contains("degraded/empty"),
        "03b playbook must hot-upgrade to v4.2.2 content: {}",
        upgraded_03b.content
    );
    let preserved_04 = snap_upgraded
        .playbooks
        .iter()
        .find(|p| p.id == "04-client-crypto-bundle")
        .unwrap();
    assert!(
        preserved_04.content.contains("Operator custom note"),
        "Operator-customized playbook must never be overwritten"
    );
    assert_eq!(
        snap_upgraded.manifest.playbooks_digest,
        compute_playbooks_digest(&snap_upgraded.playbooks),
        "manifest.json playbooks_digest must refresh atomically after hot-upgrade"
    );
    evo.verify_audit_chain().unwrap();
}

#[test]
fn v422_active_clock_interval_union_and_anomaly_lead_aliases() {
    // Serde snake_case alias compatibility (`P2.1`)
    let parsed: AnomalyLeadKind =
        serde_json::from_str("\"auth_5xx_vs_anon_4xx\"").expect("snake_case alias must parse");
    assert_eq!(parsed, AnomalyLeadKind::Auth5xxVsAnon4xx);

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-clock"));
    store
        .open_case(
            "case-clock",
            "Active clock deduction test",
            vec![TargetSpec::WebOrigin {
                origin: "http://127.0.0.1:18080".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    let mut st = (*store.read_arc().unwrap()).clone();
    st.active_clock = crate::state::RuntimeActiveClock::default();
    st.active_clock.record_suspend(10_000);
    st.active_clock.record_resume(40_000); // 30s pause
    st.active_clock.observe_event_timestamp(40_000);
    st.active_clock.record_cold_boot_gap(100_000, true); // 60s cold-boot offline gap [40_000, 100_000]
    st.active_clock.record_suspend(90_000); // overlaps [40_000, 100_000] + extends to 110_000 (+10s)
    st.active_clock.record_resume(110_000);

    // Union of suspended intervals within [5_000, 120_000]:
    // [10_000, 40_000] (30_000ms) U [40_000, 110_000] (70_000ms) = 100_000ms suspended!
    // Total wall = 115_000ms -> effective active = 15_000ms.
    assert_eq!(st.effective_active_elapsed_ms(5_000, 120_000), 15_000);
}

#[test]
fn v422_static_candidate_grading_and_reversible_nonexistence_with_204_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:3333";
    let store = CaseStore::new(tmp.path().join("case-static-grade"));
    store
        .open_case(
            "case-static-grade",
            "StaticUnconfirmed vs StaticConfirmed & reversible nonexistence",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let mk_disc = |method: &str, path: &str| EndpointObservation {
        method: method.into(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::extract_operation(method, path, None),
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
        observed_at_ms: 1_000,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
    };

    // 1. `StaticUnconfirmed` (`source: "discovered"`) stays out of blocking `unprobed_write_endpoints`
    //    while surfacing in `untested_static_candidates_count`; `StaticConfirmed` enters blocking list!
    store
        .append_latest(
            ActorRole::Worker,
            "w-1",
            Event::EndpointsObserved {
                observations: vec![mk_disc("POST", "/v1/ghost-import")],
                source: "discovered".into(),
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Worker,
            "w-1",
            Event::EndpointsObserved {
                observations: vec![mk_disc("PATCH", "/v1/confirmed-projects/{id}")],
                source: "static_confirmed".into(),
            },
        )
        .unwrap();

    let audit1 = store.read_arc().unwrap().completion_audit();
    assert!(
        !audit1
            .unprobed_write_endpoints
            .iter()
            .any(|s| s.contains("/v1/ghost-import")),
        "StaticUnconfirmed candidate must not block unprobed_write_endpoints: {audit1:?}"
    );
    assert!(
        audit1.untested_static_candidates_count >= 1
            && audit1
                .untested_static_candidates
                .iter()
                .any(|s| s.contains("/v1/ghost-import")),
        "StaticUnconfirmed candidate must remain visible in untested_static_candidates: {audit1:?}"
    );
    assert!(
        audit1
            .unprobed_write_endpoints
            .iter()
            .any(|s| s.contains("/v1/confirmed-projects/{id}")),
        "StaticConfirmed write route must enter blocking unprobed_write_endpoints: {audit1:?}"
    );

    // 2. Reversible route non-existence: calibrate 404 canary (len=19), verify unauth-only 404 is NOT
    //    enough, unauth + auth 404 closes reversibly, 204 No Content is protected, and any non-canary
    //    response immediately reopens!
    store
        .calibrate_origin_baseline(
            ActorRole::Worker,
            "w-1",
            origin,
            404,
            19,
            None,
            Some("404 canary".into()),
        )
        .unwrap();

    store
        .append_latest(
            ActorRole::Worker,
            "w-1",
            Event::EndpointsObserved {
                observations: vec![mk_wire_obs(
                    origin,
                    "PATCH",
                    "/v1/confirmed-projects/11111111-1111-1111-1111-111111111111",
                    "none",
                    404,
                    19,
                    EndpointSignal::Allowed,
                )],
                source: "wire".into(),
            },
        )
        .unwrap();
    assert!(
        !store.read_arc().unwrap().is_method_reversibly_nonexistent(
            origin,
            "/v1/confirmed-projects/{id}",
            "PATCH"
        ),
        "unauth-only 404 must not close route non-existence without an authenticated role check"
    );

    store
        .append_latest(
            ActorRole::Worker,
            "w-1",
            Event::EndpointsObserved {
                observations: vec![mk_wire_obs(
                    origin,
                    "PATCH",
                    "/v1/confirmed-projects/11111111-1111-1111-1111-111111111111",
                    "user_a",
                    404,
                    19,
                    EndpointSignal::Allowed,
                )],
                source: "wire".into(),
            },
        )
        .unwrap();
    assert!(
        store.read_arc().unwrap().is_method_reversibly_nonexistent(
            origin,
            "/v1/confirmed-projects/{id}",
            "PATCH"
        ),
        "matching anon + auth 404 canary on real method must reversibly close non-existence"
    );

    // Non-canary 204 No Content immediately reopens!
    store
        .append_latest(
            ActorRole::Worker,
            "w-1",
            Event::EndpointsObserved {
                observations: vec![mk_wire_obs(
                    origin,
                    "PATCH",
                    "/v1/confirmed-projects/22222222-2222-2222-2222-222222222222",
                    "admin",
                    204,
                    0,
                    EndpointSignal::Allowed,
                )],
                source: "wire".into(),
            },
        )
        .unwrap();
    assert!(
        !store.read_arc().unwrap().is_method_reversibly_nonexistent(
            origin,
            "/v1/confirmed-projects/{id}",
            "PATCH"
        ),
        "204 No Content BusinessSuccess must immediately reopen reversible non-existence"
    );
}
