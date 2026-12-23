use super::{IdleMockProvider, sample_finding, sample_http_spec};
use crate::context::{StickyBranchState, strategist_cognitive_signature};
use crate::engine::{MissionConfig, MissionEngine};
use crate::graph::{
    ArchitectMilestone, CuratorWatermark, GraphCursors, LEAD_AUTO_WAKEUP_COOLDOWN,
    LeadWakeupDecision, StrategistDecision, TopologyInflight, VerifierTarget,
    collect_recon_fanout_triggers, detect_active_architect_milestone,
    evaluate_e0_origin_baseline_seed, evaluate_e1_lead_checkpoint_wakeup,
    evaluate_e2_worker_intent_claim, evaluate_e3_pending_verification,
    evaluate_e4_urgent_micro_curator, evaluate_e5_strategist_schedule,
    evaluate_e6_drain_auto_curator, is_session_mutating_intent, load_graph_cursors,
    load_or_init_graph_cursors, save_curator_watermark,
};
use crate::mcp::McpRegistry;
use crate::stall_guard::PARK_MARKER;
use crate::trace::{parse_trace_json_line_lossless, read_merged_case_trace_lines};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseOperationalState, CaseState, CaseStore, ChatMessage, ChatRole,
    FindingClass, FindingInstance, FindingStatus, Gap, GapStatus, InstanceVerificationStatus,
    Intent, IntentKind, IntentStatus, Primitive, SeverityCandidate, TargetSpec,
    VerificationOutcome, VerificationReceipt,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn slice3_graph_cursors_migration_e0_to_e6_and_reactor_dispatch_trace() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = r#"{"secret":"SLICE3_VERIFIED_OK"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-slice3");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-slice3",
            "Verify Slice 3 GraphReactor + E0..E6 + GraphCursors",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let art = store
        .store_artifact(ActorRole::Worker, "w1", "application/json", "ev", b"{}")
        .unwrap();

    let logs_dir = store.logs_dir();
    save_curator_watermark(
        &logs_dir,
        &CuratorWatermark {
            last_curated_finding_rev: 7,
            runs_done: 2,
        },
    );
    let init_st = store.read_arc().unwrap();
    assert!(evaluate_e0_origin_baseline_seed(&init_st));
    let migrated = load_or_init_graph_cursors(&logs_dir, &init_st, 0);
    assert_eq!(migrated.last_curated_finding_rev, 7);
    assert_eq!(migrated.curator_runs_done, 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(logs_dir.join("graph_cursors.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = std::fs::remove_file(logs_dir.join("graph_cursors.json"));
    let mut pre = sample_finding(
        "f-preexisting-fixture",
        &format!("{origin}/preexisting"),
        "NEVER_MATCHES",
        0,
    );
    pre.class = FindingClass::CloudInfraMisconfig;
    pre.severity_candidate = SeverityCandidate::Low;
    pre.artifact_hashes = [art.hash.clone()].into();
    pre.proposed_by = "fixture".into();
    store
        .propose_finding(ActorRole::Worker, "fixture", pre)
        .unwrap();

    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let mut cfg = MissionConfig::with_single_provider(Arc::new(IdleMockProvider), "mock");
    cfg.enable_strategist = false;
    cfg.ablation.auto_curator = false;

    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();

    let mut live = sample_finding(
        "f-live-slice3",
        &format!("{origin}/api/secret"),
        "SLICE3_VERIFIED_OK",
        0,
    );
    live.artifact_hashes = [art.hash.clone()].into();
    live.proposed_by = "worker-live".into();
    live.instances = vec![FindingInstance {
        id: "inst-1".into(),
        location: format!("GET {origin}/api/secret2"),
        symptom: "sibling route".into(),
        artifact_hashes: [art.hash.clone()].into(),
        verification: Some(sample_http_spec(
            &format!("{origin}/api/secret2"),
            "SLICE3_VERIFIED_OK",
        )),
        status: InstanceVerificationStatus::Unverified,
        severity_candidate: None,
        proposed_by: "worker-live".into(),
        proposed_at_revision: 0,
        proposed_at_ms: 0,
        verifications: Vec::new(),
    }];
    store
        .propose_finding(ActorRole::Worker, "worker-live", live)
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let st = store.read_arc().unwrap();
            let f = &st.findings["f-live-slice3"];
            if f.status == FindingStatus::Verified
                && f.instances[0].status == InstanceVerificationStatus::Verified
                && st.intents["int-seed-1"].status == IntentStatus::Completed
                && !st.findings["f-preexisting-fixture"]
                    .verifications
                    .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect(
        "GraphReactor E2 + E3 must complete worker seed intent and verify finding + child instance",
    );

    // `v4.6.8`: Crash-orphaned `ver=0` Candidate findings are automatically recovered on startup.
    assert!(
        !store.read_arc().unwrap().findings["f-preexisting-fixture"]
            .verifications
            .is_empty()
    );

    handle.stop_and_wait(Duration::from_secs(2)).await;
    assert!(!handle.is_any_actor_busy());

    let persisted = load_graph_cursors(&logs_dir).expect("graph_cursors.json persisted");
    assert_eq!(persisted.last_curated_finding_rev, 7);
    assert!(
        persisted
            .dispatched_verifier_specs
            .contains_key("f-live-slice3")
    );
    assert!(
        persisted
            .dispatched_verifier_specs
            .contains_key("f-live-slice3#inst-1")
    );

    let trace_lines = read_merged_case_trace_lines(&case_dir);
    let dispatches: Vec<serde_json::Value> = trace_lines
        .iter()
        .flat_map(|l| parse_trace_json_line_lossless(l))
        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("graph_dispatch"))
        .collect();
    assert!(dispatches.iter().any(|d| d["edge"] == "E2"));
    assert!(
        dispatches
            .iter()
            .any(|d| d["edge"] == "E3" && d["node"] == "verifier:f-live-slice3")
    );
    assert!(
        dispatches
            .iter()
            .any(|d| d["edge"] == "E3" && d["node"] == "verifier:f-live-slice3#inst-1")
    );

    srv.abort();
}

#[test]
fn issue_101_slice4_pure_trigger_predicates_matrix_e0_to_e6() {
    // --- E0: new WebOrigin needing baseline seed vs already seeded ---
    let mut st_e0 = CaseState::default();
    st_e0.targets.insert(
        "web:https://alpha.example.com".into(),
        TargetSpec::WebOrigin {
            origin: "https://alpha.example.com".into(),
            notes: None,
        },
    );
    assert!(
        evaluate_e0_origin_baseline_seed(&st_e0),
        "uncovered WebOrigin must fire E0"
    );
    st_e0.intents.insert(
        "int-seed-alpha".into(),
        Intent {
            id: "int-seed-alpha".into(),
            title: "Baseline recon".into(),
            description: "Baseline recon".into(),
            target: Some("https://alpha.example.com".into()),
            kind: IntentKind::Explore,
            status: IntentStatus::Open,
            priority: 60,
            ..Intent::default()
        },
    );
    assert!(
        !evaluate_e0_origin_baseline_seed(&st_e0),
        "already-seeded WebOrigin must not re-fire E0"
    );
    st_e0.operational_state = CaseOperationalState::Stopped;
    st_e0.targets.insert(
        "web:https://beta.example.com".into(),
        TargetSpec::WebOrigin {
            origin: "https://beta.example.com".into(),
            notes: None,
        },
    );
    assert!(!evaluate_e0_origin_baseline_seed(&st_e0));

    // --- E1: breakthrough & blocked delta wakeups, < 2 ceiling, and StallGuard suppression ---
    let mut st_e1 = CaseState::default();
    let inflight_idle = TopologyInflight::default();
    let mut cur_e1 = GraphCursors::default();

    // Breakthrough delta (`primitives` + `findings`): cooldown wait vs Fire
    st_e1.primitives.insert(
        "prim-1".into(),
        Primitive {
            id: "prim-1".into(),
            kind: "auth_session".into(),
            target: "https://alpha.example.com".into(),
            summary: "minted token".into(),
            verified: true,
            ..Primitive::default()
        },
    );
    assert!(matches!(
        evaluate_e1_lead_checkpoint_wakeup(
            &st_e1,
            true,
            true,
            &inflight_idle,
            &cur_e1,
            Duration::from_millis(200),
        ),
        Some(LeadWakeupDecision::WaitCooldown(_))
    ));
    match evaluate_e1_lead_checkpoint_wakeup(
        &st_e1,
        true,
        true,
        &inflight_idle,
        &cur_e1,
        LEAD_AUTO_WAKEUP_COOLDOWN + Duration::from_millis(10),
    ) {
        Some(LeadWakeupDecision::Fire {
            prompt,
            next_blocked_sig,
            next_breakthrough_sig,
        }) => {
            assert!(prompt.contains("NEW CAPABILITY OR FINDING"));
            cur_e1.lead_blocked_sig = next_blocked_sig;
            cur_e1.lead_breakthrough_sig = next_breakthrough_sig;
            cur_e1.lead_auto_wakeups_this_cycle = 1;
        }
        other => panic!("expected E1 breakthrough Fire, got {other:?}"),
    }

    // Blocked delta: normal prerequisite wall fires (wakeup #2, still < 2 before firing)
    st_e1.intents.insert(
        "int-sso-wall".into(),
        Intent {
            id: "int-sso-wall".into(),
            title: "Admin API".into(),
            description: "Requires SSO".into(),
            status: IntentStatus::Parked,
            outcome_summary: Some("Blocked on 401 SSO prerequisite".into()),
            ..Intent::default()
        },
    );
    match evaluate_e1_lead_checkpoint_wakeup(
        &st_e1,
        true,
        true,
        &inflight_idle,
        &cur_e1,
        LEAD_AUTO_WAKEUP_COOLDOWN,
    ) {
        Some(LeadWakeupDecision::Fire {
            prompt,
            next_blocked_sig,
            ..
        }) => {
            assert!(prompt.contains("FRONTIER BLOCKED ON PREREQUISITES"));
            cur_e1.lead_blocked_sig = next_blocked_sig;
        }
        other => panic!("expected E1 blocked Fire, got {other:?}"),
    }

    // Suppression when StallGuard parked an intent (`parked_by_guard == true`)
    st_e1.intents.insert(
        "int-guard-parked".into(),
        Intent {
            id: "int-guard-parked".into(),
            title: "No-yield loop".into(),
            description: "Repeated probes".into(),
            status: IntentStatus::Parked,
            parked_by_guard: true,
            outcome_summary: Some(format!("{PARK_MARKER} parked after 3 zero-yield attempts")),
            ..Intent::default()
        },
    );
    assert!(
        evaluate_e1_lead_checkpoint_wakeup(
            &st_e1,
            true,
            true,
            &inflight_idle,
            &cur_e1,
            LEAD_AUTO_WAKEUP_COOLDOWN,
        )
        .is_none(),
        "StallGuard-parked frontier must suppress E1 blocked wakeup"
    );

    // `< 2` `lead_auto_wakeups_this_cycle` ceiling suppresses even a fresh breakthrough
    cur_e1.lead_auto_wakeups_this_cycle = 2;
    st_e1.findings.insert(
        "f-e1-extra".into(),
        sample_finding("f-e1-extra", "https://alpha.example.com/leak", "OK", 3),
    );
    assert!(
        evaluate_e1_lead_checkpoint_wakeup(
            &st_e1,
            true,
            true,
            &inflight_idle,
            &cur_e1,
            LEAD_AUTO_WAKEUP_COOLDOWN,
        )
        .is_none(),
        "lead_auto_wakeups_this_cycle >= 2 ceiling must suppress E1"
    );

    // --- E2: StickyBranchState continuation preference vs focus_targets primary focus override ---
    let mut st_e2 = CaseState {
        revision: 12,
        ..CaseState::default()
    };
    st_e2.intents.insert(
        "int-high".into(),
        Intent {
            id: "int-high".into(),
            title: "High priority unrelated".into(),
            description: "Unrelated origin".into(),
            target: Some("https://other.example.com".into()),
            kind: IntentKind::DeepDive,
            status: IntentStatus::Open,
            priority: 160,
            ..Intent::default()
        },
    );
    st_e2.intents.insert(
        "int-sticky-child".into(),
        Intent {
            id: "int-sticky-child".into(),
            title: "Sticky chain continuation".into(),
            description: "Downstream chain".into(),
            target: Some("https://sticky.example.com".into()),
            kind: IntentKind::Chain,
            status: IntentStatus::Open,
            priority: 120,
            parent_intent_id: Some("int-sticky-root".into()),
            ..Intent::default()
        },
    );
    let sticky_prev = StickyBranchState {
        intent_id: "int-sticky-root".into(),
        intent_title: "Root".into(),
        target: Some("https://sticky.example.com".into()),
        primitive_ids: BTreeSet::new(),
        takeaway: "found token".into(),
        recent_calls: Vec::new(),
    };
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_e2, "w1", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-high"
    );
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_e2, "w1", Some(&sticky_prev), true, 1_000)
            .unwrap()
            .0
            .id,
        "int-sticky-child",
        "StickyBranchState continuation must beat higher-priority non-continuation when focus_targets is empty"
    );

    // `focus_targets` primary focus overrides out-of-focus sticky continuation
    st_e2.focus_targets = vec!["https://focus.example.com".into()];
    st_e2.intents.insert(
        "int-primary-focus".into(),
        Intent {
            id: "int-primary-focus".into(),
            title: "Operator primary focus".into(),
            description: "Focus target".into(),
            target: Some("https://focus.example.com".into()),
            kind: IntentKind::Explore,
            status: IntentStatus::Open,
            priority: 60,
            ..Intent::default()
        },
    );
    let sticky_targetless = StickyBranchState {
        target: None,
        ..sticky_prev.clone()
    };
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_e2, "w1", Some(&sticky_prev), true, 1_000)
            .unwrap()
            .0
            .id,
        "int-primary-focus"
    );
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_e2, "w1", Some(&sticky_targetless), true, 1_000)
            .unwrap()
            .0
            .id,
        "int-primary-focus",
        "focus_targets primary focus must override non-focus sticky continuation"
    );

    // --- E3: pre-mission ignored -> curated hash change -> active_verifiers dedup -> child fid#iid ---
    let mut st_e3 = CaseState {
        revision: 5,
        ..CaseState::default()
    };
    let f_pre = sample_finding(
        "f-pre",
        "https://alpha.example.com/api",
        "OLD_HASH_NEEDLE",
        2,
    );
    let old_hash = f_pre.verification.canonical_hash();
    st_e3.findings.insert("f-pre".into(), f_pre);
    let mut cur_e3 = GraphCursors {
        mission_started_rev: 5,
        ..GraphCursors::default()
    };
    // `v4.6.8`: Unverified `ver=0` Candidate is recovered even when `proposed_at_revision <= mission_started_rev`;
    // once seeded into `dispatched_verifier_specs`, duplicate dispatch is suppressed until spec hash changes.
    assert_eq!(
        evaluate_e3_pending_verification(&st_e3, true, &inflight_idle, &cur_e3),
        vec![VerifierTarget {
            key: "f-pre".into(),
            spec_hash: old_hash.clone(),
        }]
    );
    cur_e3
        .dispatched_verifier_specs
        .insert("f-pre".into(), old_hash);
    assert!(evaluate_e3_pending_verification(&st_e3, true, &inflight_idle, &cur_e3).is_empty());

    // Curated spec hash change triggers VerifierTarget
    st_e3.revision = 6;
    let f_mut = st_e3.findings.get_mut("f-pre").unwrap();
    f_mut.verification = sample_http_spec("https://alpha.example.com/api", "CURATED_NEW_NEEDLE");
    let new_hash = f_mut.verification.canonical_hash();
    assert_eq!(
        evaluate_e3_pending_verification(&st_e3, true, &inflight_idle, &cur_e3),
        vec![VerifierTarget {
            key: "f-pre".into(),
            spec_hash: new_hash.clone(),
        }]
    );

    // In-flight deduplication (`active_verifiers`) suppresses duplicate E3 dispatch
    let mut inflight_ver = TopologyInflight::default();
    inflight_ver.active_verifiers.insert("f-pre".into());
    assert!(evaluate_e3_pending_verification(&st_e3, true, &inflight_ver, &cur_e3).is_empty());
    cur_e3
        .dispatched_verifier_specs
        .insert("f-pre".into(), new_hash);

    // Child `FindingInstance` `fid#iid` pending verification + in-flight deduplication
    let child_spec = sample_http_spec("https://alpha.example.com/api/v2", "CHILD_NEEDLE");
    let child_hash = child_spec.canonical_hash();
    st_e3
        .findings
        .get_mut("f-pre")
        .unwrap()
        .instances
        .push(FindingInstance {
            id: "inst-2".into(),
            location: "GET https://alpha.example.com/api/v2".into(),
            symptom: "v2 route".into(),
            artifact_hashes: BTreeSet::new(),
            verification: Some(child_spec),
            status: InstanceVerificationStatus::Unverified,
            severity_candidate: None,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 7,
            proposed_at_ms: 0,
            verifications: Vec::new(),
        });
    assert_eq!(
        evaluate_e3_pending_verification(&st_e3, true, &inflight_idle, &cur_e3),
        vec![VerifierTarget {
            key: "f-pre#inst-2".into(),
            spec_hash: child_hash,
        }]
    );
    inflight_ver.active_verifiers.insert("f-pre#inst-2".into());
    assert!(evaluate_e3_pending_verification(&st_e3, true, &inflight_ver, &cur_e3).is_empty());

    // --- E4: NeedsRepair < 2 repair cap + same-origin >= 3 unmerged Candidate flood trigger ---
    let mut st_e4 = CaseState::default();
    let mut cur_e4 = GraphCursors::default();
    let mut f_rep = sample_finding("f-rep", "https://rep.example.com/leak", "BAD", 1);
    let mk_repair_receipt = |idx: usize| VerificationReceipt {
        id: format!("vr-{idx}"),
        finding_id: "f-rep".into(),
        verifier_id: "ver-1".into(),
        verifier_model: None,
        verification_hash: None,
        outcome: VerificationOutcome::NeedsRepair,
        summary: "stale needle".into(),
        repair_hint: Some("use LIVE_TOKEN".into()),
        assurance_level: None,
        artifact_hashes: BTreeSet::new(),
        verified_at_ms: idx as u64,
        max_severity: None,
        claim_hash: None,
        expired: false,
    };
    f_rep.verifications.push(mk_repair_receipt(1));
    st_e4.findings.insert("f-rep".into(), f_rep);

    let plan1 = evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).unwrap();
    assert_eq!(plan1.target_ids, BTreeSet::from(["f-rep".to_string()]));
    assert_eq!(plan1.repair_triggers, vec![("f-rep".into(), 1)]);
    cur_e4.auto_repair_counts.insert("f-rep".into(), 1);
    cur_e4.last_repaired_ver_counts.insert("f-rep".into(), 1);
    assert!(evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).is_none());

    // 2nd NeedsRepair receipt (< 2 repairs so far -> fires #2)
    st_e4
        .findings
        .get_mut("f-rep")
        .unwrap()
        .verifications
        .push(mk_repair_receipt(2));
    let plan2 = evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).unwrap();
    assert_eq!(plan2.repair_triggers, vec![("f-rep".into(), 2)]);
    cur_e4.auto_repair_counts.insert("f-rep".into(), 2);
    cur_e4.last_repaired_ver_counts.insert("f-rep".into(), 2);

    // 3rd NeedsRepair receipt hits MAX_AUTO_REPAIRS_PER_FINDING (2) cap -> suppressed!
    st_e4
        .findings
        .get_mut("f-rep")
        .unwrap()
        .verifications
        .push(mk_repair_receipt(3));
    assert!(
        evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).is_none(),
        "NeedsRepair >= 2 cap must suppress further E4 repairs"
    );

    // v4.2.2 P3.1: Same-origin >= 3 unmerged Candidate flood does NOT hijack runtime `E4`
    // (which runs exclusively Single-Finding Spec-Repair on `NeedsRepair`); full consolidation
    // defers cleanly to quiescent `E6` (including reserved slot 6 before `E8`).
    st_e4.findings.insert(
        "f-flood-1".into(),
        sample_finding("f-flood-1", "https://flood.example.com/a", "A", 4),
    );
    st_e4.findings.insert(
        "f-flood-2".into(),
        sample_finding("f-flood-2", "https://flood.example.com/b", "B", 5),
    );
    assert!(evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).is_none());
    st_e4.findings.insert(
        "f-flood-3".into(),
        sample_finding("f-flood-3", "https://flood.example.com/c", "C", 6),
    );
    assert!(
        evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).is_none(),
        "v4.2.2 P3.1: runtime E4 must NOT fire full Curator on >= 3 same-origin candidates"
    );
    assert_eq!(
        evaluate_e6_drain_auto_curator(&st_e4, true, &inflight_idle, &cur_e4),
        Some(6),
        "quiescent E6 must trigger consolidation once queue is idle"
    );

    // --- E5: IdleAdvanceRev vs WaitCooldown vs FireNow (starvation / op directive) + backpressure ---
    let mut st_e5 = CaseState {
        revision: 10,
        ..CaseState::default()
    };
    st_e5.policy.max_concurrent_workers = 2;
    let cur_e5 = GraphCursors {
        strategist_last_rev: 8,
        strategist_cog_sig: strategist_cognitive_signature(&st_e5),
        strategist_recon_len: 120,
        ..GraphCursors::default()
    };
    // 1) Telemetry-only revision advance (`cog_sig` & `recon_len` unchanged) -> IdleAdvanceRev
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_e5,
            true,
            true,
            36,
            &inflight_idle,
            &cur_e5,
            120,
            Duration::from_secs(60),
            1_000,
        ),
        Some(StrategistDecision::IdleAdvanceRev(10))
    );

    // 2) Frontier starvation (`ready_count == 0` with Open Gap): WaitCooldown (< 8s) vs FireNow (>= 8s)
    st_e5.gaps.insert(
        "gap-auth".into(),
        Gap {
            id: "gap-auth".into(),
            target: "https://alpha.example.com".into(),
            target_invariant_id: None,
            description: "Need session token".into(),
            required_capability: "auth_session".into(),
            status: GapStatus::Open,
            bridged_by_primitive_ids: BTreeSet::new(),
            updated_at_revision: 10,
        },
    );
    assert!(matches!(
        evaluate_e5_strategist_schedule(
            &st_e5,
            true,
            true,
            36,
            &inflight_idle,
            &cur_e5,
            120,
            Duration::from_secs(2),
            1_000,
        ),
        Some(StrategistDecision::WaitCooldown(_))
    ));
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_e5,
            true,
            true,
            36,
            &inflight_idle,
            &cur_e5,
            120,
            Duration::from_secs(9),
            1_000,
        ),
        Some(StrategistDecision::FireNow)
    );

    // 3) Backpressure suppression when `open_ready >= 2 * worker_cap` (4 >= 2 * 2) -> IdleAdvanceRev
    for idx in 1..=4 {
        let id = format!("int-bp-{idx}");
        st_e5.intents.insert(
            id.clone(),
            Intent {
                id,
                title: "Ready work".into(),
                description: "Explore".into(),
                kind: IntentKind::Explore,
                status: IntentStatus::Open,
                priority: 50,
                ..Intent::default()
            },
        );
    }
    st_e5.revision = 50;
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_e5,
            true,
            true,
            10,
            &inflight_idle,
            &cur_e5,
            200,
            Duration::from_secs(60),
            1_000,
        ),
        Some(StrategistDecision::IdleAdvanceRev(50)),
        "open_ready >= 2 * worker_cap must suppress Strategist wakeup via IdleAdvanceRev"
    );

    // 4) New operator directive overrides backpressure AND fires immediately (`FireNow`)
    st_e5.chat_messages.push(ChatMessage {
        id: "msg-op-1".into(),
        role: ChatRole::Operator,
        content: "Pivot to GraphQL introspection".into(),
        steering: false,
        timestamp_ms: 2_000,
        artifact_hashes: BTreeSet::new(),
    });
    st_e5.revision = 51;
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_e5,
            true,
            true,
            10,
            &inflight_idle,
            &cur_e5,
            200,
            Duration::from_secs(2),
            2_000,
        ),
        Some(StrategistDecision::FireNow)
    );

    // --- E6: blocked while any actor is busy, fires cleanly once all_idle() ---
    let mut st_e6 = CaseState {
        revision: 20,
        ..CaseState::default()
    };
    st_e6.findings.insert(
        "f-e6-1".into(),
        sample_finding("f-e6-1", "https://e6.example.com/1", "A", 14),
    );
    st_e6.findings.insert(
        "f-e6-2".into(),
        sample_finding("f-e6-2", "https://e6.example.com/2", "B", 18),
    );
    let cur_e6 = GraphCursors {
        last_curated_finding_rev: 10,
        curator_runs_done: 0,
        ..GraphCursors::default()
    };

    for busy_case in [
        TopologyInflight {
            busy_workers: BTreeSet::from(["worker-1".to_string()]),
            ..TopologyInflight::default()
        },
        TopologyInflight {
            active_verifiers: BTreeSet::from(["f-e6-1".to_string()]),
            ..TopologyInflight::default()
        },
        TopologyInflight {
            lead_busy: true,
            ..TopologyInflight::default()
        },
        TopologyInflight {
            strategist_busy: true,
            ..TopologyInflight::default()
        },
        TopologyInflight {
            curator_busy: true,
            ..TopologyInflight::default()
        },
    ] {
        assert!(!busy_case.all_idle());
        assert!(
            evaluate_e6_drain_auto_curator(&st_e6, true, &busy_case, &cur_e6).is_none(),
            "E6 must remain blocked while any actor is busy: {busy_case:?}"
        );
    }
    assert!(inflight_idle.all_idle());
    assert_eq!(
        evaluate_e6_drain_auto_curator(&st_e6, true, &inflight_idle, &cur_e6),
        Some(18)
    );
}

#[tokio::test]
async fn wave4_e5_recon_fanout_non_completed_verdict_and_phase1_explore_unlocks() {
    use holmes_kernel::{
        EndpointCoverageNode, EndpointMethodCoverage, OpaqueBlockerKind, SettlementVerdict,
        TacticalPhase,
    };

    let idle = TopologyInflight::default();

    // 1. `int-seed-recon-1` settling via `Parked` + `GateBlocked` verdict (non-`Completed` status!)
    //    must trigger `collect_recon_fanout_triggers` AND wake `E5:recon_fanout`.
    let mut st_non_completed = CaseState {
        revision: 4,
        ..CaseState::default()
    };
    st_non_completed.intents.insert(
        "int-seed-recon-1".into(),
        Intent {
            id: "int-seed-recon-1".into(),
            title: "Rapid surface recon".into(),
            description: "Phase-1 seed".into(),
            kind: IntentKind::Explore,
            tactical_phase: TacticalPhase::Phase1ReconAndKeyUnlock,
            status: IntentStatus::Parked,
            settlement_verdict: Some(SettlementVerdict::GateBlocked {
                blocker_capability: Some("auth_session".into()),
                reason: "401 login gate".into(),
            }),
            ..Intent::default()
        },
    );
    let cur0 = GraphCursors::default();
    let (settled_ids_a, should_sched_a) = collect_recon_fanout_triggers(&st_non_completed, &cur0);
    assert_eq!(settled_ids_a, vec!["int-seed-recon-1".to_string()]);
    assert!(should_sched_a);
    assert_eq!(
        detect_active_architect_milestone(&st_non_completed, &cur0, 1_000),
        Some(ArchitectMilestone::ReconFanout)
    );
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_non_completed,
            true,
            true,
            36,
            &idle,
            &cur0,
            0,
            Duration::from_millis(50),
            1_000,
        ),
        Some(StrategistDecision::FireNow)
    );

    // 2. Non-`int-seed-recon-*` Phase-1 `Explore` intent settling via `Exhausted` + `Opaque` verdict
    //    also triggers `ReconFanout`.
    let mut st_custom_p1 = CaseState {
        revision: 6,
        ..CaseState::default()
    };
    st_custom_p1.intents.insert(
        "int-custom-phase1-recon".into(),
        Intent {
            id: "int-custom-phase1-recon".into(),
            title: "Custom Phase-1 surface probe".into(),
            description: "Operator Phase-1 explore".into(),
            kind: IntentKind::Explore,
            tactical_phase: TacticalPhase::Phase1ReconAndKeyUnlock,
            status: IntentStatus::Exhausted,
            settlement_verdict: Some(SettlementVerdict::Opaque {
                blocker: OpaqueBlockerKind::EncryptedPayload,
                raw_hashes: BTreeSet::new(),
                pivot_plan: "Inspect bundle signer".into(),
            }),
            ..Intent::default()
        },
    );
    let (settled_ids_b, should_sched_b) = collect_recon_fanout_triggers(&st_custom_p1, &cur0);
    assert_eq!(settled_ids_b, vec!["int-custom-phase1-recon".to_string()]);
    assert!(should_sched_b);
    assert_eq!(
        detect_active_architect_milestone(&st_custom_p1, &cur0, 1_000),
        Some(ArchitectMilestone::ReconFanout)
    );

    // 3. Fallback: `!first_recon_fanout_done` and `endpoints.len() >= 4` with zero active/open
    //    `int-seed-recon-*` intents remaining also schedules `ReconFanout`.
    let mut st_fallback = CaseState {
        revision: 8,
        ..CaseState::default()
    };
    for idx in 1..=4 {
        let key = format!("https://api.acme.test/v1/r{idx}");
        let mut methods = BTreeMap::new();
        methods.insert("GET".into(), EndpointMethodCoverage::default());
        st_fallback.endpoints.insert(
            key.clone(),
            EndpointCoverageNode {
                key,
                origin: "https://api.acme.test".into(),
                origins: Vec::new(),
                path_template: format!("/v1/r{idx}"),
                first_seen_revision: 1,
                last_seen_revision: 1,
                methods,
                provenance: BTreeSet::from(["discovered".to_string()]),
                intent_ids: BTreeSet::new(),
                discovery_revisions: BTreeSet::new(),
                denied_attempts: 0,
            },
        );
    }
    let (settled_ids_c, should_sched_c) = collect_recon_fanout_triggers(&st_fallback, &cur0);
    assert!(settled_ids_c.is_empty());
    assert!(should_sched_c);
    assert_eq!(
        detect_active_architect_milestone(&st_fallback, &cur0, 1_000),
        Some(ArchitectMilestone::ReconFanout)
    );
}

#[test]
fn wave4_session_mutation_lease_blocks_concurrent_logout_and_defers_same_origin_claims() {
    let origin_a = "https://portal.acme.test";
    let origin_b = "https://cdn.acme.test";

    let mk_intent = |id: &str, target: &str, title: &str, prio: i32, status: IntentStatus| Intent {
        id: id.into(),
        title: title.into(),
        description: format!("Probe {target}"),
        target: Some(target.into()),
        kind: IntentKind::ModuleMap,
        priority: prio,
        status,
        ..Intent::default()
    };

    for mutating_path in [
        "https://portal.acme.test/api/logout",
        "https://portal.acme.test/v1/auth/signout",
        "https://portal.acme.test/api/user/password",
        "https://portal.acme.test/auth/reset-password",
        "https://portal.acme.test/oauth/token/revoke",
        "https://portal.acme.test/api/sessions/revoke",
        "https://portal.acme.test/api/mfa/disable",
        "https://portal.acme.test/account/deactivate",
    ] {
        let probe = mk_intent("int-m", mutating_path, "Mutate", 80, IntentStatus::Open);
        assert!(
            is_session_mutating_intent(&probe),
            "Expected session-mutating detection for {mutating_path}"
        );
    }
    for safe_path in [
        "https://portal.acme.test/api/orders/1001",
        "https://portal.acme.test/api/passwords_policy",
        "https://portal.acme.test/api/revoked_certificates",
    ] {
        let probe = mk_intent("int-s", safe_path, "Read", 80, IntentStatus::Open);
        assert!(
            !is_session_mutating_intent(&probe),
            "Unexpected false positive on {safe_path}"
        );
    }

    // Direction A: `int-orders` is `Claimed` on `origin_a` -> `int-logout` on `origin_a` CANNOT be claimed,
    // while `int-other-origin` on `origin_b` CAN be claimed!
    let mut st = CaseState {
        revision: 10,
        ..CaseState::default()
    };
    st.policy.max_concurrent_workers = 4;
    let mut orders_claimed = mk_intent(
        "int-orders",
        &format!("{origin_a}/api/orders"),
        "Map orders module",
        90,
        IntentStatus::Claimed,
    );
    orders_claimed.claimed_by = Some("worker-1".into());
    orders_claimed.lease_expires_at_ms = Some(60_000);
    st.intents.insert("int-orders".into(), orders_claimed);

    st.intents.insert(
        "int-logout".into(),
        mk_intent(
            "int-logout",
            &format!("{origin_a}/api/logout"),
            "Test session logout invalidation",
            120,
            IntentStatus::Open,
        ),
    );
    assert!(
        evaluate_e2_worker_intent_claim(&st, "worker-2", None, true, 1_000).is_none(),
        "Session-mutating /api/logout must not be claimed while another intent is Claimed on the same origin"
    );

    st.intents.insert(
        "int-other-origin".into(),
        mk_intent(
            "int-other-origin",
            &format!("{origin_b}/api/health"),
            "Map sibling CDN origin",
            50,
            IntentStatus::Open,
        ),
    );
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st, "worker-2", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-other-origin",
        "Unrelated origin must remain claimable while SessionMutationLease defers same-origin /api/logout"
    );

    // Once `int-orders` completes (`0` inflight on `origin_a`), `int-logout` claims the exclusive lease!
    st.intents.get_mut("int-orders").unwrap().status = IntentStatus::Completed;
    st.intents.remove("int-other-origin");
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st, "worker-2", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-logout"
    );

    // Direction B: While `int-logout` is `Claimed` on `origin_a`, defer claiming other authenticated
    // intents (`int-profile`) on `origin_a` until `int-logout` finishes!
    {
        let logout = st.intents.get_mut("int-logout").unwrap();
        logout.status = IntentStatus::Claimed;
        logout.claimed_by = Some("worker-2".into());
        logout.lease_expires_at_ms = Some(60_000);
    }
    st.intents.insert(
        "int-profile".into(),
        mk_intent(
            "int-profile",
            &format!("{origin_a}/api/profile"),
            "Map user profile endpoints",
            110,
            IntentStatus::Open,
        ),
    );
    assert!(
        evaluate_e2_worker_intent_claim(&st, "worker-3", None, true, 1_000).is_none(),
        "Other intents on origin_a must defer while session-mutating /api/logout holds the origin lease"
    );

    st.intents.get_mut("int-logout").unwrap().status = IntentStatus::Completed;
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st, "worker-3", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-profile"
    );
}

#[tokio::test]
async fn stage2_e3_verifier_retries_once_on_transient_inconclusive_and_e4_escalates_exhausted() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Live GraphReactor E3 retry test: 1st connection drops prematurely (`Inconclusive`),
    //    2nd connection after 250ms backoff returns `200 OK` with expected needle (`Candidate -> Verified`).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let call_no = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                if call_no == 1 {
                    // Drop TCP socket abruptly with 0 bytes so replay is `VerificationOutcome::Inconclusive`!
                    drop(sock);
                    return;
                }
                let body = r#"{"secret":"STAGE2_RETRY_VERIFIED_OK"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-stage2-e3-retry");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-stage2-e3-retry",
            "Verify Stage 2 E3 automatic backoff retry after 1st Inconclusive receipt",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET /api/secret",
            serde_json::to_vec(&serde_json::json!({
                "request": { "method": "GET", "url": format!("{origin}/api/secret") },
                "response": { "status": 200, "body": "{\"secret\":\"STAGE2_RETRY_VERIFIED_OK\"}" }
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();

    let (tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mock_prov: Arc<dyn crate::provider::LlmProvider> = Arc::new(IdleMockProvider);
    let mut cfg = MissionConfig::with_single_provider(mock_prov, "mock-stage2-e3");
    cfg.mission_mode = Some(holmes_kernel::MissionMode::Solo);
    cfg.enable_swarm = false;
    cfg.enable_strategist = false;
    cfg.auto_verify_findings = true;

    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();

    let mut f_live = sample_finding(
        "f-transient-inc",
        &format!("{origin}/api/secret"),
        "STAGE2_RETRY_VERIFIED_OK",
        0,
    );
    f_live.artifact_hashes.insert(art.hash);
    store
        .propose_finding(ActorRole::Worker, "worker-1", f_live)
        .unwrap();
    let latest_rev = store.read_arc().unwrap().revision;
    let _ = broker
        .events()
        .send(holmes_runtime::RuntimeEvent::CaseUpdated {
            case_id: "case-stage2-e3-retry".into(),
            revision: latest_rev,
        });

    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let st = store.read_arc().unwrap();
            if st
                .findings
                .get("f-transient-inc")
                .is_some_and(|f| f.status == FindingStatus::Verified)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("E3 must automatically retry 1st Inconclusive receipt after backoff and verify on 2nd attempt");

    handle.stop_and_wait(Duration::from_secs(2)).await;
    srv.abort();

    let st_final = store.read_arc().unwrap();
    let f_verified = &st_final.findings["f-transient-inc"];
    assert_eq!(f_verified.status, FindingStatus::Verified);
    assert_eq!(f_verified.verifications.len(), 2);
    assert_eq!(
        f_verified.verifications[0].outcome,
        VerificationOutcome::Inconclusive
    );
    assert_eq!(
        f_verified.verifications[1].outcome,
        VerificationOutcome::Verified
    );
    assert!(hits.load(Ordering::SeqCst) >= 2);

    // 2. Pure trigger matrix: after >= 2 consecutive `Inconclusive` receipts on current `spec_hash`,
    //    `E3` stops retrying and `E4` schedules Urgent Micro-Curator repair!
    let mut st_exh = CaseState::default();
    let mut f_exh = sample_finding(
        "f-inc-exhausted",
        "https://flaky.example.com/api/check",
        "NEEDLE",
        2,
    );
    let sh = f_exh.verification.canonical_hash();
    for idx in 1..=2 {
        f_exh.verifications.push(VerificationReceipt {
            id: format!("vr-inc-{idx}"),
            finding_id: "f-inc-exhausted".into(),
            verifier_id: format!("ver-{idx}"),
            verifier_model: None,
            verification_hash: Some(sh.clone()),
            outcome: VerificationOutcome::Inconclusive,
            summary: "transient timeout".into(),
            repair_hint: None,
            assurance_level: None,
            artifact_hashes: BTreeSet::new(),
            verified_at_ms: idx as u64,
            max_severity: None,
            claim_hash: None,
            expired: false,
        });
    }
    assert!(f_exh.has_exhausted_inconclusive_retries());
    st_exh.findings.insert("f-inc-exhausted".into(), f_exh);

    let cur_exh = GraphCursors::default();
    let inflight_idle = TopologyInflight::default();
    assert!(
        evaluate_e3_pending_verification(&st_exh, true, &inflight_idle, &cur_exh).is_empty(),
        "E3 must stop retrying once 2 consecutive Inconclusive receipts exist on current spec"
    );
    let e4_plan = evaluate_e4_urgent_micro_curator(&st_exh, true, &inflight_idle, &cur_exh)
        .expect("E4 must trigger Micro-Curator when Inconclusive retries are exhausted");
    assert!(e4_plan.target_ids.contains("f-inc-exhausted"));
}
