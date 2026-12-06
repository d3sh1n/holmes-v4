//! Unit and closed-loop integration regression suites for `GraphReactor`, `E0..E6` triggers,
//! and `GraphCursors` (`#101` Slices 3 & 4).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseOperationalState, CaseState, CaseStore, ChatMessage, ChatRole,
    Finding, FindingClass, FindingGranularity, FindingInstance, FindingStatus, Gap, GapStatus,
    InstanceVerificationStatus, Intent, IntentKind, IntentStatus, Primitive, SeverityCandidate,
    TargetSpec, VerificationOutcome, VerificationReceipt, VerificationSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, broadcast};

use super::*;
use crate::context::{StickyBranchState, strategist_cognitive_signature};
use crate::engine::{AblationSwitches, MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::stall_guard::PARK_MARKER;
use crate::trace::{parse_trace_json_line_lossless, read_merged_case_trace_lines};

struct IdleMockProvider;
#[async_trait::async_trait]
impl LlmProvider for IdleMockProvider {
    fn provider_name(&self) -> &str {
        "idle-mock"
    }
    async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
        Ok(LlmResponse {
            text: "done".into(),
            tool_calls: Vec::new(),
            usage: TokenUsage::default(),
            reasoning_exhausted: false,
        })
    }
}

fn sample_http_spec(url: &str, needle: &str) -> VerificationSpec {
    VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: url.into(),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some(needle.into()),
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
}

fn sample_finding(id: &str, target: &str, needle: &str, proposed_rev: u64) -> Finding {
    Finding {
        id: id.into(),
        title: format!("Finding {id}"),
        class: FindingClass::SensitiveDataExposure,
        severity_candidate: SeverityCandidate::High,
        cwe: None,
        target: target.into(),
        summary: "summary".into(),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::new(),
        verification: sample_http_spec(target, needle),
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: proposed_rev,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: Some(SeverityCandidate::High),
    }
}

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

    assert!(
        store.read_arc().unwrap().findings["f-preexisting-fixture"]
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
            kind: IntentKind::Explore,
            status: IntentStatus::Open,
            priority: 85,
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
            priority: 65,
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
    // Both unseeded pre-mission finding AND seeded `dispatched_verifier_specs` are ignored initially
    assert!(evaluate_e3_pending_verification(&st_e3, true, &inflight_idle, &cur_e3).is_empty());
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
        artifact_hashes: BTreeSet::new(),
        verified_at_ms: idx as u64,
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

    // Same-origin >= 3 unmerged Candidate flood trigger + deduplication via last_urgent_origin_sets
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
    let flood_plan =
        evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).unwrap();
    let expected_set = BTreeSet::from([
        "f-flood-1".to_string(),
        "f-flood-2".to_string(),
        "f-flood-3".to_string(),
    ]);
    assert_eq!(flood_plan.target_ids, expected_set);
    assert_eq!(
        flood_plan
            .triggered_origins
            .get("https://flood.example.com"),
        Some(&expected_set)
    );
    cur_e4
        .last_urgent_origin_sets
        .insert("https://flood.example.com".into(), expected_set);
    assert!(
        evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4).is_none(),
        "matching last_urgent_origin_sets must deduplicate E4 origin flood"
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
async fn issue_101_slice4_worker_propose_to_e3_e4_closed_loop_cursor_restart_and_joinset_drain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"secret_token":"SLICE4_LIVE_SECRET_777"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_id = "case-slice4-closed-loop";
    let case_dir = temp.path().join(case_id);
    let store = CaseStore::new(&case_dir);
    let policy = BoundaryPolicy {
        max_concurrent_workers: 1,
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            case_id,
            "Verify Slice 4 Worker -> E3 -> E4 -> E3 closed loop, cursor restart, and JoinSet drain",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    struct ClosedLoopMockProvider {
        origin: String,
        blind_judge_calls: Arc<AtomicUsize>,
        curator_calls: Arc<AtomicUsize>,
        slow_manual_curator: Arc<AtomicBool>,
        slow_curator_entered: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for ClosedLoopMockProvider {
        fn provider_name(&self) -> &str {
            "slice4-closed-loop-mock"
        }

        fn supports_blind_truth_judge(&self) -> bool {
            true
        }

        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            // 1. Tier-2 Prosecutorial Blind Judge (`BLIND_JUDGE_SYSTEM_PROMPT`)
            if req.system.contains("Prosecutorial Blind Judge") {
                self.blind_judge_calls.fetch_add(1, Ordering::SeqCst);
                let user_msg = req
                    .messages
                    .first()
                    .and_then(|m| match m {
                        LlmMessage::User { content } => Some(content.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                let json_reply = if user_msg.contains("\"tier1_passed\": true") {
                    "{\"verdict\":\"verified\",\"reason\":\"SLICE4_LIVE_SECRET_777 confirmed on wire\",\"repair_hint\":null}"
                } else {
                    "{\"verdict\":\"needs_repair\",\"reason\":\"stale expect_body_contains needle\",\"repair_hint\":\"Set expect_body_contains to SLICE4_LIVE_SECRET_777\"}"
                };
                return Ok(LlmResponse {
                    text: json_reply.into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // 2. Curator (`ActorRole::Curator`): E4 Micro-Curator repair OR Step 7 slow manual drain test
            if req.system.contains("ActorRole::Curator") {
                if self.slow_manual_curator.load(Ordering::SeqCst) {
                    self.slow_curator_entered.notify_waiters();
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return Ok(LlmResponse {
                        text: "slow curator finished".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                if req
                    .messages
                    .iter()
                    .any(|m| matches!(m, LlmMessage::ToolResult { .. }))
                {
                    return Ok(LlmResponse {
                        text: "repaired expect_body_contains".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                let call_no = self.curator_calls.fetch_add(1, Ordering::SeqCst) + 1;
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: format!("tc-cur-slice4-{call_no}"),
                        name: "curate_findings".into(),
                        arguments: json!({
                            "patches": [{
                                "finding_id": "f-slice4-reactive",
                                "verification": {
                                    "kind": "http_replay",
                                    "method": "GET",
                                    "url": format!("{}/api/v1/secret", self.origin),
                                    "expect_status": 200,
                                    "expect_body_contains": "SLICE4_LIVE_SECRET_777"
                                }
                            }]
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // 3. Swarm Worker (`Veteran Specialist`): probe -> propose_finding (stale needle) -> done
            if req.system.contains("Veteran Specialist") {
                let mut probe_hash: Option<String> = None;
                let mut proposed = false;
                for m in &req.messages {
                    if let LlmMessage::ToolResult { name, content, .. } = m {
                        if name == "http_request"
                            && let Ok(v) = serde_json::from_str::<serde_json::Value>(content)
                            && let Some(h) = v.get("artifact_hash").and_then(|s| s.as_str())
                        {
                            probe_hash = Some(h.to_string());
                        }
                        if name == "propose_finding" {
                            proposed = true;
                        }
                    }
                }
                if probe_hash.is_none() {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "tc-w-http".into(),
                            name: "http_request".into(),
                            arguments: json!({
                                "method": "GET",
                                "url": format!("{}/api/v1/secret", self.origin),
                                "headers": { "X-Worker-Initial-Probe": "1" },
                                "timeout_secs": 5
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                if !proposed {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "tc-w-propose".into(),
                            name: "propose_finding".into(),
                            arguments: json!({
                                "id": "f-slice4-reactive",
                                "title": "Unauthenticated API secret exposure",
                                "class": "sensitive_data_exposure",
                                "severity_candidate": "high",
                                "target": format!("{}/api/v1/secret", self.origin),
                                "summary": "GET /api/v1/secret leaks live secret_token.",
                                "impact": "Credential compromise.",
                                "artifact_hashes": [probe_hash.unwrap()],
                                "verification": {
                                    "kind": "http_replay",
                                    "method": "GET",
                                    "url": format!("{}/api/v1/secret", self.origin),
                                    "expect_status": 200,
                                    "expect_body_contains": "STALE_WRONG_NEEDLE_000"
                                }
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: "completed baseline probe and filed finding".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // 4. Lead Investigator: invokes `dispatch_curator` when asked by Operator in Step 7
            let already_dispatched = req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::ToolResult { name, .. } if name == "dispatch_curator"
                )
            });
            if !already_dispatched {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-lead-cur".into(),
                        name: "dispatch_curator".into(),
                        arguments: json!({ "focus": "slow manual drain verification" }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            Ok(LlmResponse {
                text: "Curator dispatched.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let blind_judge_calls = Arc::new(AtomicUsize::new(0));
    let curator_calls = Arc::new(AtomicUsize::new(0));
    let slow_manual_curator = Arc::new(AtomicBool::new(false));
    let slow_curator_entered = Arc::new(Notify::new());

    let mock_prov: Arc<dyn LlmProvider> = Arc::new(ClosedLoopMockProvider {
        origin: origin.clone(),
        blind_judge_calls: Arc::clone(&blind_judge_calls),
        curator_calls: Arc::clone(&curator_calls),
        slow_manual_curator: Arc::clone(&slow_manual_curator),
        slow_curator_entered: Arc::clone(&slow_curator_entered),
    });

    let (ev_tx, _) = broadcast::channel(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let mut cfg1 = MissionConfig::with_single_provider(Arc::clone(&mock_prov), "mock-slice4");
    cfg1.enable_swarm = true;
    cfg1.enable_strategist = false;
    cfg1.ablation = AblationSwitches::v4_baseline();

    // Zero manual `run_background_verification` calls — GraphReactor drives E2 -> E3 -> E4 -> E3!
    let handle1 = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg1)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let st = store.read_arc().unwrap();
            let verified = st
                .findings
                .get("f-slice4-reactive")
                .is_some_and(|f| f.status == FindingStatus::Verified && f.verifications.len() == 2);
            let seed_done = st
                .intents
                .get("int-seed-1")
                .is_some_and(|i| i.status == IntentStatus::Completed);
            if verified && seed_done && !handle1.is_any_actor_busy() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Worker propose_finding -> E3 NeedsRepair -> E4 MicroCurator -> E3 Verified closed loop must converge");

    {
        let st = store.read_arc().unwrap();
        let f = &st.findings["f-slice4-reactive"];
        assert_eq!(f.status, FindingStatus::Verified);
        assert_eq!(f.verifications.len(), 2);
        assert_eq!(f.verifications[0].outcome, VerificationOutcome::NeedsRepair);
        assert!(
            f.verifications[0]
                .repair_hint
                .as_deref()
                .is_some_and(|h| h.contains("SLICE4_LIVE_SECRET_777"))
        );
        assert_eq!(f.verifications[1].outcome, VerificationOutcome::Verified);
    }
    assert_eq!(curator_calls.load(Ordering::SeqCst), 1);
    assert_eq!(blind_judge_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        handle1.auto_repair_counts().get("f-slice4-reactive"),
        Some(&1)
    );

    // Step 5: Inspect `trace.jsonl` and assert `graph_dispatch` records exist for E2, E3, and E4!
    let trace_lines = read_merged_case_trace_lines(&case_dir);
    let dispatches: Vec<serde_json::Value> = trace_lines
        .iter()
        .flat_map(|l| parse_trace_json_line_lossless(l))
        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("graph_dispatch"))
        .collect();
    assert!(
        dispatches.iter().any(|d| d["edge"] == "E2"),
        "missing E2 graph_dispatch in {dispatches:?}"
    );
    assert!(
        dispatches
            .iter()
            .filter(|d| d["edge"] == "E3" && d["node"] == "verifier:f-slice4-reactive")
            .count()
            >= 2,
        "expected >= 2 E3 graph_dispatch records for verifier:f-slice4-reactive, got {dispatches:?}"
    );
    assert!(
        dispatches
            .iter()
            .any(|d| d["edge"] == "E4" && d["node"] == "curator-1"),
        "missing E4 graph_dispatch in {dispatches:?}"
    );

    // Step 6: Stop MissionEngine, verify `0600` graph_cursors.json, restart on same RuntimeBroker
    handle1.stop_and_wait(Duration::from_secs(3)).await;
    assert!(!handle1.is_any_actor_busy());

    let cursors_path = store.logs_dir().join("graph_cursors.json");
    assert!(cursors_path.exists(), "graph_cursors.json must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cursors_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "graph_cursors.json must have 0600 permissions");
    }

    let curator_before_restart = curator_calls.load(Ordering::SeqCst);
    let ver_before_restart = store.read_arc().unwrap().findings["f-slice4-reactive"]
        .verifications
        .len();

    let mut cfg2 = MissionConfig::with_single_provider(Arc::clone(&mock_prov), "mock-slice4");
    cfg2.enable_swarm = true;
    cfg2.enable_strategist = false;
    cfg2.ablation = AblationSwitches::v4_baseline();
    let handle2 = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg2)
        .await
        .unwrap();
    assert_eq!(
        handle2.auto_repair_counts().get("f-slice4-reactive"),
        Some(&1),
        "restarted MissionEngine must reload GraphCursors from disk"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(curator_calls.load(Ordering::SeqCst), curator_before_restart);
    assert_eq!(
        store.read_arc().unwrap().findings["f-slice4-reactive"]
            .verifications
            .len(),
        ver_before_restart
    );

    // Step 7: Trigger Lead's `dispatch_curator` (slow mock delay) + immediate `stop_and_wait` drain
    slow_manual_curator.store(true, Ordering::SeqCst);
    let entered_fut = slow_curator_entered.notified();
    handle2.send_chat("Run dispatch_curator now").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), entered_fut)
        .await
        .expect("Lead dispatch_curator must launch CuratorNode into JoinSet");
    assert!(get_curator_status(case_id).running);

    let drain_started = Instant::now();
    handle2.stop_and_wait(Duration::from_secs(3)).await;
    assert!(
        drain_started.elapsed() < Duration::from_secs(2),
        "JoinSet must abort slow Curator immediately instead of waiting out 30s sleep"
    );
    assert!(
        !get_curator_status(case_id).running,
        "Curator status must be cleanly released (!running) after stop_and_wait"
    );
    assert!(!handle2.is_any_actor_busy());

    srv.abort();
}

#[tokio::test]
async fn issue_101_slice6_e7_estate_projection_khop_context_and_cross_case_tool_isolation() {
    use crate::context::{
        ContextCompiler, WorkerCompileParams, compile_estate_neighborhood_prior,
        sync_and_load_program_context_for_test,
    };
    use crate::tools::{ToolContext, ToolExecutor};
    use holmes_kernel::{
        ESTATE_PRIOR_BANNER, EmbeddedEstateGraph, EstateGraphStore, EstateNodeKind,
        EstateNodeRecord, EvolutionSnapshot,
    };

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let api_origin = format!("http://127.0.0.1:{port_a}");

    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = listener_b.local_addr().unwrap().port();
    let admin_origin = format!("http://127.0.0.1:{port_b}");

    let srv_a = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_a.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, body) = if first.contains("/api/v1/exports/debug") {
                    ("200 OK", r#"{"export_secret":"ACME_CASE_A_SECRET_9001"}"#)
                } else {
                    ("404 Not Found", r#"{"error":"not_found"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    let srv_b = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_b.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"error":"mTLS_enforced_on_admin"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let estate: Arc<dyn EstateGraphStore> =
        Arc::new(EmbeddedEstateGraph::open(temp.path().join("platform/estate")).unwrap());

    // Seed an isolated foreign tenant `prog-victim` in the same physical DB to test tenant isolation.
    estate
        .bulk_upsert_raw(
            "prog-victim",
            &[EstateNodeRecord::new(
                "prog-victim",
                EstateNodeKind::FindingRootCause,
                "finding_rc:victim-secret",
                "VICTIM_TENANT_CROWN_JEWEL_999",
                "Foreign tenant secret VICTIM_TENANT_CROWN_JEWEL_999",
                json!({}),
                1_700_000_000_000,
            )],
            &[],
        )
        .unwrap();

    // 1. Run Case A (`prog-acme`) under `MissionEngine` with `EmbeddedEstateGraph` attached.
    let case_a_dir = temp.path().join("case-acme-a");
    let store_a = CaseStore::new(&case_a_dir);
    store_a
        .open_case(
            "case-acme-a",
            "Audit api.acme.test and project Estate Graph via E7",
            vec![TargetSpec::WebOrigin {
                origin: api_origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store_a
        .link_program(
            ActorRole::Operator,
            "operator",
            "prog-acme",
            Some("Acme Unified Program".into()),
            vec![api_origin.clone()],
        )
        .unwrap();

    let (tx_a, _) = broadcast::channel(64);
    let broker_a = RuntimeBroker::new(store_a.clone(), ApprovalHub::new(), tx_a).unwrap();
    broker_a.set_estate_graph(Some(Arc::clone(&estate)));
    broker_a
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            &json!([{
                "id": "user_a",
                "role": "user_a",
                "headers": { "X-Acme-Role": "user_a" }
            }])
            .to_string(),
            true,
        )
        .unwrap();

    struct CaseASlice6Provider {
        api_origin: String,
    }
    #[async_trait::async_trait]
    impl LlmProvider for CaseASlice6Provider {
        fn provider_name(&self) -> &str {
            "mock-slice6-case-a"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            let is_worker = req.system.contains("Veteran Specialist");
            if !is_worker {
                return Ok(LlmResponse {
                    text: "ack".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let already_completed = req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::ToolResult { name, .. } if name == "complete_intent" || name == "propose_finding"
                )
            });
            if already_completed {
                return Ok(LlmResponse {
                    text: "done".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let found_hash = req.messages.iter().rev().find_map(|m| match m {
                LlmMessage::ToolResult { name, content, .. } if name == "http_request" => {
                    serde_json::from_str::<serde_json::Value>(content)
                        .ok()?
                        .get("artifact_hash")?
                        .as_str()
                        .map(ToOwned::to_owned)
                }
                _ => None,
            });
            let debug_url = format!("{}/api/v1/exports/debug", self.api_origin);
            let calls = match found_hash {
                None => vec![
                    ToolCall {
                        id: "tc-a-http".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": debug_url,
                            "auth_profile": "user_a"
                        }),
                    },
                    ToolCall {
                        id: "tc-a-de".into(),
                        name: "record_dead_end".into(),
                        arguments: json!({
                            "fingerprint": "graphql-introspection-blocked",
                            "target": self.api_origin,
                            "reason": "/graphql introspection returns 403 disabled"
                        }),
                    },
                ],
                Some(art_hash) => vec![
                    ToolCall {
                        id: "tc-a-prim".into(),
                        name: "record_primitive".into(),
                        arguments: json!({
                            "id": "prim-acme-oidc",
                            "kind": "auth_session",
                            "target": self.api_origin,
                            "summary": "Shared Acme OIDC SSO session cookie",
                            "conditions": ["sso:acme-corp-oidc"],
                            "artifact_hashes": [art_hash.clone()],
                            "verified": true
                        }),
                    },
                    ToolCall {
                        id: "tc-a-find".into(),
                        name: "propose_finding".into(),
                        arguments: json!({
                            "id": "f-acme-export-leak",
                            "title": "Unauthenticated Debug Export Secret Exposure",
                            "class": "sensitive_data_exposure",
                            "severity_candidate": "high",
                            "target": debug_url,
                            "summary": "Debug export endpoint leaks internal export_secret",
                            "impact": "Cross-tenant export secret compromise",
                            "granularity": "namespace_policy",
                            "root_cause_key": format!("ns://{}/api/v1#unauthenticated-debug-export", self.api_origin),
                            "artifact_hashes": [art_hash],
                            "verification": {
                                "kind": "http_replay",
                                "method": "GET",
                                "url": debug_url,
                                "expect_status": 200,
                                "expect_body_contains": "ACME_CASE_A_SECRET_9001"
                            }
                        }),
                    },
                    ToolCall {
                        id: "tc-a-done".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "id": "int-seed-1",
                            "outcome": "Verified debug export leak and recorded SSO boundary + GraphQL dead-end."
                        }),
                    },
                ],
            };
            Ok(LlmResponse {
                text: String::new(),
                tool_calls: calls,
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let mut cfg_a = MissionConfig::with_single_provider(
        Arc::new(CaseASlice6Provider {
            api_origin: api_origin.clone(),
        }),
        "mock-slice6",
    );
    cfg_a.enable_strategist = false;
    cfg_a.ablation.auto_curator = false;

    let handle_a = MissionEngine::start(broker_a.clone(), McpRegistry::new(), cfg_a)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let st = store_a.read_arc().unwrap();
            let f_verified = st
                .findings
                .get("f-acme-export-leak")
                .is_some_and(|f| f.status == FindingStatus::Verified);
            let seed_done = st
                .intents
                .get("int-seed-1")
                .is_some_and(|i| i.status == IntentStatus::Completed);
            let proj_rev = estate
                .case_projected_revision("prog-acme", "case-acme-a")
                .unwrap_or(0);
            if f_verified && seed_done && proj_rev >= st.revision {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Case A must verify finding, complete intent, and project via E7");

    let final_rev_a = store_a.current_revision();
    let case_a_art_hash = store_a.read_arc().unwrap().findings["f-acme-export-leak"]
        .artifact_hashes
        .iter()
        .next()
        .cloned()
        .unwrap();
    handle_a.stop_and_wait(Duration::from_secs(2)).await;

    let cursors_a = load_graph_cursors(&store_a.logs_dir()).expect("Case A graph_cursors.json");
    assert!(
        cursors_a.last_estate_projected_rev >= final_rev_a,
        "E7 must persist cursors.last_estate_projected_rev ({} vs {})",
        cursors_a.last_estate_projected_rev,
        final_rev_a
    );
    let trace_a = read_merged_case_trace_lines(&case_a_dir);
    let e7_dispatches: Vec<serde_json::Value> = trace_a
        .iter()
        .flat_map(|l| parse_trace_json_line_lossless(l))
        .filter(|v| {
            v.get("kind").and_then(|k| k.as_str()) == Some("graph_dispatch")
                && v.get("edge").and_then(|e| e.as_str()) == Some("E7")
                && v.get("node").and_then(|n| n.as_str()) == Some("estate_projector")
        })
        .collect();
    assert!(
        !e7_dispatches.is_empty(),
        "trace.jsonl must record E7 estate_projector graph_dispatch"
    );

    // 2. Open Case B (`prog-acme`, sibling origin `admin.acme.test`) and verify `< 10ms` k-hop priors!
    let case_b_dir = temp.path().join("case-acme-b");
    let store_b = CaseStore::new(&case_b_dir);
    store_b
        .open_case(
            "case-acme-b",
            "Audit sibling admin.acme.test",
            vec![TargetSpec::WebOrigin {
                origin: admin_origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store_b
        .link_program(
            ActorRole::Operator,
            "operator",
            "prog-acme",
            Some("Acme Unified Program".into()),
            vec![admin_origin.clone()],
        )
        .unwrap();

    let (tx_b, _) = broadcast::channel(64);
    let broker_b = RuntimeBroker::new(store_b.clone(), ApprovalHub::new(), tx_b).unwrap();
    broker_b.set_estate_graph(Some(Arc::clone(&estate)));

    let sample_intent = Intent {
        id: "int-b-recon".into(),
        title: "Triage admin.acme.test".into(),
        description: "Inspect sibling admin portal".into(),
        target: Some(admin_origin.clone()),
        kind: IntentKind::DeepDive,
        ..Intent::default()
    };
    let evo_snap = EvolutionSnapshot::default_seeded();

    let lead_prog_ctx = sync_and_load_program_context_for_test(&broker_b).unwrap();
    assert!(lead_prog_ctx.contains(ESTATE_PRIOR_BANNER));

    let st_b = store_b.read_arc().unwrap();
    let t_prior = Instant::now();
    let direct_prior = compile_estate_neighborhood_prior(
        &st_b,
        &broker_b,
        std::slice::from_ref(&admin_origin),
        2_400,
    )
    .expect("cross-Case k-hop estate prior");
    let prior_elapsed = t_prior.elapsed();
    assert!(
        prior_elapsed < Duration::from_millis(5),
        "compile_estate_neighborhood_prior must run in < 5ms (took {prior_elapsed:?})"
    );
    assert!(direct_prior.starts_with(ESTATE_PRIOR_BANNER));

    let t0 = Instant::now();
    let worker_ctx = ContextCompiler::compile_worker_turn(
        &st_b,
        &broker_b,
        WorkerCompileParams {
            worker_id: "worker-b-1",
            intent: &sample_intent,
            intent_ws_rel: "intents/int-b-recon",
            evolution: &evo_snap,
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
    );
    let strat_ctx = ContextCompiler::compile_strategist_turn(
        &st_b,
        &broker_b,
        AblationSwitches::all_on(),
        None,
    );
    let compile_elapsed = t0.elapsed();
    assert!(
        compile_elapsed < Duration::from_millis(10),
        "k-hop ContextCompiler injection must run in < 10ms (took {compile_elapsed:?})"
    );
    assert!(worker_ctx.system.contains("Veteran Specialist"));
    assert!(!worker_ctx.system.contains("worker-b-1"));
    assert!(!worker_ctx.system.contains("ScopedContextLens"));
    assert!(!worker_ctx.system.contains(ESTATE_PRIOR_BANNER));
    let worker_user = match &worker_ctx.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected User message, got {other:?}"),
    };
    assert!(worker_user.contains("Worker Slot: `worker-b-1`"));
    assert!(worker_user.contains("Focused ScopedContextLens:"));
    assert_eq!(
        worker_user.matches(ESTATE_PRIOR_BANNER).count(),
        1,
        "ESTATE_PRIOR_BANNER must occur exactly once in initial_messages[0]"
    );
    assert!(worker_user.contains("unauthenticated-debug-export"));
    assert!(worker_user.contains("graphql-introspection-blocked"));
    assert!(worker_user.contains("/api/v1/exports/debug"));
    assert!(!worker_user.contains("VICTIM_TENANT_CROWN_JEWEL_999"));

    let strat_user = match &strat_ctx.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected User message, got {other:?}"),
    };
    assert!(strat_user.contains(ESTATE_PRIOR_BANNER));
    assert!(strat_user.contains("unauthenticated-debug-export"));
    assert!(strat_user.contains("graphql-introspection-blocked"));

    // Record shared SSO boundary on Case B and sync Case B into `estate` for `shortest_path` & `shared_siblings`.
    let b_prim_art = store_b
        .store_artifact(
            ActorRole::Worker,
            "worker-b-1",
            "application/json",
            "oidc-discovery",
            br#"{"issuer":"https://sso.acme.test"}"#,
        )
        .unwrap();
    store_b
        .record_primitive(
            ActorRole::Worker,
            "worker-b-1",
            Primitive {
                id: "prim-b-oidc".into(),
                kind: "auth_session".into(),
                target: admin_origin.clone(),
                summary: "Admin portal uses same Acme OIDC SSO".into(),
                conditions: vec!["sso:acme-corp-oidc".into()],
                artifact_hashes: [b_prim_art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    estate
        .sync_case_state("prog-acme", &store_b.read_arc().unwrap())
        .unwrap();

    // 3. Verify `query_estate_graph` tool gating + all 4 modes + malicious `program_id` tenant isolation!
    let exec_b = ToolExecutor::new(broker_b.clone(), McpRegistry::new());
    let cur_st_b = store_b.read_arc().unwrap();
    let worker_tool_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-b-1".into(),
        active_intent_id: Some("int-b-recon".into()),
    };
    assert!(
        exec_b
            .definitions_for_context(&worker_tool_ctx, &cur_st_b, AblationSwitches::all_on())
            .iter()
            .any(|d| d.name == "query_estate_graph")
    );
    assert!(
        exec_b
            .definitions_for_swarm_supervisor()
            .await
            .iter()
            .any(|d| d.name == "query_estate_graph")
    );
    assert!(
        !exec_b
            .settlement_definitions_for_worker()
            .await
            .iter()
            .any(|d| d.name == "query_estate_graph"),
        "settlement_definitions_for_worker must NEVER expose query_estate_graph"
    );

    let nbr_out = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "neighborhood",
                "seeds": [admin_origin],
                "max_hops": 3,
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!nbr_out.is_error, "{}", nbr_out.content);
    let nbr_val: serde_json::Value = serde_json::from_str(&nbr_out.content).unwrap();
    assert_eq!(nbr_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert_eq!(nbr_val["program_id"], "prog-acme");
    assert!(!nbr_out.content.contains("VICTIM_TENANT_CROWN_JEWEL_999"));
    assert!(nbr_out.content.contains(&api_origin));

    let path_out = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "shortest_path",
                "from": admin_origin,
                "to": "unauthenticated-debug-export",
                "max_hops": 6,
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!path_out.is_error, "{}", path_out.content);
    let path_val: serde_json::Value = serde_json::from_str(&path_out.content).unwrap();
    assert_eq!(path_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert!(!path_val["paths"].as_array().unwrap().is_empty());

    let sib_out = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "shared_siblings",
                "target": admin_origin,
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!sib_out.is_error, "{}", sib_out.content);
    let sib_val: serde_json::Value = serde_json::from_str(&sib_out.content).unwrap();
    assert_eq!(sib_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert!(
        sib_val["siblings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["canonical_key"] == api_origin),
        "shared_siblings must discover Case A sibling origin: {sib_val}"
    );

    let search_hit = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "search",
                "query": "unauthenticated-debug-export",
                "kind": "finding_root_cause",
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!search_hit.is_error, "{}", search_hit.content);
    let search_val: serde_json::Value = serde_json::from_str(&search_hit.content).unwrap();
    assert_eq!(search_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert_eq!(search_val["hits"].as_array().unwrap().len(), 1);

    let victim_leak_search = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "search",
                "query": "VICTIM_TENANT_CROWN_JEWEL_999",
                "program_id": "prog-victim"
            }),
        )
        .await;
    let victim_val: serde_json::Value = serde_json::from_str(&victim_leak_search.content).unwrap();
    assert!(
        victim_val["hits"].as_array().unwrap().is_empty(),
        "malicious program_id argument must NEVER bypass ledger tenant isolation"
    );

    // 4. Prove `Prior != Proof`: proposing a Finding in Case B without current-Case on-wire proof fails!
    let admin_debug_url = format!("{admin_origin}/api/v1/exports/debug");
    let reject_foreign_hash = exec_b
        .execute(
            &worker_tool_ctx,
            "propose_finding",
            json!({
                "id": "f-admin-unverified-prior",
                "title": "Claimed Debug Export Leak from Estate Prior",
                "class": "sensitive_data_exposure",
                "severity_candidate": "high",
                "target": admin_debug_url,
                "summary": "Copied from Case A Estate Prior without probing Case B",
                "impact": "Secret exposure",
                "artifact_hashes": [case_a_art_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": admin_debug_url,
                    "expect_status": 200,
                    "expect_body_contains": "ACME_CASE_A_SECRET_9001"
                }
            }),
        )
        .await;
    assert!(
        reject_foreign_hash.is_error,
        "propose_finding in Case B citing Case A's foreign artifact_hash must be rejected: {}",
        reject_foreign_hash.content
    );
    assert!(
        !store_b
            .read_arc()
            .unwrap()
            .findings
            .contains_key("f-admin-unverified-prior")
    );

    // Even if Worker probes Case B (getting 403) and proposes claiming Case A's secret, Truth Gate #2 falsifies it!
    let probe_b = exec_b
        .execute(
            &worker_tool_ctx,
            "http_request",
            json!({ "method": "GET", "url": admin_debug_url }),
        )
        .await;
    let b_hash =
        serde_json::from_str::<serde_json::Value>(&probe_b.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let prop_b = exec_b
        .execute(
            &worker_tool_ctx,
            "propose_finding",
            json!({
                "id": "f-admin-falsified-prior",
                "title": "Claimed Debug Export Leak on Admin",
                "class": "sensitive_data_exposure",
                "severity_candidate": "high",
                "target": admin_debug_url,
                "summary": "Speculative copy of Case A prior onto protected admin origin",
                "impact": "Secret exposure",
                "artifact_hashes": [b_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": admin_debug_url,
                    "expect_status": 200,
                    "expect_body_contains": "ACME_CASE_A_SECRET_9001"
                }
            }),
        )
        .await;
    if !prop_b.is_error {
        let receipt = broker_b
            .run_background_verification(
                "verifier-b",
                Some("test".into()),
                "f-admin-falsified-prior",
            )
            .await
            .unwrap();
        assert_eq!(receipt.outcome, VerificationOutcome::Falsified);
        assert_ne!(
            store_b.read_arc().unwrap().findings["f-admin-falsified-prior"].status,
            FindingStatus::Verified
        );
    }

    srv_a.abort();
    srv_b.abort();
}
