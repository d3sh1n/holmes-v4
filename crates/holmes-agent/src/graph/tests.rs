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
        ..Default::default()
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

#[tokio::test]
async fn wave4_e7_semantic_event_filtering_skips_noise_and_flushes_on_idle() {
    use holmes_kernel::{
        BlockedEdge, CognitionNote, DomainFixture, EmbeddedEstateGraph, EstateGraphStore, Event,
        Goal, GoalStatus, NoteKind,
    };

    let temp = tempfile::tempdir().unwrap();
    let estate: Arc<dyn EstateGraphStore> =
        Arc::new(EmbeddedEstateGraph::open(temp.path().join("estate")).unwrap());
    let case_dir = temp.path().join("case-wave4-e7");
    let store = CaseStore::new(&case_dir);
    let origin = "http://127.0.0.1:19999".to_string();
    store
        .open_case(
            "case-wave4-e7",
            "Verify E7 semantic event filtering and immediate idle flush",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store
        .link_program(
            ActorRole::Operator,
            "operator",
            "prog-wave4-e7",
            Some("Wave 4 E7 Program".into()),
            vec![origin.clone()],
        )
        .unwrap();
    // Pre-seed a Completed intent so E0 does not spawn extra background worker traffic during noise assertions.
    store
        .upsert_intent(
            ActorRole::Runtime,
            "seed",
            Intent {
                id: "int-seed-done".into(),
                title: "Already completed baseline".into(),
                description: "Baseline done".into(),
                target: Some(origin.clone()),
                status: IntentStatus::Completed,
                ..Intent::default()
            },
        )
        .unwrap();

    // Unit-check semantic vs noise event classification directly:
    assert!(!is_semantic_estate_event(&Event::CognitionNoteRecorded {
        note: CognitionNote {
            id: "n1".into(),
            kind: NoteKind::Strategy,
            target: None,
            content: "note".into(),
            artifact_hashes: BTreeSet::new(),
            calibrated_confirmed: None,
            recorded_at_revision: 1,
        }
    }));
    assert!(!is_semantic_estate_event(&Event::IntentClaimed {
        intent_id: "int-1".into(),
        worker_id: "w1".into(),
        lease_expires_at_ms: 99_999,
    }));
    assert!(is_semantic_estate_event(&Event::BlockedEdgeUpserted {
        edge: BlockedEdge {
            surface_key: format!("POST {origin}/api/login"),
            required_capability: "auth_session".into(),
            reason: "CAPTCHA".into(),
            credential_epoch: 0,
            waived: false,
        }
    }));
    assert!(is_semantic_estate_event(&Event::DomainFixturesUpdated {
        fixtures: Vec::new(),
        internal_candidates: BTreeSet::from(["http://meta.internal".to_string()]),
        anonymous_public_callsites: BTreeSet::new(),
    }));

    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    broker.set_estate_graph(Some(Arc::clone(&estate)));
    let mut cfg = MissionConfig::with_single_provider(Arc::new(IdleMockProvider), "mock-e7");
    cfg.enable_swarm = false;
    cfg.enable_strategist = false;
    cfg.ablation.auto_curator = false;

    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();

    // Wait for initial cold sync (`last_estate_projected_rev == 0`) to finish immediately on idle.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if estate
                .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
                .unwrap_or(0)
                >= store.current_revision()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("initial E7 sync must flush immediately when idle");

    let count_e7_dispatches = || -> usize {
        read_merged_case_trace_lines(&case_dir)
            .iter()
            .flat_map(|l| parse_trace_json_line_lossless(l))
            .filter(|v| {
                v.get("kind").and_then(|k| k.as_str()) == Some("graph_dispatch")
                    && v.get("edge").and_then(|e| e.as_str()) == Some("E7")
            })
            .count()
    };
    let e7_before_noise = count_e7_dispatches();
    let proj_before_noise = estate
        .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
        .unwrap();

    // Emit pure non-semantic revisions (notes, goal status, open intent upsert, claim lease).
    for idx in 1..=4 {
        store
            .record_note(
                ActorRole::Worker,
                "w1",
                CognitionNote {
                    id: format!("note-noise-{idx}"),
                    kind: NoteKind::Modeling,
                    target: None,
                    content: format!("Intermediate scratch note #{idx}"),
                    artifact_hashes: BTreeSet::new(),
                    calibrated_confirmed: None,
                    recorded_at_revision: 0,
                },
            )
            .unwrap();
    }
    store
        .upsert_goal(
            ActorRole::Strategist,
            "strategist-1",
            Goal {
                id: "goal-noise".into(),
                title: "Check order invariants".into(),
                status: GoalStatus::InProgress,
                ..Goal::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-open-lease".into(),
                title: "Open lease test".into(),
                description: "Pure queue churn".into(),
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .claim_intent(store.current_revision(), "int-open-lease", "w-ext", 60_000)
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        count_e7_dispatches(),
        e7_before_noise,
        "Pure note/goal/claim/lease revisions MUST NOT trigger E7 dispatches!"
    );
    assert_eq!(
        estate
            .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
            .unwrap(),
        proj_before_noise
    );

    // Now emit a semantic estate mutation (`DomainFixturesUpdated`) while all actors are idle ->
    // must flush IMMEDIATELY without waiting out the 3s debounce!
    let t_sem = Instant::now();
    store
        .update_domain_fixtures(
            ActorRole::Runtime,
            "harvester",
            vec![DomainFixture {
                entity_type: "order".into(),
                id_value: "1001".into(),
                owner_role: "user_a".into(),
                created_by_holmes: true,
                verified: true,
                tombstoned: false,
                credential_epoch: 0,
            }],
            BTreeSet::new(),
        )
        .unwrap();
    let expected_rev = store.current_revision();
    tokio::time::timeout(Duration::from_millis(800), async {
        loop {
            if estate
                .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
                .unwrap_or(0)
                >= expected_rev
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Semantic estate event while idle must flush E7 immediately (< 800ms, not 3s)");
    assert!(t_sem.elapsed() < Duration::from_secs(1));
    assert_eq!(count_e7_dispatches(), e7_before_noise + 1);

    handle.stop_and_wait(Duration::from_secs(2)).await;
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
async fn wave4_deep_strike_claim_cap_mechanism_dedup_valves_and_worker_funnel() {
    use holmes_kernel::{
        AnomalyLead, AnomalyLeadKind, EndpointCoverageNode, EndpointMethodCoverage, SurfaceProfile,
    };
    use holmes_runtime::{DetectedErrorOracle, SessionWireFootprint};

    let origin = "https://shop.acme.test";

    // 1. Valve 4 in `E2`: Concurrent `Claimed` `DeepStrike` cap `<= ceil(max_workers / 2)`.
    let mut st_cap = CaseState {
        revision: 15,
        ..CaseState::default()
    };
    st_cap.policy.max_concurrent_workers = 3; // ceil(3 / 2) = 2 concurrent DeepStrikes max
    assert_eq!(max_concurrent_deep_strikes(&st_cap), 2);
    for idx in 1..=2 {
        st_cap.intents.insert(
            format!("int-strike-active-{idx}"),
            Intent {
                id: format!("int-strike-active-{idx}"),
                title: format!("Active DeepStrike #{idx}"),
                description: "Inflight strike".into(),
                kind: IntentKind::DeepStrike,
                target: Some(format!("{origin}/api/checkout/{idx}")),
                priority: 130,
                status: IntentStatus::Claimed,
                claimed_by: Some(format!("worker-{idx}")),
                lease_expires_at_ms: Some(90_000),
                ..Intent::default()
            },
        );
    }
    st_cap.intents.insert(
        "int-strike-queued-3".into(),
        Intent {
            id: "int-strike-queued-3".into(),
            title: "3rd DeepStrike over concurrency cap".into(),
            description: "Should wait for a DeepStrike slot".into(),
            kind: IntentKind::DeepStrike,
            target: Some(format!("{origin}/api/checkout/3")),
            priority: 150,
            status: IntentStatus::Open,
            ..Intent::default()
        },
    );
    st_cap.intents.insert(
        "int-map-ready".into(),
        Intent {
            id: "int-map-ready".into(),
            title: "Stage-1 ModuleMap catalog".into(),
            description: "Map catalog endpoints".into(),
            kind: IntentKind::ModuleMap,
            target: Some(format!("{origin}/api/catalog")),
            priority: 70,
            status: IntentStatus::Open,
            ..Intent::default()
        },
    );
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_cap, "worker-3", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-map-ready",
        "3rd worker under max_workers=3 (cap=2) must skip 3rd DeepStrike and claim ready ModuleMap!"
    );

    // 2. 0-Token Triage: Mechanism dedup (Valve 2), Degraded 5xx coalescing (Valve 3),
    //    Error-Oracle 1-Step Fast Verify, and Anti-CAPTCHA (Valve 6).
    let mut st_triage = CaseState {
        revision: 20,
        ..CaseState::default()
    };
    let hash_lock = "1".repeat(64);
    let hash_oracle = "2".repeat(64);
    let hash_lead_a = "3".repeat(64);
    let hash_lead_b = "4".repeat(64);

    // Insert 3 unresolved leads sharing `(response_skeleton_hash, root_cause_prefix)` directly into state map
    // (simulating multi-operation cluster before reactor synthesis) + 1 CAPTCHA solver lead + 2 degraded-origin 5xx leads.
    for (idx, path) in [
        (1, "/api/orders/1001/refund"),
        (2, "/api/orders/1002/refund"),
        (3, "/api/orders/1003/refund"),
    ] {
        let id = format!("lead-mech-{idx}");
        st_triage.anomaly_leads.insert(
            id.clone(),
            AnomalyLead {
                id,
                kind: AnomalyLeadKind::StateTransitionAnomaly,
                surface_key: format!("POST {origin}{path} [*]"),
                summary: format!("Refund ratio accepted on {path}"),
                setup_chain: if idx == 2 {
                    vec![hash_lock.clone()]
                } else {
                    Vec::new()
                },
                active_role: Some("user_a".into()),
                evidence_artifact_hashes: BTreeSet::from([if idx == 1 {
                    hash_lead_a.clone()
                } else {
                    hash_lead_b.clone()
                }]),
                response_skeleton_hash: "skel-refund-200".into(),
                root_cause_prefix: format!("{origin}/api/orders#over_refund"),
                suggested_profile: if idx == 3 {
                    SurfaceProfile::ScriptCrypto
                } else {
                    SurfaceProfile::HttpCore
                },
                resolved: false,
                recorded_at_revision: 20,
            },
        );
    }
    st_triage.anomaly_leads.insert(
        "lead-captcha-bad".into(),
        AnomalyLead {
            id: "lead-captcha-bad".into(),
            kind: AnomalyLeadKind::CapabilityUnlock,
            surface_key: format!("POST {origin}/api/login [*]"),
            summary: "Write Python PIL + pytesseract OCR solver to crack login captcha".into(),
            ..AnomalyLead::default()
        },
    );

    // Mark `degraded.acme.test` as degraded (>= 30% & >= 2 endpoints sharing a 5xx skeleton) -> Valve 3!
    let deg_origin = "https://degraded.acme.test";
    for idx in 1..=3 {
        let p = format!("/api/item{idx}");
        let mut methods = BTreeMap::new();
        methods.insert("GET".into(), EndpointMethodCoverage::default());
        st_triage.endpoints.insert(
            format!("{deg_origin}{p}"),
            EndpointCoverageNode {
                key: format!("{deg_origin}{p}"),
                origin: deg_origin.into(),
                origins: Vec::new(),
                path_template: p.clone(),
                first_seen_revision: 1,
                last_seen_revision: 1,
                methods,
                provenance: BTreeSet::new(),
                intent_ids: BTreeSet::new(),
                discovery_revisions: BTreeSet::new(),
                denied_attempts: 0,
            },
        );
    }
    st_triage.origin_5xx_skeletons.insert(
        (deg_origin.into(), "502:bad_gateway_skel".into()),
        BTreeSet::from(["/api/item1".to_string(), "/api/item2".to_string()]),
    );
    assert!(st_triage.is_origin_degraded(deg_origin));
    for idx in 1..=2 {
        let id = format!("lead-deg-5xx-{idx}");
        st_triage.anomaly_leads.insert(
            id.clone(),
            AnomalyLead {
                id,
                kind: AnomalyLeadKind::Auth5xxVsAnon4xx,
                surface_key: format!("GET {deg_origin}/api/item{idx} [*]"),
                summary: format!("Authenticated role triggered HTTP 502 on item{idx}"),
                response_skeleton_hash: format!("distinct-502-skel-{idx}"),
                root_cause_prefix: format!("GET {deg_origin}/api/item{idx}#auth_5xx"),
                ..AnomalyLead::default()
            },
        );
    }

    let footprint = SessionWireFootprint {
        intent_id: "int-map-orders".into(),
        setup_chain: vec![hash_lock.clone()],
        error_oracles: vec![
            DetectedErrorOracle {
                surface_key: format!("GET {origin}/api/search [*]"),
                artifact_hash: hash_oracle.clone(),
                status: 500,
                matched_signature: "PostgreSQL ERROR: unterminated quoted string".into(),
                method: "GET".into(),
                url: format!("{origin}/api/search?q='"),
                role: "user_a".into(),
            },
            DetectedErrorOracle {
                surface_key: format!("GET {origin}/api/catalog [*]"),
                artifact_hash: hash_oracle.clone(),
                status: 500,
                matched_signature: "PostgreSQL ERROR: unterminated quoted string".into(),
                method: "GET".into(),
                url: format!("{origin}/api/catalog?sort='"),
                role: "user_a".into(),
            },
        ],
        ..SessionWireFootprint::default()
    };

    let plan = plan_post_worker_anomaly_triage(&st_triage, Some(&footprint));
    // Valve 6 blocked the CAPTCHA lead -> 1 BlockedEdge(auth_session):
    assert_eq!(plan.blocked_edges_to_upsert.len(), 1);
    assert_eq!(
        plan.blocked_edges_to_upsert[0].required_capability,
        "auth_session"
    );
    // Error-Oracle Fast Verify deduplicated 2 same-(origin, signature) 500s into 1 lean `Verify` intent:
    let fast_verifies: Vec<&Intent> = plan
        .intents_to_upsert
        .iter()
        .filter(|i| i.kind == IntentKind::Verify)
        .collect();
    assert_eq!(fast_verifies.len(), 1);
    assert!(fast_verifies[0].id.starts_with("int-oracle-verify-"));
    assert_eq!(fast_verifies[0].risk_area.as_deref(), Some("sqli"));

    // DeepStrikes: 3 refund mechanism leads -> 1 `int-strike-*` + 2 degraded 5xx leads -> 1 `int-strike-5xxdiag-*`!
    let strikes: Vec<&Intent> = plan
        .intents_to_upsert
        .iter()
        .filter(|i| i.kind == IntentKind::DeepStrike)
        .collect();
    assert_eq!(
        strikes.len(),
        2,
        "Expected exactly 2 coalesced DeepStrike intents, got {strikes:?}"
    );
    let refund_strike = strikes
        .iter()
        .find(|i| !i.id.starts_with("int-strike-5xxdiag-"))
        .expect("mechanism-deduped refund DeepStrike");
    assert!(refund_strike.id.starts_with("int-strike-"));
    assert_eq!(refund_strike.surface_profile, SurfaceProfile::ScriptCrypto);
    assert_eq!(refund_strike.setup_chain, vec![hash_lock.clone()]);
    assert!(
        refund_strike
            .evidence_artifact_hashes
            .contains(&hash_lead_a)
    );
    assert!(
        refund_strike
            .evidence_artifact_hashes
            .contains(&hash_lead_b)
    );
    assert!(
        strikes
            .iter()
            .any(|i| i.id.starts_with("int-strike-5xxdiag-")),
        "Valve 3 must coalesce degraded-origin 5xx leads into 1 int-strike-5xxdiag-* intent"
    );
    assert_eq!(
        plan.resolved_leads.len(),
        6,
        "All 6 processed leads must mark resolved"
    );

    // 3. End-to-end `WorkerNode` Valve 5 (`DeepStrike` 4-turn no-new-skeleton early stop)
    //    AND `setup_chain` startup prompt injection!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let live_origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = r#"{"code":4003,"msg":"coupon_locked"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    struct DeepStrikeValve5Provider {
        live_origin: String,
        active_probe_turns: AtomicUsize,
        saw_setup_chain_prompt: AtomicBool,
        saw_early_settlement: AtomicBool,
    }
    #[async_trait::async_trait]
    impl LlmProvider for DeepStrikeValve5Provider {
        fn provider_name(&self) -> &str {
            "wave4-valve5-mock"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            let first_user = req
                .messages
                .first()
                .and_then(|m| match m {
                    LlmMessage::User { content } => Some(content.as_str()),
                    _ => None,
                })
                .unwrap_or("");
            if first_user.contains("[CAUSAL SETUP CHAIN")
                && first_user.contains("chk-wave4-setup-9001")
            {
                self.saw_setup_chain_prompt.store(true, Ordering::SeqCst);
            }
            let in_settlement = req.messages.iter().any(|m| match m {
                LlmMessage::User { content } => {
                    content.contains("MANDATORY SETTLEMENT PHASE")
                        && content.contains("DeepStrike Valve 5")
                }
                _ => false,
            });
            if in_settlement {
                self.saw_early_settlement.store(true, Ordering::SeqCst);
                let already_settled = req.messages.iter().any(|m| {
                    matches!(
                        m,
                        LlmMessage::ToolResult { name, is_error: false, .. } if name == "complete_intent"
                    )
                });
                if already_settled {
                    return Ok(LlmResponse {
                        text: "DeepStrike settled after Valve 5 early wrap-up.".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-v5-settle".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "disposition": "blocked",
                            "blocker": "missing_contract",
                            "summary": "4 identical 403 coupon_locked responses"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let t = self.active_probe_turns.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(LlmResponse {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: format!("tc-v5-http-{t}"),
                    name: "http_request".into(),
                    arguments: json!({
                        "method": "POST",
                        "url": format!("{}/api/coupon/apply?attempt={t}", self.live_origin),
                        "body": "{\"checkout_id\":\"chk-wave4-setup-9001\"}"
                    }),
                }],
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-wave4-valve5");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-wave4-valve5",
            "Verify DeepStrike setup_chain startup injection and 4-turn no-new-skeleton Valve 5 early stop",
            vec![TargetSpec::WebOrigin {
                origin: live_origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let setup_art = store
        .store_artifact(
            ActorRole::Worker,
            "w-mapper",
            "application/json",
            "POST /api/cart/lock",
            br#"{"response":{"body":"{\"checkout_id\":\"chk-wave4-setup-9001\"}"}}"#,
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Runtime,
            "triage",
            Intent {
                id: "int-strike-coupon".into(),
                title: "DeepStrike coupon/apply state transition".into(),
                description: "Replay cart/lock -> coupon/apply".into(),
                kind: IntentKind::DeepStrike,
                target: Some(format!("{live_origin}/api/coupon/apply")),
                priority: 120,
                status: IntentStatus::Open,
                surface_profile: SurfaceProfile::HttpCore,
                setup_chain: vec![setup_art.hash],
                ..Intent::default()
            },
        )
        .unwrap();

    let v5_prov = Arc::new(DeepStrikeValve5Provider {
        live_origin: live_origin.clone(),
        active_probe_turns: AtomicUsize::new(0),
        saw_setup_chain_prompt: AtomicBool::new(false),
        saw_early_settlement: AtomicBool::new(false),
    });
    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let mut cfg = MissionConfig::with_single_provider(
        Arc::clone(&v5_prov) as Arc<dyn LlmProvider>,
        "mock-v5",
    );
    cfg.enable_strategist = false;
    cfg.auto_verify_findings = false;
    cfg.max_worker_turns_per_intent = 20; // DeepStrike default budget is 12, Valve 5 must stop at 5 (1 initial skeleton + 4 stagnant turns)!
    cfg.ablation = AblationSwitches {
        stall_guard: false,
        ..AblationSwitches::all_on()
    };

    let handle = MissionEngine::start(broker, McpRegistry::new(), cfg)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let st = store.read_arc().unwrap();
            if !matches!(
                st.intents["int-strike-coupon"].status,
                IntentStatus::Open | IntentStatus::Claimed
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("DeepStrike must wrap up early under Valve 5");
    handle.stop_and_wait(Duration::from_secs(2)).await;
    srv.abort();

    assert!(
        v5_prov.saw_setup_chain_prompt.load(Ordering::SeqCst),
        "DeepStrike startup prompt must inject setup_chain artifact hash & response snippet"
    );
    assert!(
        v5_prov.saw_early_settlement.load(Ordering::SeqCst),
        "DeepStrike must enter Mandatory Settlement with DeepStrike Valve 5 early-stop notice"
    );
    let active_turns = v5_prov.active_probe_turns.load(Ordering::SeqCst);
    assert_eq!(
        active_turns, 5,
        "Turn 1 records initial skeleton; Turns 2..=5 (4 consecutive no-new-skeleton turns) must trigger Valve 5 early stop well before 12-turn budget (got {active_turns})"
    );
}

#[tokio::test]
async fn wave4_milestone_architect_wakeups_and_e8_two_set_honest_blocked_edge_convergence() {
    use holmes_kernel::{
        AnomalyLead, AnomalyLeadKind, BlockedEdge, COMPLETION_GATE_SETTLED_NOTE_ID,
        CaseExecutionPhase, EndpointCoverageNode, EndpointMethodCoverage, EvolutionTuning,
        PARTIAL_COMPLETION_GATE_NOTE_ID, SettlementVerdict,
    };

    let idle = TopologyInflight::default();
    let origin = "https://enterprise.acme.test";

    // 1. Milestone 2 (`credential_epoch` OR `internal_target_candidates` growth) wakes `E5` immediately
    //    even when 4 open ready intents would normally trigger queue backpressure!
    let mut st_m2 = CaseState {
        revision: 18,
        ..CaseState::default()
    };
    st_m2.policy.max_concurrent_workers = 2;
    for idx in 1..=4 {
        st_m2.intents.insert(
            format!("int-open-{idx}"),
            Intent {
                id: format!("int-open-{idx}"),
                title: "Ready intent".into(),
                description: "Explore".into(),
                kind: IntentKind::ModuleMap,
                status: IntentStatus::Open,
                priority: 60,
                ..Intent::default()
            },
        );
    }
    let mut cur_m2 = GraphCursors {
        first_recon_fanout_done: true,
        strategist_last_rev: 18,
        strategist_cog_sig: strategist_cognitive_signature(&st_m2),
        ..GraphCursors::default()
    };
    assert!(
        evaluate_e5_strategist_schedule(
            &st_m2,
            true,
            true,
            36,
            &idle,
            &cur_m2,
            0,
            Duration::from_secs(1),
            2_000,
        )
        .is_none()
    );

    // (a) `credential_epoch` 0 -> 1 wakes Milestone 2 immediately!
    st_m2.credential_epoch = 1;
    assert!(is_architect_capability_unlock_ready(&st_m2, &cur_m2));
    assert_eq!(
        detect_active_architect_milestone(&st_m2, &cur_m2, 2_000),
        Some(ArchitectMilestone::CapabilityOrInternalAssetUnlock)
    );
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_m2,
            true,
            true,
            36,
            &idle,
            &cur_m2,
            0,
            Duration::from_millis(200),
            2_000,
        ),
        Some(StrategistDecision::FireNow)
    );
    cur_m2.last_architect_credential_epoch = 1;

    // (b) `internal_target_candidates` growth (e.g. G2 leaked internal metadata host) wakes Milestone 2 immediately!
    st_m2
        .fixture_bag
        .internal_target_candidates
        .insert("http://internal-metadata.corp.local/v1/keys".into());
    assert!(is_architect_capability_unlock_ready(&st_m2, &cur_m2));
    assert_eq!(
        detect_active_architect_milestone(&st_m2, &cur_m2, 2_500),
        Some(ArchitectMilestone::CapabilityOrInternalAssetUnlock)
    );
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_m2,
            true,
            true,
            36,
            &idle,
            &cur_m2,
            0,
            Duration::from_millis(200),
            2_500,
        ),
        Some(StrategistDecision::FireNow)
    );
    cur_m2.last_architect_internal_candidates_count = 1;

    // 2. Milestone 3 (`ModuleBatchDrained`): stays false while `ModuleMap` intents remain `Open`,
    //    fires once when all `ModuleMap` intents finish, and does not re-loop once cursor updates!
    assert!(!is_architect_module_batch_drained(&st_m2, &cur_m2));
    for intent in st_m2.intents.values_mut() {
        intent.status = IntentStatus::Completed;
    }
    assert!(is_architect_module_batch_drained(&st_m2, &cur_m2));
    assert_eq!(
        detect_active_architect_milestone(&st_m2, &cur_m2, 3_000),
        Some(ArchitectMilestone::ModuleBatchDrained)
    );
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &st_m2,
            true,
            true,
            36,
            &idle,
            &cur_m2,
            0,
            Duration::from_millis(100),
            3_000,
        ),
        Some(StrategistDecision::FireNow)
    );
    cur_m2.last_module_batch_drained_count = settled_module_map_count(&st_m2);
    assert!(!is_architect_module_batch_drained(&st_m2, &cur_m2));

    // 3. `E8` Two-Set Honest Completion Gate:
    //    - Materializes open `AnomalyLead`s before closing;
    //    - Allows 1 bounded sweep per `credential_epoch` via `last_completion_sweep_epoch`;
    //    - Converges honestly to `CaseExecutionPhase::NeedsOperatorReview` (NEVER `Completed`) when `explicit_blocked_edges` exist!
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-wave4-e8");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-wave4-e8",
            "Verify E8 epoch-bounded sweep, lead materialization, and Two-Set Honest BlockedEdge NeedsOperatorReview",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art = store
        .store_artifact(ActorRole::Worker, "w1", "application/json", "wire", b"{}")
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-seed-recon-1".into(),
                title: "Initial surface map".into(),
                description: "Mapped reachable API".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::ReconMapped {
                    surface_artifact_hashes: BTreeSet::from([art.hash]),
                    summary: "Mapped public & gated routes".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();

    // (a) With an unresolved `AnomalyLead`, E8 returns `MaterializeAnomalyLeads` before closing!
    store
        .record_anomaly_lead(
            ActorRole::Worker,
            "w1",
            AnomalyLead {
                id: "lead-e8-open".into(),
                kind: AnomalyLeadKind::HypothesisDriven,
                surface_key: format!("POST {origin}/api/wallets/transfer [*]"),
                summary: "Test negative fee_override boundary".into(),
                ..AnomalyLead::default()
            },
        )
        .unwrap();
    let mut cur_e8 = GraphCursors::default();
    assert_eq!(
        evaluate_e8_completion_gate_with_options(
            &store.read_arc().unwrap(),
            true,
            false,
            true,
            true,
            false,
            &EvolutionTuning::default(),
            &idle,
            &cur_e8,
            false,
        ),
        Some(CompletionGateDecision::MaterializeAnomalyLeads)
    );
    // Mark lead resolved so we proceed to sweep & Two-Set closure check:
    store
        .record_anomaly_lead(
            ActorRole::Runtime,
            "anomaly-triage",
            AnomalyLead {
                id: "lead-e8-open".into(),
                kind: AnomalyLeadKind::HypothesisDriven,
                surface_key: format!("POST {origin}/api/wallets/transfer [*]"),
                summary: "Resolved".into(),
                resolved: true,
                ..AnomalyLead::default()
            },
        )
        .unwrap();

    // (b) `last_completion_sweep_epoch` allows 1 sweep at `epoch = 0`, blocks 2nd sweep at `epoch = 0`,
    //     and unlocks 1 bounded sweep when `credential_epoch` advances to `1`!
    let mut st_sweep = (*store.read_arc().unwrap()).clone();
    let mut post_methods = BTreeMap::new();
    post_methods.insert("POST".into(), EndpointMethodCoverage::default());
    st_sweep.endpoints.insert(
        format!("{origin}/api/v1/orders"),
        EndpointCoverageNode {
            key: format!("{origin}/api/v1/orders"),
            origin: origin.into(),
            origins: Vec::new(),
            path_template: "/api/v1/orders".into(),
            first_seen_revision: 1,
            last_seen_revision: 1,
            methods: post_methods,
            provenance: BTreeSet::from(["discovered".to_string()]),
            intent_ids: BTreeSet::new(),
            discovery_revisions: BTreeSet::new(),
            denied_attempts: 0,
        },
    );
    assert!(matches!(
        evaluate_e8_completion_gate_with_options(
            &st_sweep,
            true,
            false,
            true,
            true,
            false,
            &EvolutionTuning::default(),
            &idle,
            &cur_e8,
            false,
        ),
        Some(CompletionGateDecision::SeedCoverageSweep { .. })
    ));
    cur_e8.completion_sweep_runs = 1;
    cur_e8.last_completion_sweep_epoch = Some(0);
    assert!(
        !matches!(
            evaluate_e8_completion_gate_with_options(
                &st_sweep,
                true,
                false,
                true,
                true,
                false,
                &EvolutionTuning::default(),
                &idle,
                &cur_e8,
                false,
            ),
            Some(CompletionGateDecision::SeedCoverageSweep { .. })
        ),
        "2nd sweep in the same credential_epoch=0 must be blocked"
    );
    st_sweep.credential_epoch = 1;
    assert!(
        matches!(
            evaluate_e8_completion_gate_with_options(
                &st_sweep,
                true,
                false,
                true,
                true,
                false,
                &EvolutionTuning::default(),
                &idle,
                &cur_e8,
                false,
            ),
            Some(CompletionGateDecision::SeedCoverageSweep { .. })
        ),
        "Advancing credential_epoch=1 must unlock 1 bounded sweep for newly unlocked surfaces"
    );

    // (c) End-to-end `MissionEngine` with reachable surface settled + explicit `BlockedEdge`:
    //     E8 MUST emit `MarkPartialConvergence` citing the BlockedEdge capability summary and
    //     converge `completion_audit().phase` to `CaseExecutionPhase::NeedsOperatorReview`!
    store
        .upsert_blocked_edge(
            ActorRole::Runtime,
            "captcha-gate",
            BlockedEdge {
                surface_key: format!("POST {origin}/api/sso/login"),
                required_capability: "auth_session".into(),
                reason: "CAPTCHA wall without operator credentials".into(),
                credential_epoch: 0,
                waived: false,
            },
        )
        .unwrap();

    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let mut cfg = MissionConfig::with_single_provider(Arc::new(IdleMockProvider), "mock-e8-honest");
    cfg.enable_swarm = true;
    cfg.enable_strategist = true;
    cfg.auto_verify_findings = false;
    cfg.ablation = AblationSwitches {
        falsification_critic: false,
        ..AblationSwitches::all_on()
    };

    let handle = MissionEngine::start(broker, McpRegistry::new(), cfg)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let st = store.read_arc().unwrap();
            if st.notes.contains_key(PARTIAL_COMPLETION_GATE_NOTE_ID)
                && st.completion_audit().phase == CaseExecutionPhase::NeedsOperatorReview
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("E8 with explicit_blocked_edges must converge to NeedsOperatorReview");
    handle.stop_and_wait(Duration::from_secs(2)).await;

    let final_st = store.read_arc().unwrap();
    assert!(!final_st.notes.contains_key(COMPLETION_GATE_SETTLED_NOTE_ID));
    assert_eq!(
        final_st.completion_audit().phase,
        CaseExecutionPhase::NeedsOperatorReview
    );
    assert!(
        final_st.chat_messages.iter().any(|m| {
            m.content.contains("显式受阻边")
                && m.content.contains(
                    "POST https://enterprise.acme.test/api/sso/login [need: auth_session]",
                )
        }),
        "Review banner must include explicit BlockedEdge capability summary, got: {:?}",
        final_st
            .chat_messages
            .iter()
            .map(|m| &m.content)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn v4_1_1_live_combat_regressions_jwt_forgery_sequence_coercion_epoch_and_valve4() {
    use crate::tools::{ToolContext, ToolExecutor};
    use holmes_kernel::{
        CaseStore, FiveDimOperationKey, OperationPenetrationRecord, PenetrationDepth, RequiredAxis,
    };

    let tmp = tempfile::tempdir().unwrap();
    let case_dir = tmp.path().join("case-v411-regress");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-v411-regress",
            "Verify v4.1.1 live-combat hardening fixes",
            vec![TargetSpec::WebOrigin {
                origin: "http://127.0.0.1:3333".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();

    // 1. `propose_finding` bare `[steps]` array + array `extract_json_pointers` & `headers` coercion,
    //    AND `JWT_SECRET=""` forgery NOT absorbed into an existing "open signup mints HS256 JWT" primary!
    let exec = ToolExecutor::new(broker.clone(), crate::mcp::McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-test".into(),
        surface_profile: Some(holmes_kernel::SurfaceProfile::HttpCore),
        ..ToolContext::default()
    };

    // Store two wire HTTP artifacts so `propose_finding` provenance guard passes.
    let art1 = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "POST /auth/signup",
            serde_json::to_vec(&serde_json::json!({
                "request": { "method": "POST", "url": "http://127.0.0.1:3333/auth/signup", "headers": {}, "body": "{}" },
                "response": { "status": 200, "headers": {}, "body": "{\"token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.sig\",\"user\":{\"id\":\"u1\"}}" }
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    let art2 = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET /v1/users/me",
            serde_json::to_vec(&serde_json::json!({
                "request": { "method": "GET", "url": "http://127.0.0.1:3333/v1/users/me", "headers": {}, "body": null },
                "response": { "status": 200, "headers": {}, "body": "{\"id\":\"victim-org-admin\",\"orgId\":\"org-victim-99\"}" }
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    for (idx, h) in [&art1.hash, &art2.hash].iter().enumerate() {
        store
            .record_execution(holmes_kernel::ExecutionRecord {
                id: format!("exec-v411-{idx}"),
                actor: ActorRole::Worker,
                actor_id: "worker-test".into(),
                tool: "http_request".into(),
                target: Some("127.0.0.1".into()),
                args_preview: "http://127.0.0.1:3333".into(),
                status: holmes_kernel::ExecutionStatus::Succeeded,
                exit_code: Some(200),
                artifact_hashes: [(*h).clone()].into(),
                started_at_ms: 100,
                finished_at_ms: Some(120),
                intent_id: None,
                error: None,
                endpoint: None,
                intel_usage: None,
            })
            .unwrap();
    }

    // Primary finding: Origin-wide open signup minting an HS256 JWT without email verification.
    let out_primary = exec
        .execute(
            &ctx,
            "propose_finding",
            serde_json::json!({
                "id": "finding-open-signup-hs256",
                "title": "Open signup mints immediately usable HS256 JWT without email verification",
                "class": "authentication_bypass",
                "severity_candidate": "medium",
                "granularity": "endpoint_logic",
                "root_cause_key": "origin://http://127.0.0.1:3333#open-signup-preverified",
                "target": "http://127.0.0.1:3333/auth/signup",
                "summary": "POST /auth/signup returns a valid HS256 JWT session immediately.",
                "impact": "Unverified email accounts obtain active sessions.",
                "artifact_hashes": [art1.hash],
                "verification": [
                    {
                        "method": "POST",
                        "url": "http://127.0.0.1:3333/auth/signup",
                        "body": { "email": "a@b.test" },
                        "headers": [["Content-Type", "application/json"]],
                        "expect_status": 200,
                        "extract_json_pointers": [{"var": "tok", "pointer": "/token"}]
                    },
                    {
                        "method": "GET",
                        "url": "http://127.0.0.1:3333/v1/users/me",
                        "headers": [{"name": "Authorization", "value": "Bearer {{tok}}"}],
                        "expect_status": 200,
                        "expect_body_contains": "victim-org-admin"
                    }
                ]
            }),
        )
        .await;
    assert!(
        !out_primary.is_error,
        "Bare sequence + array pointers/headers + mismatched granularity/root_cause_key must succeed: {}",
        out_primary.content
    );

    // Distinct Critical finding: Empty-secret HS256 JWT forgery (`JWT_SECRET=""`) — MUST NOT be absorbed!
    let out_forgery = exec
        .execute(
            &ctx,
            "propose_finding",
            serde_json::json!({
                "id": "finding-jwt-empty-secret-forgery",
                "title": "Empty HS256 JWT secret allows arbitrary cross-tenant token forgery",
                "class": "authentication_bypass",
                "severity_candidate": "critical",
                "target": "http://127.0.0.1:3333/v1/users/me",
                "summary": "Backend verifies HS256 JWTs with empty string secret, enabling arbitrary cross-tenant ATO.",
                "impact": "Full cross-tenant account takeover.",
                "artifact_hashes": [art2.hash],
                "verification": {
                    "method": "GET",
                    "url": "http://127.0.0.1:3333/v1/users/me",
                    "expect_status": 200,
                    "expect_body_contains": "org-victim-99",
                    "negative_control_url": "http://127.0.0.1:3333/v1/users/me",
                    "negative_control_must_not_contain": "org-victim-99"
                }
            }),
        )
        .await;
    assert!(
        !out_forgery.is_error,
        "Empty-secret JWT forgery proposal failed: {}",
        out_forgery.content
    );
    let st_after = store.read_arc().unwrap();
    assert!(
        st_after
            .findings
            .contains_key("finding-jwt-empty-secret-forgery"),
        "Critical JWT empty-secret forgery must stand as its own primary finding rather than being swallowed into open-signup HS256 finding!"
    );
    assert!(
        st_after.findings["finding-open-signup-hs256"]
            .instances
            .is_empty(),
        "Open-signup finding must have 0 absorbed instances"
    );

    // 2. `bump_credential_epoch` preserves `HandlerReached` / `Evaluated` + `roles_2xx` while re-opening `OuterGated`.
    let mut st_ep = CaseState::default();
    let k_eval = FiveDimOperationKey::new("http://127.0.0.1:3333", "/v1/public", "GET", "*", 0);
    st_ep.penetration_ledger.insert(
        k_eval.clone(),
        OperationPenetrationRecord {
            key: k_eval,
            depth: PenetrationDepth::Evaluated,
            outer_gate_class_id: None,
            param_names: BTreeSet::new(),
            body_keys: BTreeSet::new(),
            req_shape_hashes: BTreeSet::from([42u64]),
            required_axes: BTreeSet::from([RequiredAxis::ParamErrorOracle]),
            evaluated_axes: BTreeSet::from([RequiredAxis::ParamErrorOracle]),
            roles_probed: BTreeSet::from(["user_a".into()]),
            roles_2xx: BTreeSet::from(["user_a".into()]),
            saw_soft_404: false,
            wire_attempts: 2,
            last_updated_revision: 5,
        },
    );
    let k_gated = FiveDimOperationKey::new("http://127.0.0.1:3333", "/v1/projects", "GET", "*", 0);
    st_ep.penetration_ledger.insert(
        k_gated.clone(),
        OperationPenetrationRecord {
            key: k_gated,
            depth: PenetrationDepth::OuterGated,
            outer_gate_class_id: Some("401:unauth".into()),
            param_names: BTreeSet::new(),
            body_keys: BTreeSet::new(),
            req_shape_hashes: BTreeSet::new(),
            required_axes: BTreeSet::from([RequiredAxis::ParamErrorOracle]),
            evaluated_axes: BTreeSet::new(),
            roles_probed: BTreeSet::from(["none".into()]),
            roles_2xx: BTreeSet::new(),
            saw_soft_404: false,
            wire_attempts: 1,
            last_updated_revision: 5,
        },
    );
    assert_eq!(st_ep.bump_credential_epoch(10), 1);
    let eval_e1 = &st_ep.penetration_ledger
        [&FiveDimOperationKey::new("http://127.0.0.1:3333", "/v1/public", "GET", "*", 1)];
    assert_eq!(eval_e1.depth, PenetrationDepth::Evaluated);
    assert!(eval_e1.roles_2xx.contains("user_a"));
    let gated_e1 = &st_ep.penetration_ledger
        [&FiveDimOperationKey::new("http://127.0.0.1:3333", "/v1/projects", "GET", "*", 1)];
    assert_eq!(gated_e1.depth, PenetrationDepth::Unprobed);

    // 3. Work-conserving Valve 4 + prose-safe `SessionMutationLease`:
    let prose_auth_intent = Intent {
        id: "int-authn-contract".into(),
        title: "Reset-password token state machine: mint and forge".into(),
        description: "Discover signup/login/logout/password-reset endpoints".into(),
        target: Some("http://127.0.0.1:3333".into()),
        kind: IntentKind::DeepStrike,
        priority: 120,
        status: IntentStatus::Open,
        ..Intent::default()
    };
    assert!(
        !is_session_mutating_intent(&prose_auth_intent),
        "Origin-level intent mentioning /logout or reset-password in title/description must not lock whole origin"
    );

    let mut st_wc = CaseState {
        revision: 30,
        ..CaseState::default()
    };
    st_wc.policy.max_concurrent_workers = 4;
    for idx in 1..=2 {
        st_wc.intents.insert(
            format!("int-ds-{idx}"),
            Intent {
                id: format!("int-ds-{idx}"),
                title: format!("DeepStrike {idx}"),
                kind: IntentKind::DeepStrike,
                target: Some(format!("http://127.0.0.1:3333/v1/r{idx}")),
                priority: 100,
                status: IntentStatus::Claimed,
                claimed_by: Some(format!("worker-{idx}")),
                lease_expires_at_ms: Some(90_000),
                ..Intent::default()
            },
        );
    }
    st_wc
        .intents
        .insert("int-authn-contract".into(), prose_auth_intent);
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_wc, "worker-3", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-authn-contract",
        "When 0 non-DeepStrike intents are waiting, work-conserving Valve 4 must allow worker-3 to claim DeepStrike!"
    );
}
