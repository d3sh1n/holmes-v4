use super::IdleMockProvider;
use crate::context::strategist_cognitive_signature;
use crate::engine::{AblationSwitches, MissionConfig, MissionEngine};
use crate::graph::{
    ArchitectMilestone, CompletionGateDecision, GraphCursors, StrategistDecision, TopologyInflight,
    detect_active_architect_milestone, evaluate_e2_worker_intent_claim,
    evaluate_e5_strategist_schedule, evaluate_e8_completion_gate_with_options,
    is_architect_capability_unlock_ready, is_architect_module_batch_drained,
    is_session_mutating_intent, max_concurrent_deep_strikes, plan_post_worker_anomaly_triage,
    settled_module_map_count,
};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseState, CaseStore, Intent, IntentKind, IntentStatus, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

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
                ..AnomalyLead::default()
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
    cur_e8.last_completion_sweep_rev = Some(st_sweep.revision);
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
        "Immediate re-sweep at the same revision without state progress must be blocked"
    );

    assert!(st_sweep.revision > 0);
    cur_e8.last_completion_sweep_rev = Some(0);
    for allowed_runs in [1u8, 2u8] {
        cur_e8.completion_sweep_runs = allowed_runs;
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
            "Bounded sweep {} (< 3) must be allowed when state revision progressed",
            allowed_runs + 1
        );
    }

    cur_e8.completion_sweep_runs = 3;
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
        "4th sweep in the same credential_epoch=0 must be blocked by the 3-sweep cap"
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
        "Advancing credential_epoch=1 must unlock bounded sweeps again for newly unlocked surfaces"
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
                denial_kind: None,
                attempt_id: None,
                capability_receipts: Vec::new(),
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
                "claim_kind": "read",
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
                "claim_kind": "read",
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
            suggested_axes: BTreeSet::new(),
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
            suggested_axes: BTreeSet::new(),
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

#[tokio::test]
async fn stage1_orphan_lease_reaper_tier1_clean_context_and_quiescent_needs_operator_review() {
    use crate::context::{ContextCompiler, StickyBranchState, WorkerCompileParams};
    use crate::graph::nodes::worker::{
        compute_worker_active_turn_budget, effective_worker_sticky_branch,
    };
    use crate::graph::reactor::reap_expired_orphan_claimed_leases;
    use holmes_kernel::{
        BlockedEdge, CaseExecutionPhase, CognitionNote, EvolutionSnapshot, NoteKind,
        PARTIAL_COMPLETION_GATE_NOTE_ID, SettlementVerdict,
    };

    struct CountingIdleProvider {
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl LlmProvider for CountingIdleProvider {
        fn provider_name(&self) -> &str {
            "counting-idle-mock"
        }
        async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(LlmResponse {
                text: "acknowledged".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let origin = "https://stage1-quiescent.acme.test";
    let tmp = tempfile::tempdir().unwrap();

    // =========================================================================
    // 1. `#5` Orphan Expired `Claimed` Lease Auto-Reclamation in `GraphReactor`
    // =========================================================================
    let lease_store = CaseStore::new(tmp.path().join("case-lease-reaper"));
    lease_store
        .open_case(
            "case-lease-reaper",
            "Verify orphan Claimed lease auto-reclamation",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (lease_tx, _) = broadcast::channel(64);
    let lease_broker =
        RuntimeBroker::new(lease_store.clone(), ApprovalHub::new(), lease_tx).unwrap();

    // Seed two expired `Claimed` intents: one with `attempt_count = 1` (reopens to `Open`)
    // and one with `attempt_count = 3` (reaches `>= 4` -> `Exhausted`).
    lease_store
        .upsert_intent(
            ActorRole::Runtime,
            "seed",
            Intent {
                id: "int-orphan-reopen".into(),
                title: "Orphan retryable intent".into(),
                description: "Should reopen on expired lease".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                priority: 100,
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-ghost-1".into()),
                lease_expires_at_ms: Some(1_000),
                attempt_count: 1,
                ..Intent::default()
            },
        )
        .unwrap();
    lease_store
        .upsert_intent(
            ActorRole::Runtime,
            "seed",
            Intent {
                id: "int-orphan-exhaust".into(),
                title: "Orphan capped intent".into(),
                description: "Should exhaust after 4th orphan attempt".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                priority: 90,
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-ghost-2".into()),
                lease_expires_at_ms: Some(1_000),
                attempt_count: 3,
                ..Intent::default()
            },
        )
        .unwrap();

    // Active inflight workers holding those intents MUST NOT be reaped even if wall-clock passed `1_000`:
    let mut active_inf = TopologyInflight::default();
    active_inf
        .active_worker_intents
        .insert("worker-live".into(), "int-orphan-reopen".into());
    active_inf.busy_workers.insert("worker-ghost-2".into());
    assert_eq!(
        reap_expired_orphan_claimed_leases(&lease_broker, &active_inf, 5_000),
        0,
        "In-flight worker leases must never be reaped while the worker task is active"
    );

    // Launch `MissionEngine` (`enable_swarm = false`, `enable_strategist = false`) and verify
    // `GraphReactor::evaluate_and_dispatch` automatically reclaims both expired orphan leases!
    let mut lease_cfg =
        MissionConfig::with_single_provider(Arc::new(IdleMockProvider), "mock-lease-reaper");
    lease_cfg.enable_swarm = false;
    lease_cfg.enable_strategist = false;
    lease_cfg.auto_verify_findings = false;
    let lease_handle = MissionEngine::start(lease_broker.clone(), McpRegistry::new(), lease_cfg)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let st = lease_store.read_arc().unwrap();
            if st.intents["int-orphan-reopen"].status == IntentStatus::Open
                && st.intents["int-orphan-exhaust"].status == IntentStatus::Exhausted
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("GraphReactor must auto-reclaim expired orphan Claimed leases");
    lease_handle.stop_and_wait(Duration::from_secs(2)).await;
    {
        let st = lease_store.read_arc().unwrap();
        let reopened = &st.intents["int-orphan-reopen"];
        assert_eq!(reopened.status, IntentStatus::Open);
        assert_eq!(reopened.attempt_count, 2);
        assert!(reopened.claimed_by.is_none());
        assert!(reopened.lease_expires_at_ms.is_none());

        let exhausted = &st.intents["int-orphan-exhaust"];
        assert_eq!(exhausted.status, IntentStatus::Exhausted);
        assert_eq!(exhausted.attempt_count, 4);
        assert!(exhausted.claimed_by.is_none());
        assert!(exhausted.lease_expires_at_ms.is_none());
        assert!(
            exhausted
                .outcome_summary
                .as_deref()
                .is_some_and(|s| s.contains("Exhausted"))
        );
    }

    // =========================================================================
    // 2. `#11` `escalation_tier == 1` Clean Context (`sticky_branch == None`) + `+4` Turn Budget
    // =========================================================================
    let sticky = StickyBranchState {
        intent_id: "int-parent-polluted".into(),
        intent_title: "Prior attempt".into(),
        target: Some(origin.into()),
        primitive_ids: BTreeSet::new(),
        takeaway: "POLLUTED_PRIOR_STICKY_TAKEAWAY".into(),
        recent_calls: vec!["http_request GET /old".into()],
    };
    let mut tier_intent = Intent {
        id: "int-tier1-fresh".into(),
        title: "Fresh-eyes retry".into(),
        description: "Re-evaluate surface cleanly".into(),
        kind: IntentKind::DeepDive,
        target: Some(origin.into()),
        parent_intent_id: Some("int-parent-polluted".into()),
        priority: 100,
        status: IntentStatus::Claimed,
        escalation_tier: 0,
        ..Intent::default()
    };
    assert!(effective_worker_sticky_branch(&tier_intent, Some(&sticky)).is_some());
    assert_eq!(compute_worker_active_turn_budget(&tier_intent, 12, 8), 12);
    let st_snap = lease_store.read_arc().unwrap();
    let evo = EvolutionSnapshot::default_seeded();
    let compiled_t0 = ContextCompiler::compile_worker_turn(
        &st_snap,
        &lease_broker,
        WorkerCompileParams {
            worker_id: "worker-1",
            intent: &tier_intent,
            intent_ws_rel: "intents/int-tier1-fresh",
            evolution: &evo,
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: effective_worker_sticky_branch(&tier_intent, Some(&sticky)),
        },
    );
    let t0_msg = match &compiled_t0.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected user msg, got {other:?}"),
    };
    assert!(t0_msg.contains("[STICKY BRANCH HOT CONTEXT"));
    assert!(t0_msg.contains("POLLUTED_PRIOR_STICKY_TAKEAWAY"));

    tier_intent.escalation_tier = 1;
    assert!(
        effective_worker_sticky_branch(&tier_intent, Some(&sticky)).is_none(),
        "escalation_tier == 1 must suppress sticky_branch for clean Fresh-Eyes context"
    );
    assert_eq!(
        compute_worker_active_turn_budget(&tier_intent, 12, 8),
        16,
        "escalation_tier == 1 must grant +4 Fresh-Eyes bonus turns"
    );
    let compiled_t1 = ContextCompiler::compile_worker_turn(
        &st_snap,
        &lease_broker,
        WorkerCompileParams {
            worker_id: "worker-1",
            intent: &tier_intent,
            intent_ws_rel: "intents/int-tier1-fresh",
            evolution: &evo,
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: effective_worker_sticky_branch(&tier_intent, Some(&sticky)),
        },
    );
    let t1_msg = match &compiled_t1.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected user msg, got {other:?}"),
    };
    assert!(!t1_msg.contains("[STICKY BRANCH HOT CONTEXT"));
    assert!(!t1_msg.contains("POLLUTED_PRIOR_STICKY_TAKEAWAY"));

    tier_intent.fast_settlement_only = true;
    assert_eq!(
        compute_worker_active_turn_budget(&tier_intent, 12, 8),
        2,
        "fast_settlement_only must remain capped at 2 turns even when escalation_tier == 1"
    );

    // =========================================================================
    // 3. `C1` Quiescent `NeedsOperatorReview`: zero background trigger firing until Operator wakes Case
    // =========================================================================
    let c1_store = CaseStore::new(tmp.path().join("case-c1-quiescent"));
    c1_store
        .open_case(
            "case-c1-quiescent",
            "Verify C1 NeedsOperatorReview zero background triggers",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art_seed = c1_store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "recon",
            b"HTTP/1.1 200 OK\r\n\r\nok",
        )
        .unwrap();
    c1_store
        .upsert_intent(
            ActorRole::Runtime,
            "seed",
            Intent {
                id: "int-seed-recon-1".into(),
                title: "Initial recon".into(),
                description: "Baseline recon".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                priority: 100,
                status: IntentStatus::Completed,
                evidence_artifact_hashes: [art_seed.hash.clone()].into(),
                settlement_verdict: Some(SettlementVerdict::ReconMapped {
                    summary: "Mapped public landing".into(),
                    surface_artifact_hashes: [art_seed.hash].into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    c1_store
        .upsert_blocked_edge(
            ActorRole::Runtime,
            "sso-gate",
            BlockedEdge {
                surface_key: format!("POST {origin}/api/sso/login"),
                required_capability: "auth_session".into(),
                reason: "Requires Operator SSO login credentials".into(),
                credential_epoch: 0,
                waived: false,
            },
        )
        .unwrap();

    let (c1_tx, _) = broadcast::channel(64);
    let c1_broker = RuntimeBroker::new(c1_store.clone(), ApprovalHub::new(), c1_tx).unwrap();
    let counting_prov = Arc::new(CountingIdleProvider {
        calls: AtomicUsize::new(0),
    });
    let mut c1_cfg = MissionConfig::with_single_provider(
        Arc::clone(&counting_prov) as Arc<dyn LlmProvider>,
        "mock-c1",
    );
    c1_cfg.enable_swarm = true;
    c1_cfg.enable_strategist = true;
    c1_cfg.auto_verify_findings = false;
    c1_cfg.ablation = AblationSwitches {
        falsification_critic: false,
        ..AblationSwitches::all_on()
    };

    let c1_handle = MissionEngine::start(c1_broker.clone(), McpRegistry::new(), c1_cfg)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let st = c1_store.read_arc().unwrap();
            if st.notes.contains_key(PARTIAL_COMPLETION_GATE_NOTE_ID)
                && st.completion_audit().phase == CaseExecutionPhase::NeedsOperatorReview
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Case must enter NeedsOperatorReview");

    // Wait for any initial inflight task before NeedsOperatorReview to drain, then snapshot counts.
    tokio::time::timeout(Duration::from_secs(3), async {
        while c1_handle.is_any_actor_busy() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let calls_at_quiescence = counting_prov.calls.load(Ordering::SeqCst);
    let msgs_at_quiescence = c1_store.read_arc().unwrap().chat_messages.len();

    // Advance revision with a non-Operator `Runtime` note while in `NeedsOperatorReview`:
    // ZERO LLM calls or duplicate partial banners may fire!
    c1_store
        .record_note(
            ActorRole::Runtime,
            "background-telemetry",
            CognitionNote {
                id: "note-bg-ping".into(),
                kind: NoteKind::Modeling,
                target: Some(origin.into()),
                content: "Non-operator revision tick".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(
        c1_store.read_arc().unwrap().completion_audit().phase,
        CaseExecutionPhase::NeedsOperatorReview
    );
    assert_eq!(
        counting_prov.calls.load(Ordering::SeqCst),
        calls_at_quiescence,
        "NeedsOperatorReview must remain 100% quiescent with zero background LLM calls"
    );
    assert_eq!(
        c1_store.read_arc().unwrap().chat_messages.len(),
        msgs_at_quiescence,
        "NeedsOperatorReview must emit zero duplicate partial convergence banners"
    );

    // Operator sends chat -> advances `last_operator_action_revision`, exits `NeedsOperatorReview`, and wakes Lead!
    c1_handle
        .send_chat("Operator provided guidance: inspect public documentation routes")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if counting_prov.calls.load(Ordering::SeqCst) > calls_at_quiescence {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Operator chat must wake Lead from quiescent NeedsOperatorReview");
    assert!(c1_store.read_arc().unwrap().last_operator_action_revision > 0);

    c1_handle.stop_and_wait(Duration::from_secs(2)).await;
}
