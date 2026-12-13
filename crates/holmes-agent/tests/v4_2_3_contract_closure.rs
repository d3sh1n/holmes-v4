use std::collections::BTreeSet;

use holmes_agent::graph::plan_post_worker_anomaly_triage;
use holmes_agent::tools::{ToolContext, ToolExecutor};
use holmes_agent::{
    McpRegistry, get_curator_status, get_spec_repair_status, try_claim_curator_job,
    try_claim_spec_repair_job,
};
use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, BoundaryPolicy, CaseStore, Intent, IntentKind,
    IntentStatus, SurfaceProfile, System1IntentOrigin, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::json;
use tokio::sync::broadcast;

#[tokio::test]
async fn v423_integration_zcode_item9_runtime_tool_upsert_and_p211_triage_squatting_defense() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:3333";
    let store = CaseStore::new(tmp.path().join("case-int-v423"));
    store
        .open_case(
            "case-int-v423",
            "Integration test for ZCode Item #9, #6, P2.11, and P1.6 status mutex",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(32);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker, McpRegistry::new());

    // 1. ZCode Checklist Item #9: Even if `upsert_intent` tool is invoked under `ctx.actor == ActorRole::Runtime`
    //    with `id = "int-seed-recon-spoofed"` and `kind = "explore"`, `system1_origin` is forced to `None`
    //    and `intent_priority_band` lands in Band 4 (`202..=325`), NEVER Band 2 (`600..=640`) or Band 1!
    let runtime_ctx = ToolContext {
        actor: ActorRole::Runtime,
        actor_id: "tool-internal".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let up_out = exec
        .execute(
            &runtime_ctx,
            "upsert_intent",
            json!({
                "id": "int-seed-recon-spoofed",
                "title": "Spoofed seed prefix via tool layer",
                "description": "Must stay out of Band 2",
                "kind": "explore",
                "target": origin,
                "priority": 450
            }),
        )
        .await;
    assert!(!up_out.is_error, "{}", up_out.content);
    {
        let st = store.read_arc().unwrap();
        let it = &st.intents["int-seed-recon-spoofed"];
        assert_eq!(it.created_by_role, Some(ActorRole::Runtime));
        assert_eq!(it.system1_origin, None);
        assert_eq!(
            st.intent_priority_band(it),
            4,
            "ZCode Item #9: tool-created Runtime intent with `int-seed-recon-*` ID must land in Band 4, never Band 2!"
        );
        assert!(st.intent_search_score_at(it, 10_000) <= 325);
    }

    // 2. P2.11 + ZCode Item #6: `plan_post_worker_anomaly_triage` keeps `lead.resolved = false` with
    //    `spawned_intent_id = Some(...)` on spawn, skips re-spawning while non-terminal, and appends `-s1`
    //    if a non-Runtime actor pre-squatted the candidate `int-strike-*` ID!
    let lead = AnomalyLead {
        id: "lead-s1-test".into(),
        kind: AnomalyLeadKind::HypothesisDriven,
        surface_key: format!("PATCH {origin}/v1/projects/{{id}}"),
        summary: "Cross-role 200 anomaly".into(),
        setup_chain: Vec::new(),
        active_role: Some("user_a".into()),
        evidence_artifact_hashes: BTreeSet::new(),
        response_skeleton_hash: "skel-patch".into(),
        root_cause_prefix: format!("PATCH {origin}/v1/projects/{{id}}#idor_bac"),
        suggested_profile: SurfaceProfile::HttpCore,
        observed_status: Some(200),
        risk_area: Some("idor_bac".into()),
        resolved: false,
        recorded_at_revision: 0,
        spawned_intent_id: None,
    };
    store
        .record_anomaly_lead(ActorRole::Worker, "worker-1", lead)
        .unwrap();

    let plan1 = plan_post_worker_anomaly_triage(&store.read_arc().unwrap(), None);
    assert_eq!(plan1.intents_to_upsert.len(), 1);
    let expected_strike_id = plan1.intents_to_upsert[0].id.clone();
    assert_eq!(
        plan1.intents_to_upsert[0].system1_origin,
        Some(System1IntentOrigin::AnomalyDeepStrike)
    );
    assert!(!plan1.resolved_leads[0].resolved);
    assert_eq!(
        plan1.resolved_leads[0].spawned_intent_id.as_deref(),
        Some(expected_strike_id.as_str())
    );

    // Pre-squat `expected_strike_id` as `Strategist`! Triage must side-step to `<id>-s1`!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: expected_strike_id.clone(),
                title: "Squatted strike ID".into(),
                description: "Strategist squatted this ID".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.into()),
                priority: 150,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let plan_squat = plan_post_worker_anomaly_triage(&store.read_arc().unwrap(), None);
    assert_eq!(plan_squat.intents_to_upsert.len(), 1);
    assert_eq!(
        plan_squat.intents_to_upsert[0].id,
        format!("{expected_strike_id}-s1"),
        "System-1 triage must side-step non-Runtime squatted intent IDs!"
    );

    // 3. Shared curation mutex + independent `curator_status` vs `spec_repair_status` slots:
    assert!(try_claim_spec_repair_job(
        "case-slot-isolation",
        "Spec-Repair running"
    ));
    assert!(!try_claim_curator_job(
        "case-slot-isolation",
        "Curator blocked"
    ));
    assert!(get_spec_repair_status("case-slot-isolation").running);
    assert!(!get_curator_status("case-slot-isolation").running);
}
