//! Holmes v4.6.3 Bypass Broadcast, Unified AmbientWirePipeline, Perimeter Sovereignty & WCP Tests.
//!
//! Covers:
//! - E2E-1..E2E-7 (routing bypass broadcast + Band-1, parser/filter revival + KV-cache invariance,
//!   EgressProxy UA normalization + empty UA preservation, route-scoped window + E7.4 0-token reflex
//!   + AND-2 chaining, CrossTenantStateWrite Band-1 + per-origin cap, rescue sovereignty + HardBlocked,
//!     stale 502 waiver + ban-induced blocked_edge canonicalization).
//! - Gates 1..6 (invalid bypass_proof rejection, privileged op isolation from AmbientWirePipeline,
//!   Verifier negative-control isolation, transient jitter zero-FP, cross-origin isolation, HardBlocked
//!   cooldown preventing retry storms).
//! - WCP 1..12 (sibling sync, candidate restriction, negative-control isolation, origin isolation,
//!   principal/role isolation, config precedence incl. explicit empty UA, consumption receipt outcomes,
//!   revocation propagation + 3-strike auto-revoke + OriginTransportProfile cleanup, rescue sovereignty,
//!   incremental vs cold-rebuild parity, old events.jsonl replay compatibility, no blind replay of
//!   failed non-idempotent POST, and Curator non-merging rule for shared upstream capabilities).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use holmes_kernel::{
    ActorRole, BlockedEdge, BoundaryPolicy, BypassLayer, CapabilityContract, CapabilityFamily,
    CapabilityMaterialRef, CapabilityProofKind, CapabilityVerificationStage, CaseState, CaseStore,
    ConsumptionOutcome, EndpointObservation, EndpointSignal, EvolutionSnapshot, Intent, IntentKind,
    IntentStatus, IpHeaderRotationMode, LedgerEntry, OriginPerimeterState, OriginTransportProfile,
    Primitive, RiskActionClass, RiskTier, SurfaceGateKind, System1IntentOrigin, TargetScope,
    TargetSpec, VerificationOutcome, WireTransformMaterial, WireTransformOp,
};
use holmes_runtime::broker::perimeter_reflex::PerimeterReflexOutcome;
use holmes_runtime::{
    ApprovalHub, DEFAULT_BROWSER_USER_AGENT, EgressProxy, HttpProbeRequest, RuntimeBroker,
    RuntimeEvent,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

use crate::context::{ContextCompiler, WorkerCompileParams};
use crate::engine::AblationSwitches;
use crate::graph::nodes::worker::collect_live_capability_broadcast_lines;
use crate::graph::triggers::{
    evaluate_e2_worker_intent_claim, plan_e75_estate_chain_synthesis,
    run_e75_estate_chain_synthesizer,
};
use crate::mcp::McpRegistry;
use crate::prompts::curator::build_curator_system_prompt;
use crate::tools::{ToolContext, ToolExecutor};

fn make_broker(dir: &std::path::Path) -> (Arc<CaseStore>, RuntimeBroker) {
    let store = Arc::new(CaseStore::new(dir));
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new((*store).clone(), ApprovalHub::new(), tx).unwrap();
    (store, broker)
}

async fn read_http1_req(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 128 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + cl {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body =
        String::from_utf8_lossy(&buf[header_end..(header_end + cl).min(buf.len())]).to_string();
    Some((head, body))
}

fn header_value_ci(head: &str, key: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(key)
            .then(|| v.trim().to_string())
    })
}

fn has_header_ci(head: &str, key: &str) -> bool {
    head.lines().skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(key))
    })
}

fn send_json_resp(status_line: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status_line}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn seed_artifact(store: &CaseStore, label: &str) -> BTreeSet<String> {
    let meta = store
        .store_artifact(
            ActorRole::Runtime,
            "test-seed",
            "text/plain",
            label,
            format!("seed-evidence:{label}").as_bytes(),
        )
        .unwrap();
    BTreeSet::from([meta.hash])
}

fn cold_replay_case_dir(dir: &std::path::Path) -> CaseState {
    let raw = std::fs::read_to_string(dir.join("events.jsonl")).unwrap();
    let mut state = CaseState::default();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let entry: LedgerEntry = serde_json::from_str(line).unwrap();
        state.apply_replay_with_raw(&entry, Some(line)).unwrap();
    }
    state
}

#[tokio::test]
async fn test_e2e1_routing_bypass_candidate_gate_verify_broadcast_and_band1() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Some((head, _)) = read_http1_req(&mut s).await else {
                    return;
                };
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = if path.starts_with("/public/..;/admin/metrics")
                    || path.starts_with("/public/admin/metrics")
                    || path.ends_with("/admin/metrics%2e")
                    || path == "/admin/metrics/"
                {
                    send_json_resp("200 OK", "{\"metrics\":\"exposed\"}")
                } else if path == "/admin/metrics" || path == "/admin/users" {
                    send_json_resp("403 Forbidden", "{\"err\":\"acl_denied\"}")
                } else {
                    send_json_resp("200 OK", "{\"ok\":true}")
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    store
        .open_case(
            "case-e2e1",
            "Verify routing bypass broadcast",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    // Seed blocked /admin/metrics (403), sibling blocked /admin/users (403), and bypassed /admin/metrics/ (200).
    let r_blk = broker
        .http_request(
            ActorRole::Worker,
            "worker-a",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/admin/metrics"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r_blk.status, 403);
    let r_other_blk = broker
        .http_request(
            ActorRole::Worker,
            "worker-a",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/admin/users"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r_other_blk.status, 403);
    let r_ok = broker
        .http_request(
            ActorRole::Worker,
            "worker-a",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/admin/metrics/"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status, 200);

    // Worker A submits record_primitive with bypass_proof -> must stage as Candidate (NEVER auto-Verified).
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx_a = ToolContext::new(ActorRole::Worker, "worker-a", None);
    let res = exec
        .execute(
            &ctx_a,
            "record_primitive",
            json!({
                "id": "prim-slash-bypass",
                "kind": "path_normalization_bypass",
                "target": origin,
                "summary": "Trailing slash bypasses /admin gateway ACL",
                "artifact_hashes": [r_blk.artifact_hash, r_ok.artifact_hash],
                "verified": true,
                "bypass_proof": {
                    "blocked_artifact_hash": r_blk.artifact_hash,
                    "bypassed_artifact_hash": r_ok.artifact_hash,
                    "bypass_layer": "routing_and_acl",
                    "wire_ops": [{
                        "op_kind": "rewrite_path",
                        "rewrite": { "mode": "append_suffix", "suffix": "/" }
                    }],
                    "tactical_recipe": "Append trailing '/' on /admin/* endpoints"
                }
            }),
        )
        .await;
    assert!(!res.is_error, "record_primitive failed: {}", res.content);

    // WCP #2: Candidate must NOT broadcast, wake intents, or enter Band 1.
    let st_cand = store.read_arc().unwrap();
    let cc_cand = &st_cand.capability_contracts["prim-slash-bypass"];
    assert_eq!(
        cc_cand.effective_stage(),
        CapabilityVerificationStage::Candidate
    );
    assert!(!cc_cand.verified);
    let mut seen_b = BTreeSet::new();
    let target_origins = BTreeSet::from([origin.clone()]);
    assert!(
        collect_live_capability_broadcast_lines(&st_cand, &target_origins, &mut seen_b, 1_000)
            .is_empty(),
        "Candidate capability must never broadcast to sibling workers"
    );
    let agent_chain = Intent {
        id: "int-agent-chain".into(),
        title: "Agent chain on /admin/users".into(),
        description: "Test trailing slash".into(),
        kind: IntentKind::Chain,
        target: Some(format!("{origin}/admin/users")),
        priority: 150,
        status: IntentStatus::Open,
        source_primitive_ids: BTreeSet::from(["prim-slash-bypass".into()]),
        ..Intent::default()
    };
    assert_eq!(
        st_cand.intent_priority_band(&agent_chain),
        3,
        "Candidate capability must NOT elevate Chain intent to Band 1"
    );

    // Run deterministic 0-token single-variable verifier -> promotes Candidate to Verified.
    assert!(
        broker
            .verify_candidate_capability_contract("prim-slash-bypass")
            .await
    );
    let st_ver = store.read_arc().unwrap();
    assert_eq!(
        st_ver.capability_contracts["prim-slash-bypass"].effective_stage(),
        CapabilityVerificationStage::Verified
    );

    // Gate 2: RewritePath is NOT safe for ambient mounting -> bare low-priv request stays 403!
    assert!(!st_ver.capability_contracts["prim-slash-bypass"].is_safe_ambient_perimeter());
    let bare = broker
        .http_request(
            ActorRole::Worker,
            "worker-b",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/admin/metrics"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        bare.status, 403,
        "RoutingAndAcl RewritePath must never mount ambiently onto unrelated requests"
    );

    // WCP #1: Sibling Worker B receives live broadcast once (and is deduped on next turn).
    let lines =
        collect_live_capability_broadcast_lines(&st_ver, &target_origins, &mut seen_b, 2_000);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("prim-slash-bypass"));
    assert!(lines[0].contains("auto_mounted=false"));
    assert!(
        collect_live_capability_broadcast_lines(&st_ver, &target_origins, &mut seen_b, 3_000)
            .is_empty()
    );

    // WCP #3 / BP3: Agent-authored Chain & E7.5 synthesized chain enter Band 1 (>= 735 / >= 745).
    assert_eq!(st_ver.intent_priority_band(&agent_chain), 1);
    assert!(st_ver.intent_search_score_at(&agent_chain, 3_000) >= 735);
    let planned = plan_e75_estate_chain_synthesis(&st_ver, &broker);
    let e75_unblock = planned
        .iter()
        .find(|i| i.id.starts_with("int-e75-unblock-"))
        .expect("E7.5 must synthesize Band-1 unblock intent for sibling 403 route");
    assert_eq!(
        e75_unblock.system1_origin,
        Some(System1IntentOrigin::VerifiedBypassChain)
    );
    assert_eq!(st_ver.intent_priority_band(e75_unblock), 1);
    assert!(st_ver.intent_search_score_at(e75_unblock, 3_000) >= 745);

    // WCP #4: Origin-level (principal = None) contract survives credential_epoch bump!
    store
        .record_primitive(
            ActorRole::Runtime,
            "runtime",
            Primitive {
                id: "prim-auth-fresh".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "fresh user session".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let st_ep = store.read_arc().unwrap();
    assert!(st_ep.credential_epoch >= 1);
    assert!(
        st_ep.capability_contracts["prim-slash-bypass"].is_usable_at(st_ep.credential_epoch, 4_000)
    );

    // Gate 1: Reject invalid bypass_proof (no status transition or missing artifact or cross-origin).
    let bad_same = exec
        .execute(
            &ctx_a,
            "record_primitive",
            json!({
                "id": "prim-bad-proof",
                "kind": "path_normalization_bypass",
                "target": origin,
                "summary": "fake bypass",
                "artifact_hashes": [r_blk.artifact_hash],
                "bypass_proof": {
                    "blocked_artifact_hash": r_blk.artifact_hash,
                    "bypassed_artifact_hash": r_other_blk.artifact_hash,
                    "bypass_layer": "routing_and_acl"
                }
            }),
        )
        .await;
    assert!(
        bad_same.is_error,
        "403 -> 403 must be rejected as non-transition"
    );
    assert!(
        !store
            .read_arc()
            .unwrap()
            .primitives
            .contains_key("prim-bad-proof")
    );

    // Explicit intent mounting `prim-slash-bypass` applies RewritePath and gets 200 + Applied receipt!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead",
            Intent {
                id: "int-chain-metrics".into(),
                title: "Chain metrics".into(),
                description: "Apply slash rewrite".into(),
                kind: IntentKind::Chain,
                target: Some(format!("{origin}/admin/metrics")),
                priority: 150,
                status: IntentStatus::Open,
                source_primitive_ids: BTreeSet::from(["prim-slash-bypass".into()]),
                ..Intent::default()
            },
        )
        .unwrap();
    let chained = broker
        .http_request(
            ActorRole::Worker,
            "worker-b",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/admin/metrics"),
                intent_id: Some("int-chain-metrics".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(chained.status, 200);
    let st_rec = store.read_arc().unwrap();
    let rec = &st_rec.executions[&chained.execution_id];
    assert_eq!(rec.capability_receipts.len(), 1);
    assert_eq!(
        rec.capability_receipts[0].capability_id,
        "prim-slash-bypass"
    );
    assert_eq!(
        rec.capability_receipts[0].outcome,
        ConsumptionOutcome::Applied
    );
}

#[tokio::test]
async fn test_e2e2_parser_filter_revival_and_kv_cache_prefix_invariance() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    let origin = "http://127.0.0.1:41999".to_string();
    store
        .open_case(
            "case-e2e2",
            "Verify parser bypass wakeup & KV cache invariance",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let parked = Intent {
        id: "int-upload-415".into(),
        title: "Upload endpoint check".into(),
        description: "Test /api/import".into(),
        kind: IntentKind::DeepDive,
        target: Some(format!("{origin}/api/import")),
        domain_cell: Some("/api/import".into()),
        priority: 130,
        status: IntentStatus::Parked,
        required_capabilities: BTreeSet::from(["parser_or_filter_bypass".into()]),
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead", parked.clone())
        .unwrap();

    // Compile Worker turn BEFORE capability unlock to capture `canonical_prefix_content_hash`.
    let evo = EvolutionSnapshot::default_seeded();
    let st_before = store.read_arc().unwrap();
    let compiled_before = ContextCompiler::compile_worker_turn(
        &st_before,
        &broker,
        WorkerCompileParams {
            worker_id: "worker-1",
            intent: &parked,
            intent_ws_rel: "scratch/int-upload-415",
            evolution: &evo,
            max_mounted_playbooks: 0,
            ablation: AblationSwitches::default(),
            appendix: None,
            sticky_branch: None,
        },
    );
    assert!(
        !compiled_before
            .dynamic_delta_block
            .contains("[ACTIVE ORIGIN BYPASSES & CAPABILITY CONTRACTS]")
    );

    // Record a 415 FilterOrValidatorGate observation and bind a verified ParserAndFilter contract.
    store
        .append_latest(
            ActorRole::Runtime,
            "runtime",
            holmes_kernel::Event::EndpointsObserved {
                observations: vec![EndpointObservation {
                    method: "POST".into(),
                    origin: origin.clone(),
                    path: "/api/import".into(),
                    path_template: "/api/import".into(),
                    operation: "*".into(),
                    role: "none".into(),
                    vector: String::new(),
                    status: Some(415),
                    signal: EndpointSignal::ClientError,
                    content_type: None,
                    body_len: 0,
                    actor: ActorRole::Worker,
                    execution_id: None,
                    artifact_hash: None,
                    intent_id: Some("int-upload-415".into()),
                    attempt_id: None,
                    on_wire: true,
                    observed_at_ms: 1_000,
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    explicit_ban_signature: false,
                }],
                source: "runtime".into(),
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().surface_block_records[&format!("{origin}|POST|/api/import")]
            .gate_kind,
        SurfaceGateKind::FilterOrValidatorGate
    );

    store
        .record_primitive(
            ActorRole::Runtime,
            "runtime",
            Primitive {
                id: "prim-ct-poly".into(),
                kind: "parser_or_filter_bypass".into(),
                target: origin.clone(),
                summary: "Use application/merge-patch+json".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let mut cc = CapabilityContract::new(
        CapabilityFamily::Custom("parser_or_filter_bypass".into()),
        TargetScope::ExactOrigin {
            origin: origin.clone(),
            path_prefix: None,
        },
        BTreeMap::new(),
        Some(CapabilityMaterialRef::WireTransform {
            material: Box::new(WireTransformMaterial {
                source_finding_id: "prim-ct-poly".into(),
                anchor_artifact_hash: None,
                ops: vec![WireTransformOp::OverrideMethodOrContentType {
                    wire_method: None,
                    override_header: None,
                    content_type: Some("application/merge-patch+json".into()),
                }],
            }),
        }),
        true,
        0,
        None,
    );
    cc.layer = Some(BypassLayer::ParserAndFilter);
    cc.verification_stage = Some(CapabilityVerificationStage::Verified);
    cc.proof_kind = Some(CapabilityProofKind::ControlledSingleVariable);
    cc.tactical_recipe = Some("Send Content-Type: application/merge-patch+json".into());
    store
        .bind_capability_contract(ActorRole::Runtime, "runtime", "prim-ct-poly", cc)
        .unwrap();

    let st_after = store.read_arc().unwrap();
    let woken = &st_after.intents["int-upload-415"];
    assert_eq!(
        woken.status,
        IntentStatus::Open,
        "Parked 415 intent must auto-wake"
    );
    assert!(woken.source_primitive_ids.contains("prim-ct-poly"));

    let compiled_after = ContextCompiler::compile_worker_turn(
        &st_after,
        &broker,
        WorkerCompileParams {
            worker_id: "worker-1",
            intent: woken,
            intent_ws_rel: "scratch/int-upload-415",
            evolution: &evo,
            max_mounted_playbooks: 0,
            ablation: AblationSwitches::default(),
            appendix: None,
            sticky_branch: None,
        },
    );
    assert_eq!(
        compiled_before
            .prefix_cache_key
            .canonical_prefix_content_hash,
        compiled_after
            .prefix_cache_key
            .canonical_prefix_content_hash,
        "KV-cache stable_prefix_block hash must remain 100% invariant when dynamic capabilities unlock"
    );
    assert!(
        compiled_after
            .dynamic_delta_block
            .contains("[ACTIVE ORIGIN BYPASSES & CAPABILITY CONTRACTS]")
    );
    assert!(compiled_after.dynamic_delta_block.contains("prim-ct-poly"));
}

#[tokio::test]
async fn test_e2e3_egress_proxy_ua_normalization_empty_ua_and_origin_isolation() {
    type SeenProxyRow = (String, Option<String>, Option<String>, bool);
    let seen_a: Arc<Mutex<Vec<SeenProxyRow>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_srv = Arc::clone(&seen_a);
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_a = format!(
        "http://127.0.0.1:{}",
        listener_a.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_a.accept().await {
            let log = Arc::clone(&seen_a_srv);
            tokio::spawn(async move {
                let Some((head, _)) = read_http1_req(&mut s).await else {
                    return;
                };
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                log.lock().unwrap().push((
                    path,
                    header_value_ci(&head, "user-agent"),
                    header_value_ci(&head, "x-forwarded-for"),
                    has_header_ci(&head, "user-agent"),
                ));
                let _ = s
                    .write_all(send_json_resp("200 OK", "{\"ok\":true}").as_bytes())
                    .await;
            });
        }
    });

    let seen_b_xff: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b_srv = Arc::clone(&seen_b_xff);
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_b = format!(
        "http://127.0.0.1:{}",
        listener_b.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_b.accept().await {
            let log = Arc::clone(&seen_b_srv);
            tokio::spawn(async move {
                let Some((head, _)) = read_http1_req(&mut s).await else {
                    return;
                };
                log.lock()
                    .unwrap()
                    .push(header_value_ci(&head, "x-forwarded-for"));
                let _ = s
                    .write_all(send_json_resp("200 OK", "{\"ok\":true}").as_bytes())
                    .await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path());
    store
        .open_case(
            "case-e2e3",
            "Verify proxy UA normalization & empty UA & cross-origin isolation",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin_a.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: origin_b.clone(),
                    notes: None,
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();
    // Mount OriginTransportProfile ONLY on Origin A.
    store
        .upsert_origin_transport_profile(
            ActorRole::Operator,
            "operator",
            OriginTransportProfile {
                origin: origin_a.clone(),
                pinned_user_agent: None,
                default_headers: BTreeMap::new(),
                ip_header_strategy: IpHeaderRotationMode::PerRequestFreshIpv4 {
                    header_name: "X-Forwarded-For".into(),
                },
                min_pacing_ms: None,
                anchor_artifact_hash: None,
                bound_primitive_id: None,
                updated_at_revision: 0,
            },
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let proxy = EgressProxy::start(store.clone(), ApprovalHub::new(), tx)
        .await
        .unwrap();
    let proxy_auth_hdr = proxy
        .auth_token()
        .map(|tok| {
            let b64 = b64_std(format!("holmes:{tok}").as_bytes());
            format!("Proxy-Authorization: Basic {b64}\r\n")
        })
        .unwrap_or_default();

    let send_via_proxy = |url: &str, ua_line: &str| {
        let addr = proxy.addr();
        let auth = proxy_auth_hdr.clone();
        let req_str = format!(
            "GET {url} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}{ua_line}Connection: close\r\n\r\n"
        );
        async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req_str.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp).await;
            String::from_utf8_lossy(&resp).to_string()
        }
    };

    assert!(
        send_via_proxy(&format!("{origin_a}/cli"), "User-Agent: curl/8.5.0\r\n")
            .await
            .contains("200 OK")
    );
    assert!(
        send_via_proxy(
            &format!("{origin_a}/custom"),
            "User-Agent: MyCustomProbe/1.0\r\n"
        )
        .await
        .contains("200 OK")
    );
    assert!(
        send_via_proxy(&format!("{origin_a}/empty"), "User-Agent: \r\n")
            .await
            .contains("200 OK")
    );
    // Gate 5 / WCP #4: Origin B must NOT receive Origin A's X-Forwarded-For rotation!
    assert!(
        send_via_proxy(&format!("{origin_b}/iso"), "User-Agent: curl/8.5.0\r\n")
            .await
            .contains("200 OK")
    );

    let log_a = seen_a.lock().unwrap().clone();
    assert_eq!(log_a.len(), 3);
    assert_eq!(log_a[0].1.as_deref(), Some(DEFAULT_BROWSER_USER_AGENT));
    assert!(
        log_a[0].2.is_some(),
        "Origin A profile IP header must be injected by proxy"
    );
    assert_eq!(log_a[1].1.as_deref(), Some("MyCustomProbe/1.0"));
    assert!(
        log_a[2].3,
        "Explicit empty User-Agent header must stay present"
    );
    assert_eq!(
        log_a[2].1.as_deref(),
        Some(""),
        "Explicit empty User-Agent must not be overwritten"
    );

    let log_b = seen_b_xff.lock().unwrap().clone();
    assert_eq!(log_b.len(), 1);
    assert!(
        log_b[0].is_none(),
        "Origin A transport profile must NEVER leak to Origin B"
    );
    proxy.shutdown();
}

#[tokio::test]
async fn test_e2e4_route_scoped_window_e74_reflex_jitter_gate_and_verifier_isolation() {
    let blocked_mode = Arc::new(AtomicUsize::new(0)); // 0 = open, 1 = ban w/ XFF bypass, 2 = transient jitter (flip open on Probe -1)
    let xff_hits = Arc::new(AtomicUsize::new(0));
    let mode_srv = Arc::clone(&blocked_mode);
    let xff_srv = Arc::clone(&xff_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mode = Arc::clone(&mode_srv);
            let xh = Arc::clone(&xff_srv);
            tokio::spawn(async move {
                let Some((head, _)) = read_http1_req(&mut s).await else {
                    return;
                };
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/health" {
                    let _ = s
                        .write_all(send_json_resp("200 OK", "{\"ok\":true}").as_bytes())
                        .await;
                    return;
                }
                let m = mode.load(Ordering::SeqCst);
                let has_xff =
                    header_value_ci(&head, "x-forwarded-for").is_some_and(|v| !v.is_empty());
                if m == 1 && !has_xff {
                    let _ = s
                        .write_all(
                            send_json_resp(
                                "403 Forbidden",
                                "{\"type\":\"ban\",\"message\":\"Temporarily banned\"}",
                            )
                            .as_bytes(),
                        )
                        .await;
                    return;
                }
                if m == 2 {
                    if has_xff {
                        xh.fetch_add(1, Ordering::SeqCst);
                    } else if xh.load(Ordering::SeqCst) == 0 {
                        let _ = s
                            .write_all(
                                send_json_resp("403 Forbidden", "{\"type\":\"ban\"}").as_bytes(),
                            )
                            .await;
                        return;
                    }
                }
                let _ = s
                    .write_all(send_json_resp("200 OK", "{\"data\":\"SECRET_OK\"}").as_bytes())
                    .await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    store
        .open_case(
            "case-e2e4",
            "Verify route-scoped window, E7.4 reflex, jitter gate & Verifier isolation",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    // Seed prior working routes.
    for p in ["/api/one", "/api/two"] {
        assert_eq!(
            broker
                .http_request(
                    ActorRole::Worker,
                    "w1",
                    HttpProbeRequest {
                        method: "GET".into(),
                        url: format!("{origin}{p}"),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .status,
            200
        );
    }

    // Enable ban and interleave `GET /health -> 200` between blocked routes -> window MUST NOT reset!
    blocked_mode.store(1, Ordering::SeqCst);
    assert_eq!(
        broker
            .http_request(
                ActorRole::Worker,
                "w1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin}/api/one"),
                    ..Default::default()
                }
            )
            .await
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        broker
            .http_request(
                ActorRole::Worker,
                "w2",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin}/health"),
                    ..Default::default()
                }
            )
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        broker
            .http_request(
                ActorRole::Worker,
                "w1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin}/api/two"),
                    ..Default::default()
                }
            )
            .await
            .unwrap()
            .status,
        403
    );
    assert!(
        matches!(
            store
                .read_arc()
                .unwrap()
                .origin_perimeter_states
                .get(&origin),
            Some(OriginPerimeterState::Blocked { .. })
        ),
        "Exempt GET /health -> 200 must not clear route-scoped block window or prevent ban fast-trip"
    );

    // Run E7.4 0-token reflex -> verifies X-Forwarded-For, unblocks origin, mounts profile, proposes CWE-290.
    let out = broker
        .run_deterministic_perimeter_unblock_reflex(&origin, 0)
        .await;
    let (hdr, prim_id, fid) = match out {
        PerimeterReflexOutcome::BypassVerified {
            header_name,
            primitive_id,
            finding_id,
            ..
        } => (
            header_name,
            primitive_id,
            finding_id.expect("expected CWE-290 finding"),
        ),
        other => panic!("expected BypassVerified, got {other:?}"),
    };
    assert_eq!(hdr, "X-Forwarded-For");
    let st_ok = store.read_arc().unwrap();
    assert!(st_ok.origin_perimeter_states[&origin].is_clear());
    assert_eq!(
        st_ok.origin_transport_profiles[&origin]
            .bound_primitive_id
            .as_deref(),
        Some(prim_id.as_str())
    );

    // Gate 3: While global ambient XFF rotation is active, Verifier replays the CWE-290 finding's
    // negative control cleanly (suppress_ambient_headers prevents ambient XFF backfill -> 403 -> Verified!).
    let rec = broker
        .run_verification("verifier-1", None, &fid)
        .await
        .unwrap();
    assert_eq!(
        rec.outcome,
        VerificationOutcome::Verified,
        "Negative control must not be polluted by ambient XFF rotation: {}",
        rec.summary
    );

    // E2E-4 AND-2 auto-link: proposing a downstream finding on the IpOrRateGate surface links `prim_id`!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let down_resp = broker
        .http_request(
            ActorRole::Worker,
            "w2",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/one"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(down_resp.status, 200);
    let prop = exec
        .execute(
            &ToolContext::new(ActorRole::Worker, "w2", None),
            "propose_finding",
            json!({
                "id": "f-downstream-one",
                "title": "Exposed data on /api/one",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": format!("{origin}/api/one"),
                "summary": "Unauthenticated read of /api/one",
                "impact": "Data disclosure",
                "artifact_hashes": [down_resp.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/one"),
                    "expect_status": 200,
                    "expect_body_contains": "SECRET_OK"
                }
            }),
        )
        .await;
    assert!(!prop.is_error, "{}", prop.content);
    let st_down = store.read_arc().unwrap();
    assert!(
        st_down.findings["f-downstream-one"]
            .primitive_ids
            .contains(&prim_id),
        "Downstream finding on IpOrRateGate surface must auto-link active AmbientPerimeter primitive"
    );

    // Gate 4: Transient jitter (Probe -1 flips to 200) clears state with ZERO new CWE-290 finding!
    let tmp_j = tempfile::tempdir().unwrap();
    let (store_j, broker_j) = make_broker(tmp_j.path());
    store_j
        .open_case(
            "case-jitter",
            "Verify jitter gate",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    blocked_mode.store(2, Ordering::SeqCst);
    xff_hits.store(0, Ordering::SeqCst);
    store_j
        .update_origin_perimeter_state(
            ActorRole::Runtime,
            "test",
            &origin,
            OriginPerimeterState::Blocked {
                detected_at_revision: 1,
                status_code: 403,
                sample_artifact_hash: None,
                affected_paths: BTreeSet::from(["/api/one".into()]),
                reason: None,
                reflex_exhausted: false,
            },
        )
        .unwrap();
    let j_out = broker_j
        .run_deterministic_perimeter_unblock_reflex(&origin, 1)
        .await;
    assert!(matches!(
        j_out,
        PerimeterReflexOutcome::TransientJitterCleared { .. }
    ));
    let st_j = store_j.read_arc().unwrap();
    assert!(st_j.origin_perimeter_states[&origin].is_clear());
    assert!(
        st_j.findings.is_empty(),
        "Transient jitter must produce zero findings"
    );
}

#[tokio::test]
async fn test_e2e5_e2e6_e2e7_band1_cap_sovereignty_hardblock_502_and_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    let origin = "http://127.0.0.1:42001".to_string();
    let policy = BoundaryPolicy {
        max_concurrent_workers: 4,
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            "case-e2e567",
            "Verify Band-1, caps, sovereignty, 502 waiver, revocation & parity",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    // E2E-6: Exhausted Blocked wave spawns wave-scoped rescue intent (priority 245, Band 1 score 795).
    store
        .update_origin_perimeter_state(
            ActorRole::Runtime,
            "test",
            &origin,
            OriginPerimeterState::Diagnosing {
                detected_at_revision: 5,
                status_code: 403,
                sample_artifact_hash: None,
                affected_paths: BTreeSet::from(["/api/messages".into()]),
                reason: Some("ban".into()),
                reflex_exhausted: true,
                diagnostic_epoch: 1,
            },
        )
        .unwrap();
    let spawned = run_e75_estate_chain_synthesizer(&broker);
    let rescue_id = spawned
        .iter()
        .find(|id| id.starts_with("int-perimeter-unblock-") && id.ends_with("-r5"))
        .expect("expected wave-scoped rescue intent")
        .clone();
    let st_r = store.read_arc().unwrap();
    let rescue = &st_r.intents[&rescue_id];
    assert_eq!(rescue.priority, 245);
    assert_eq!(
        rescue.system1_origin,
        Some(System1IntentOrigin::PerimeterCircuitBreaker)
    );
    assert_eq!(st_r.intent_priority_band(rescue), 1);
    assert_eq!(st_r.intent_search_score_at(rescue, 10_000), 795);

    // Strategist is hard-blocked from pruning/parking/merging active PerimeterCircuitBreaker!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let strat_res = exec
        .execute(
            &ToolContext::new(ActorRole::Strategist, "strategist-1", None),
            "govern_existing_intent",
            json!({ "id": rescue_id, "status": "pruned", "reason": "stale" }),
        )
        .await;
    assert!(
        strat_res.is_error,
        "Strategist must be blocked from pruning active rescue intent"
    );

    // WCP #9: If Operator prunes it with attempt_count == 0, E7.5 respawns a fresh -w2 ID (no deadlock!).
    let mut op_pruned = rescue.clone();
    op_pruned.status = IntentStatus::Pruned;
    op_pruned.attempt_count = 0;
    store
        .upsert_intent(ActorRole::Operator, "op", op_pruned)
        .unwrap();
    let respawned = run_e75_estate_chain_synthesizer(&broker);
    let rescue_w2 = respawned
        .iter()
        .find(|id| id.ends_with("-r5-w2"))
        .expect("attempt_count=0 pruned rescue intent must respawn with -w2")
        .clone();

    // Gate 6: Once a rescue intent finishes terminally with attempt_count >= 1, origin enters HardBlocked cooldown.
    let mut done_w2 = store.read_arc().unwrap().intents[&rescue_w2].clone();
    done_w2.status = IntentStatus::Exhausted;
    done_w2.attempt_count = 1;
    store
        .upsert_intent(ActorRole::Runtime, "worker-1", done_w2)
        .unwrap();
    let none_after = run_e75_estate_chain_synthesizer(&broker);
    assert!(
        none_after.is_empty(),
        "HardBlocked must prevent respawn storm"
    );
    assert!(matches!(
        store.read_arc().unwrap().origin_perimeter_states.get(&origin),
        Some(OriginPerimeterState::HardBlocked { cooldown_until_ms, .. }) if *cooldown_until_ms > 0
    ));

    // Clear origin to test E2E-5 (per-origin chain concurrency cap <= 2) & E2E-7 (502 + ban canonicalization).
    store
        .update_origin_perimeter_state(
            ActorRole::Operator,
            "op",
            &origin,
            OriginPerimeterState::Clear,
        )
        .unwrap();
    for i in 1..=3 {
        let mut it = Intent {
            id: format!("int-chain-cap-{i}"),
            title: format!("Chain {i}"),
            description: "Chain test".into(),
            kind: IntentKind::Chain,
            target: Some(format!("{origin}/api/c{i}")),
            priority: 150,
            status: if i <= 2 {
                IntentStatus::Claimed
            } else {
                IntentStatus::Open
            },
            claimed_by: if i <= 2 {
                Some(format!("worker-{i}"))
            } else {
                None
            },
            lease_expires_at_ms: if i <= 2 { Some(99_999) } else { None },
            ..Intent::default()
        };
        if i <= 2 {
            it.active_attempt_id = Some(format!("att-{i}"));
        }
        store
            .upsert_intent(ActorRole::Runtime, "runtime", it)
            .unwrap();
    }
    let st_cap = store.read_arc().unwrap();
    let pick = evaluate_e2_worker_intent_claim(&st_cap, "worker-3", None, false, 10_000);
    assert!(
        pick.as_ref().is_none_or(|(p, _)| p.id != "int-chain-cap-3"),
        "Per-origin concurrent Chain cap min(2, exploit_and_chain_cap) must hold"
    );

    // E2E-7(a): Stale 502 blocked_edge & parked intent waived after 3 consecutive 200..=499 responses.
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            holmes_kernel::Event::BlockedEdgeUpserted {
                edge: BlockedEdge {
                    surface_key: format!("GET {origin}/api/items"),
                    required_capability: "target_unreachable_502".into(),
                    reason: "HTTP 502 bad gateway".into(),
                    credential_epoch: 0,
                    waived: false,
                },
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-parked-502".into(),
                title: "Items".into(),
                description: "Check items".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin}/api/items")),
                priority: 120,
                status: IntentStatus::Parked,
                required_capabilities: BTreeSet::from(["target_unreachable_502".into()]),
                ..Intent::default()
            },
        )
        .unwrap();
    for step in 0..3 {
        store
            .append_latest(
                ActorRole::Runtime,
                "runtime",
                holmes_kernel::Event::EndpointsObserved {
                    observations: vec![EndpointObservation {
                        method: "GET".into(),
                        origin: origin.clone(),
                        path: format!("/api/live-{step}"),
                        path_template: format!("/api/live-{step}"),
                        operation: "*".into(),
                        role: "none".into(),
                        vector: String::new(),
                        status: Some(200),
                        signal: EndpointSignal::Allowed,
                        content_type: None,
                        body_len: 2,
                        actor: ActorRole::Worker,
                        execution_id: None,
                        artifact_hash: None,
                        intent_id: None,
                        attempt_id: None,
                        on_wire: true,
                        observed_at_ms: 2_000 + step,
                        req_header_names: BTreeSet::new(),
                        req_body_keys: BTreeSet::new(),
                        response_envelope_deny_hint: false,
                        envelope_verdict: None,
                        business_code: None,
                        explicit_ban_signature: false,
                    }],
                    source: "runtime".into(),
                },
            )
            .unwrap();
    }
    let st_502 = store.read_arc().unwrap();
    assert!(st_502.blocked_edges[&format!("GET {origin}/api/items")].waived);
    assert_eq!(st_502.intents["int-parked-502"].status, IntentStatus::Open);

    // E2E-7(b): Ban-induced auth_session blocked_edge canonicalizes to client_identity_or_filter_bypass.
    store
        .record_primitive(
            ActorRole::Runtime,
            "runtime",
            Primitive {
                id: "prim-auth-user1".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "active user1".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let cur_ep = store.read_arc().unwrap().credential_epoch;
    store
        .append_latest(
            ActorRole::Worker,
            "w1",
            holmes_kernel::Event::BlockedEdgeUpserted {
                edge: BlockedEdge {
                    surface_key: format!("POST {origin}/api/chat"),
                    required_capability: "auth_session".into(),
                    reason: "HTTP 403: Your account has been banned / rate limit exceeded".into(),
                    credential_epoch: cur_ep,
                    waived: false,
                },
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().blocked_edges[&format!("POST {origin}/api/chat")]
            .required_capability,
        "client_identity_or_filter_bypass"
    );

    // WCP #8: 3 consecutive AppliedButBlocked receipts auto-revoke capability & clean up OriginTransportProfile!
    store
        .record_primitive(
            ActorRole::Runtime,
            "runtime",
            Primitive {
                id: "prim-rev-test".into(),
                kind: "client_identity_bypass".into(),
                target: origin.clone(),
                summary: "test".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let mut rev_cc = CapabilityContract::new(
        CapabilityFamily::ClientIdentityOrFilterBypass,
        TargetScope::ExactOrigin {
            origin: origin.clone(),
            path_prefix: None,
        },
        BTreeMap::new(),
        Some(CapabilityMaterialRef::WireTransform {
            material: Box::new(WireTransformMaterial {
                source_finding_id: "prim-rev-test".into(),
                anchor_artifact_hash: None,
                ops: vec![WireTransformOp::InjectHeaders {
                    headers: BTreeMap::from([("X-Forwarded-For".into(), "{{random_ipv4}}".into())]),
                }],
            }),
        }),
        true,
        cur_ep,
        None,
    );
    rev_cc.layer = Some(BypassLayer::AmbientPerimeter);
    rev_cc.verification_stage = Some(CapabilityVerificationStage::Verified);
    store
        .bind_capability_contract(ActorRole::Runtime, "runtime", "prim-rev-test", rev_cc)
        .unwrap();
    store
        .upsert_origin_transport_profile(
            ActorRole::Operator,
            "op",
            OriginTransportProfile {
                origin: origin.clone(),
                pinned_user_agent: None,
                default_headers: BTreeMap::new(),
                ip_header_strategy: IpHeaderRotationMode::PerRequestFreshIpv4 {
                    header_name: "X-Forwarded-For".into(),
                },
                min_pacing_ms: None,
                anchor_artifact_hash: None,
                bound_primitive_id: Some("prim-rev-test".into()),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    for i in 1..=3 {
        store
            .record_execution(holmes_kernel::ExecutionRecord {
                id: format!("exec-rev-{i}"),
                actor: ActorRole::Worker,
                actor_id: "w1".into(),
                tool: "http_request".into(),
                target: Some("127.0.0.1".into()),
                args_preview: format!("GET {origin}/api/p"),
                status: holmes_kernel::ExecutionStatus::Succeeded,
                exit_code: Some(403),
                artifact_hashes: BTreeSet::new(),
                started_at_ms: 5_000 + i,
                finished_at_ms: Some(5_000 + i),
                intent_id: None,
                attempt_id: None,
                error: None,
                endpoint: None,
                intel_usage: None,
                denial_kind: None,
                capability_receipts: vec![holmes_kernel::CapabilityConsumptionReceipt {
                    capability_id: "prim-rev-test".into(),
                    attempt_id: None,
                    execution_id: format!("exec-rev-{i}"),
                    transform_hash: "abc".into(),
                    outcome: ConsumptionOutcome::AppliedButBlocked,
                    error: None,
                }],
            })
            .unwrap();
    }
    let st_rev = store.read_arc().unwrap();
    assert_eq!(
        st_rev.capability_contracts["prim-rev-test"].effective_stage(),
        CapabilityVerificationStage::Revoked
    );
    assert!(st_rev.primitives["prim-rev-test"].invalidated);
    assert!(
        !st_rev.origin_transport_profiles.contains_key(&origin),
        "Linked OriginTransportProfile must be removed when bound primitive is revoked and no other fields remain"
    );

    // WCP #10: Incremental live CaseState == cold-replayed CaseState parity across all v4.6.3 indices!
    let cold = cold_replay_case_dir(tmp.path());
    assert_eq!(st_rev.origin_perimeter_states, cold.origin_perimeter_states);
    assert_eq!(
        st_rev.origin_transport_profiles,
        cold.origin_transport_profiles
    );
    assert_eq!(st_rev.capability_contracts, cold.capability_contracts);
    assert_eq!(st_rev.blocked_edges, cold.blocked_edges);
    assert_eq!(
        st_rev.capability_consecutive_blocked,
        cold.capability_consecutive_blocked
    );
    assert_eq!(
        st_rev.capability_failed_targets,
        cold.capability_failed_targets
    );
    assert_eq!(
        st_rev.origin_consecutive_live_responses,
        cold.origin_consecutive_live_responses
    );
}

#[tokio::test]
async fn test_wcp_principal_isolation_receipts_old_replay_no_post_replay_and_curator_rule() {
    let post_count = Arc::new(AtomicUsize::new(0));
    let drop_next = Arc::new(AtomicBool::new(false));
    let pc_srv = Arc::clone(&post_count);
    let dn_srv = Arc::clone(&drop_next);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let pc = Arc::clone(&pc_srv);
            let dn = Arc::clone(&dn_srv);
            tokio::spawn(async move {
                if dn.swap(false, Ordering::SeqCst) {
                    drop(s);
                    return;
                }
                let Some((head, _)) = read_http1_req(&mut s).await else {
                    return;
                };
                let first = head.lines().next().unwrap_or("");
                if first.starts_with("POST /api/transfer") {
                    pc.fetch_add(1, Ordering::SeqCst);
                    let resp = if has_header_ci(&head, "x-bypass") {
                        send_json_resp("200 OK", "{\"done\":true}")
                    } else {
                        send_json_resp("403 Forbidden", "{\"err\":\"denied\"}")
                    };
                    let _ = s.write_all(resp.as_bytes()).await;
                    return;
                }
                let _ = s
                    .write_all(send_json_resp("200 OK", "{\"ok\":true}").as_bytes())
                    .await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    let mut wcp_policy = BoundaryPolicy::default();
    wcp_policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Auto);
    store
        .open_case(
            "case-wcp",
            "Verify WCP principal isolation, receipts, no blind POST replay & legacy compatibility",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            wcp_policy,
        )
        .unwrap();

    // WCP #12: Non-idempotent POST failure/bypass_proof MUST NEVER be replayed by verify_candidate_capability_contract!
    let p_blk = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/transfer"),
                body: Some("{\"amount\":1}".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(p_blk.status, 403);
    let p_ok = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/transfer"),
                headers: BTreeMap::from([("X-Bypass".into(), "1".into())]),
                body: Some("{\"amount\":1}".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(p_ok.status, 200);
    let before_verify_posts = post_count.load(Ordering::SeqCst);
    assert_eq!(before_verify_posts, 2);

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let rec_res = exec
        .execute(
            &ToolContext::new(ActorRole::Worker, "w1", None),
            "record_primitive",
            json!({
                "id": "prim-post-only",
                "kind": "client_identity_bypass",
                "target": origin,
                "summary": "POST bypass",
                "artifact_hashes": [p_blk.artifact_hash, p_ok.artifact_hash],
                "bypass_proof": {
                    "blocked_artifact_hash": p_blk.artifact_hash,
                    "bypassed_artifact_hash": p_ok.artifact_hash,
                    "bypass_layer": "routing_and_acl",
                    "wire_ops": [{
                        "op_kind": "inject_headers",
                        "headers": { "X-Bypass": "1" }
                    }]
                }
            }),
        )
        .await;
    assert!(!rec_res.is_error, "{}", rec_res.content);
    assert!(
        !broker
            .verify_candidate_capability_contract("prim-post-only")
            .await,
        "Non-idempotent POST candidate must stay Candidate without blind replay"
    );
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        before_verify_posts,
        "Zero additional POST requests may be sent during candidate verification"
    );

    // WCP #5 & #7: Principal isolation (`ScopeRejected`), conflicting header (`ConflictRejected`),
    // and transport error (`OutcomeUnknown`).
    store
        .record_primitive(
            ActorRole::Runtime,
            "rt",
            Primitive {
                id: "prim-user-a".into(),
                kind: "client_identity_bypass".into(),
                target: origin.clone(),
                summary: "user_a only".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let mut cc_a = CapabilityContract::new(
        CapabilityFamily::ClientIdentityOrFilterBypass,
        TargetScope::ExactOrigin {
            origin: origin.clone(),
            path_prefix: None,
        },
        BTreeMap::new(),
        Some(CapabilityMaterialRef::WireTransform {
            material: Box::new(WireTransformMaterial {
                source_finding_id: "prim-user-a".into(),
                anchor_artifact_hash: None,
                ops: vec![WireTransformOp::InjectHeaders {
                    headers: BTreeMap::from([("X-Tag".into(), "A".into())]),
                }],
            }),
        }),
        true,
        0,
        None,
    );
    cc_a.principal = Some("user_a".into());
    cc_a.verification_stage = Some(CapabilityVerificationStage::Verified);
    store
        .bind_capability_contract(ActorRole::Runtime, "rt", "prim-user-a", cc_a)
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead",
            Intent {
                id: "int-prin-check".into(),
                title: "Principal check".into(),
                description: "Check".into(),
                kind: IntentKind::Chain,
                target: Some(format!("{origin}/api/ok")),
                priority: 140,
                status: IntentStatus::Open,
                source_primitive_ids: BTreeSet::from(["prim-user-a".into()]),
                ..Intent::default()
            },
        )
        .unwrap();
    let r_wrong_role = broker
        .http_request(
            ActorRole::Worker,
            "w2",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/ok"),
                intent_id: Some("int-prin-check".into()),
                headers: BTreeMap::from([("Authorization".into(), "Bearer b".into())]),
                auth_role: Some("user_b".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().executions[&r_wrong_role.execution_id].capability_receipts[0]
            .outcome,
        ConsumptionOutcome::ScopeRejected
    );

    // Transport drop -> OutcomeUnknown.
    drop_next.store(true, Ordering::SeqCst);
    let err = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/ok"),
                intent_id: Some("int-prin-check".into()),
                headers: BTreeMap::from([("Authorization".into(), "Bearer a".into())]),
                auth_role: Some("user_a".into()),
                timeout_secs: Some(3),
                ..Default::default()
            },
        )
        .await;
    assert!(err.is_err());
    let has_unknown = store.read_arc().unwrap().executions.values().any(|e| {
        e.capability_receipts
            .iter()
            .any(|r| r.outcome == ConsumptionOutcome::OutcomeUnknown)
    });
    assert!(
        has_unknown,
        "Transport error must record OutcomeUnknown receipt"
    );

    // Gate 2: Static loopback/private IP is rejected by is_safe_ambient_perimeter().
    let mut static_cc = CapabilityContract::new(
        CapabilityFamily::ClientIdentityOrFilterBypass,
        TargetScope::ExactOrigin {
            origin: origin.clone(),
            path_prefix: None,
        },
        BTreeMap::new(),
        Some(CapabilityMaterialRef::WireTransform {
            material: Box::new(WireTransformMaterial {
                source_finding_id: "prim-static".into(),
                anchor_artifact_hash: None,
                ops: vec![WireTransformOp::InjectHeaders {
                    headers: BTreeMap::from([("X-Forwarded-For".into(), "127.0.0.1".into())]),
                }],
            }),
        }),
        true,
        0,
        None,
    );
    static_cc.layer = Some(BypassLayer::AmbientPerimeter);
    assert!(!static_cc.is_safe_ambient_perimeter());
    assert_eq!(static_cc.effective_layer(), BypassLayer::RoutingAndAcl);

    // WCP #11: Legacy v4.6.2 JSON (missing all new v4.6.3 optional fields) deserializes cleanly!
    let legacy_cc_json = json!({
        "family": { "family": "client_identity_or_filter_bypass" },
        "target_scope": { "scope_kind": "exact_origin", "origin": "http://127.0.0.1:8080" },
        "verified": true,
        "credential_epoch": 2
    });
    let parsed_cc: CapabilityContract = serde_json::from_value(legacy_cc_json).unwrap();
    assert_eq!(
        parsed_cc.effective_stage(),
        CapabilityVerificationStage::Verified
    );
    assert!(parsed_cc.principal.is_none());

    let legacy_blocked_json = json!({
        "state": "blocked",
        "detected_at_revision": 42,
        "status_code": 403
    });
    let parsed_ps: OriginPerimeterState = serde_json::from_value(legacy_blocked_json).unwrap();
    assert!(!parsed_ps.reflex_exhausted());
    assert!(parsed_ps.is_blocked_or_diagnosing());

    let legacy_prof_json = json!({
        "origin": "http://127.0.0.1:8080"
    });
    let parsed_prof: OriginTransportProfile = serde_json::from_value(legacy_prof_json).unwrap();
    assert!(parsed_prof.bound_primitive_id.is_none());

    // WCP §7.3: Curator prompt forbids merging distinct findings solely because they share an upstream capability.
    let curator_prompt = build_curator_system_prompt();
    assert!(curator_prompt.contains("chained_from"));
    assert!(curator_prompt.contains("上游能力原语"));

    // E2E-5 & WCP #7: ConflictRejected (two primitives setting different X-Tag values) & EpochRejected
    // (principal-bound primitive after credential_epoch bump) & ProvisionalClear -> VerifiedClear.
    store
        .record_primitive(
            ActorRole::Runtime,
            "rt",
            Primitive {
                id: "prim-tag-1".into(),
                kind: "client_identity_bypass".into(),
                target: origin.clone(),
                summary: "tag 1".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Runtime,
            "rt",
            Primitive {
                id: "prim-tag-2".into(),
                kind: "client_identity_bypass".into(),
                target: origin.clone(),
                summary: "tag 2".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let mk_tag_cc = |pid: &str, val: &str| {
        let mut c = CapabilityContract::new(
            CapabilityFamily::ClientIdentityOrFilterBypass,
            TargetScope::ExactOrigin {
                origin: origin.clone(),
                path_prefix: None,
            },
            BTreeMap::new(),
            Some(CapabilityMaterialRef::WireTransform {
                material: Box::new(WireTransformMaterial {
                    source_finding_id: pid.into(),
                    anchor_artifact_hash: None,
                    ops: vec![WireTransformOp::InjectHeaders {
                        headers: BTreeMap::from([("X-Tag".into(), val.into())]),
                    }],
                }),
            }),
            true,
            0,
            None,
        );
        c.verification_stage = Some(CapabilityVerificationStage::Verified);
        c
    };
    store
        .bind_capability_contract(
            ActorRole::Runtime,
            "rt",
            "prim-tag-1",
            mk_tag_cc("prim-tag-1", "1"),
        )
        .unwrap();
    store
        .bind_capability_contract(
            ActorRole::Runtime,
            "rt",
            "prim-tag-2",
            mk_tag_cc("prim-tag-2", "2"),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead",
            Intent {
                id: "int-conflict".into(),
                title: "Conflict".into(),
                description: "Conflicting X-Tag".into(),
                kind: IntentKind::Chain,
                target: Some(format!("{origin}/api/ok")),
                priority: 140,
                status: IntentStatus::Open,
                source_primitive_ids: BTreeSet::from(["prim-tag-1".into(), "prim-tag-2".into()]),
                ..Intent::default()
            },
        )
        .unwrap();
    let r_conf = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/ok"),
                intent_id: Some("int-conflict".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        store.read_arc().unwrap().executions[&r_conf.execution_id]
            .capability_receipts
            .iter()
            .any(|r| r.outcome == ConsumptionOutcome::ConflictRejected)
    );

    // Bump credential_epoch -> principal-bound `prim-user-a` becomes EpochRejected while origin-level `prim-tag-1` survives!
    store
        .record_primitive(
            ActorRole::Runtime,
            "rt",
            Primitive {
                id: "prim-auth-bump".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "bump epoch".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let r_epoch = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/ok"),
                intent_id: Some("int-prin-check".into()),
                headers: BTreeMap::from([("Authorization".into(), "Bearer a".into())]),
                auth_role: Some("user_a".into()),
                timeout_secs: Some(3),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().executions[&r_epoch.execution_id].capability_receipts[0].outcome,
        ConsumptionOutcome::EpochRejected
    );
    let st_ep = store.read_arc().unwrap();
    assert!(st_ep.capability_contracts["prim-tag-1"].is_usable_at(st_ep.credential_epoch, 10_000));

    // ProvisionalClear blocks mutating intents until 2 clean reads promote it to VerifiedClear.
    store
        .update_origin_perimeter_state(
            ActorRole::Runtime,
            "rt",
            &origin,
            OriginPerimeterState::ProvisionalClear {
                cleared_at_revision: 1,
                anchor_artifact_hash: None,
                reason: Some("provisional".into()),
            },
        )
        .unwrap();
    let write_intent = Intent {
        id: "int-write-mut".into(),
        title: "Mutate".into(),
        description: "POST write".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("POST {origin}/api/mutate")),
        priority: 140,
        status: IntentStatus::Open,
        ..Intent::default()
    };
    assert!(
        store
            .read_arc()
            .unwrap()
            .is_intent_blocked_by_origin_perimeter(&write_intent),
        "ProvisionalClear must hold mutating/DeepStrike intents"
    );
    for i in 1..=2 {
        assert_eq!(
            broker
                .http_request(
                    ActorRole::Worker,
                    "w1",
                    HttpProbeRequest {
                        method: "GET".into(),
                        url: format!("{origin}/api/ok?c={i}"),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .status,
            200
        );
    }
    let st_vc = store.read_arc().unwrap();
    assert!(matches!(
        st_vc.origin_perimeter_states.get(&origin),
        Some(OriginPerimeterState::VerifiedClear { .. })
    ));
    assert!(!st_vc.is_intent_blocked_by_origin_perimeter(&write_intent));

    // E2E-5: CrossTenantStateWrite derived E7.5 intent enters Band 1 (`VerifiedBypassChain`, >= 745).
    store
        .record_primitive(
            ActorRole::Runtime,
            "rt",
            Primitive {
                id: "prim-ctsw-1".into(),
                kind: "cross_tenant_state_write".into(),
                target: origin.clone(),
                summary: "state write".into(),
                verified: true,
                artifact_hashes: seed_artifact(&store, "prim"),
                ..Primitive::default()
            },
        )
        .unwrap();
    let mut ctsw_cc = CapabilityContract::new(
        CapabilityFamily::CrossTenantStateWrite,
        TargetScope::ExactOrigin {
            origin: origin.clone(),
            path_prefix: None,
        },
        BTreeMap::from([("producer_path_template".into(), "/api/presets".into())]),
        None,
        true,
        st_vc.credential_epoch,
        None,
    );
    ctsw_cc.verification_stage = Some(CapabilityVerificationStage::Verified);
    store
        .bind_capability_contract(ActorRole::Runtime, "rt", "prim-ctsw-1", ctsw_cc)
        .unwrap();
    let _ = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/presets/render"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let st_ctsw = store.read_arc().unwrap();
    let e75_ctsw = plan_e75_estate_chain_synthesis(&st_ctsw, &broker);
    let state_chain = e75_ctsw
        .iter()
        .find(|i| i.id.starts_with("int-e75-state-chain-"))
        .expect("E7.5 must synthesize CrossTenantStateWrite consumer chain");
    assert_eq!(
        state_chain.system1_origin,
        Some(System1IntentOrigin::VerifiedBypassChain)
    );
    assert_eq!(st_ctsw.intent_priority_band(state_chain), 1);
    assert!(st_ctsw.intent_search_score_at(state_chain, 10_000) >= 745);
}

fn b64_std(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
