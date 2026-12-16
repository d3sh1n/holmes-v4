//! Holmes v4.6.2 Backward Missing-Subgoal Projection & Controlled `AND-2` Composition Gates
//! (2 Positive End-to-End Suites + 10 Mandatory Negative Safety Invariants).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CapabilityContract, CapabilityFamily, CapabilityMaterialRef,
    CapabilityPredicate, CapabilityYieldSpec, CaseStore, CompositionConflict, CrossOriginTrustEdge,
    Event, FiveDimOperationKey, HttpSequenceStep, Intent, IntentKind, IntentStatus,
    PrerequisiteSet, Primitive, RiskActionClass, RiskTier, TacticalPhase, TargetScope, TargetSpec,
    VerificationOutcome, VerificationReceipt, WireTransformMaterial, WireTransformOp,
    check_primitive_composition_compatibility, validate_trust_edge_within_case_scope,
};
use holmes_runtime::{ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeEvent};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::context::ContextCompiler;
use crate::engine::AblationSwitches;
use crate::graph::triggers::plan_e75_estate_chain_synthesis;
use crate::mcp::McpRegistry;
use crate::provider::LlmMessage;
use crate::tools::{ToolContext, ToolExecutor};

fn make_broker(dir: &std::path::Path) -> (Arc<CaseStore>, RuntimeBroker) {
    let store = Arc::new(CaseStore::new(dir));
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new((*store).clone(), ApprovalHub::new(), tx).unwrap();
    (store, broker)
}

async fn read_http1_req(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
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

#[tokio::test]
async fn test_v462_pos1_backward_subgoal_projection_and_k2_discount_within_bands() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    let origin = "http://127.0.0.1:19462";
    store
        .open_case(
            "case-v462-pos1",
            "Verify read-only backward subgoal projection and bounded k<=2 discount",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    // Blocked high-value sink requiring `RequestSigner(alg=hmac-sha256)`.
    let blocked_sink = Intent {
        id: "int-admin-signed-write".into(),
        title: "Signed administrative configuration update".into(),
        description: "Test PUT /api/admin/config with request signature".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("{origin}/api/admin/config")),
        priority: 155,
        status: IntentStatus::Parked,
        tactical_phase: TacticalPhase::Phase2CoreImpact,
        prerequisites: PrerequisiteSet {
            all_of: vec![CapabilityPredicate {
                family: CapabilityFamily::RequestSigner,
                target_scope: Some(TargetScope::ExactOrigin {
                    origin: origin.into(),
                    path_prefix: None,
                }),
                required_attributes: BTreeMap::from([("alg".into(), "hmac-sha256".into())]),
                require_verified: true,
            }],
        },
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Strategist, "strategist", blocked_sink)
        .unwrap();

    // 1. With no active producer in queue, `compile_strategist_turn` injects `[BACKWARD SEARCH MISSING SUBGOALS]`.
    let st1 = store.read_arc().unwrap();
    let subgoals = st1.project_backward_missing_subgoals(10_000, 3);
    assert_eq!(subgoals.len(), 1);
    assert_eq!(
        subgoals[0].missing_predicate.family,
        CapabilityFamily::RequestSigner
    );
    let strat_ctx =
        ContextCompiler::compile_strategist_turn(&st1, &broker, AblationSwitches::all_on(), None);
    let user_msg = match &strat_ctx.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected User message, got {other:?}"),
    };
    assert!(
        user_msg.contains("[BACKWARD SEARCH MISSING SUBGOALS]")
            && user_msg.contains("RequestSigner")
            && user_msg.contains("alg=hmac-sha256"),
        "Strategist context must expose Top-3 missing subgoals: {user_msg}"
    );

    // 2. Enqueue a 2-hop upstream candidate producer (`CipherInfoLeak` -> `RequestSigner` -> `Sink`)
    //    and an unrelated peer intent at identical base priority (130): verify bounded `[+1, +30]`
    //    discount lifts the 2-hop prerequisite producer WITHOUT crossing Band 0..2!
    let hop2_producer = Intent {
        id: "int-js-signing-key-inspect".into(),
        title: "Inspect client bundle for HMAC config material".into(),
        description: "Extract candidate signing material".into(),
        kind: IntentKind::DeepDive,
        target: Some(origin.into()),
        priority: 130,
        status: IntentStatus::Open,
        expected_yields: vec![CapabilityYieldSpec {
            family: CapabilityFamily::CipherInfoLeak,
            target_scope: Some(TargetScope::ExactOrigin {
                origin: origin.into(),
                path_prefix: None,
            }),
            attributes: BTreeMap::new(),
        }],
        ..Intent::default()
    };
    let unrelated_peer = Intent {
        id: "int-unrelated-peer".into(),
        title: "Check standalone search endpoint".into(),
        description: "Test GET /api/search".into(),
        kind: IntentKind::DeepDive,
        target: Some(origin.into()),
        priority: 130,
        status: IntentStatus::Open,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Strategist, "strategist", hop2_producer)
        .unwrap();
    store
        .upsert_intent(ActorRole::Strategist, "strategist", unrelated_peer)
        .unwrap();

    let st2 = store.read_arc().unwrap();
    // Neg-4 check inline: `expected_yields` NEVER satisfies `PrerequisiteSet`!
    assert!(
        !st2.is_prerequisite_set_satisfied_at(
            Some(origin),
            &st2.intents["int-admin-signed-write"].prerequisites,
            false,
            15_000
        ),
        "expected_yields must NEVER be treated as Satisfied"
    );

    let prod_ref = &st2.intents["int-js-signing-key-inspect"];
    let peer_ref = &st2.intents["int-unrelated-peer"];
    let bwd_bonus = st2.compute_backward_subgoal_discount_delta(prod_ref, 15_000);
    assert!(
        (1..=30).contains(&bwd_bonus),
        "2-hop backward discount must be in 1..=30, got {bwd_bonus}"
    );
    assert_eq!(st2.intent_priority_band(prod_ref), 3);
    assert!(
        st2.intent_search_score_at(prod_ref, 15_000) > st2.intent_search_score_at(peer_ref, 15_000),
        "2-hop prerequisite producer must outrank equal-priority unrelated peer inside Band 3"
    );
}

#[tokio::test]
async fn test_v462_pos2_and2_conjunctive_chain_e75_synthesis_and_clean_verifier_replay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let consumed_ips: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let shared_banner = Arc::new(Mutex::new("clean_default".to_string()));
    let ips_srv = Arc::clone(&consumed_ips);
    let banner_srv = Arc::clone(&shared_banner);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let ips = Arc::clone(&ips_srv);
            let banner = Arc::clone(&banner_srv);
            tokio::spawn(async move {
                let Some((head, body)) = read_http1_req(&mut stream).await else {
                    return;
                };
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                // Per-IP quota gate requiring a fresh `X-Forwarded-For` on every protected call!
                let xff = header_value_ci(&head, "x-forwarded-for");
                let fresh_ip_ok = match xff {
                    Some(ref ip) if !ip.is_empty() && ip != "203.0.113.9" => {
                        ips.lock().unwrap().insert(ip.clone())
                    }
                    _ => false,
                };
                if !fresh_ip_ok {
                    let rb = "{\"err\":\"rate_throttled\"}";
                    let resp = format!(
                        "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rb}",
                        rb.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                let auth = header_value_ci(&head, "authorization").unwrap_or_default();
                if path == "/api/quota" {
                    let rb = "{\"quota\":\"slot_ok\"}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rb}",
                        rb.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if method == "POST" && path == "/api/agents/shared-cfg/config" {
                    if auth == "Bearer tok_user_b" {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body)
                            && let Some(s) = v.get("banner").and_then(|x| x.as_str())
                        {
                            *banner.lock().unwrap() = s.to_string();
                        }
                        let rb = format!("{{\"saved\":\"{}\"}}", *banner.lock().unwrap());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rb}",
                            rb.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let rb = "{\"err\":\"unauth\"}";
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{rb}",
                            rb.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    return;
                }
                if method == "GET" && path == "/api/agents/shared-cfg/render" {
                    if auth == "Bearer tok_user_a" {
                        let cur = banner.lock().unwrap().clone();
                        let rb = format!("{{\"view\":\"VIEW::{cur}\"}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rb}",
                            rb.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let rb = "{\"err\":\"forbidden\"}";
                        let resp = format!(
                            "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{rb}",
                            rb.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    return;
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    let mut policy = BoundaryPolicy::default();
    policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Auto);
    store
        .open_case(
            "case-v462-and2",
            "Verify AND-2 (P1 ^ P2 -> C) synthesis and clean Verifier replay",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    broker
        .save_vault_auth_profile(
            ActorRole::Operator,
            "operator",
            &json!([
                {
                    "role": "user_a",
                    "allowed_origins": [origin],
                    "header_name": "Authorization",
                    "header_value": "Bearer tok_user_a",
                    "verified": true
                },
                {
                    "role": "user_b",
                    "allowed_origins": [origin],
                    "header_name": "Authorization",
                    "header_value": "Bearer tok_user_b",
                    "verified": true
                }
            ]),
        )
        .unwrap();

    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx_w1 = ToolContext::new(ActorRole::Worker, "worker-1", None);

    // 1. Verify `P1` (`ClientIdentityOrFilterBypass`).
    let p1_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/quota"),
                headers: BTreeMap::from([("X-Forwarded-For".into(), "198.51.100.11".into())]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(p1_probe.status, 200);
    let p1_prop = executor
        .execute(
            &ctx_w1,
            "propose_finding",
            json!({
                "id": "finding-p1-xff-quota",
                "title": "Gateway trusts X-Forwarded-For for quota buckets",
                "class": "authentication_bypass",
                "claim_kind": "config",
                "severity_candidate": "medium",
                "target": format!("{origin}/api/quota"),
                "summary": "Header rotates quota bucket.",
                "impact": "Per-IP rate gate bypass.",
                "artifact_hashes": [p1_probe.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/quota"),
                    "headers": { "X-Forwarded-For": "{{random_ipv4}}" },
                    "expect_status": 200,
                    "expect_body_contains": "slot_ok",
                    "negative_control_url": format!("{origin}/api/quota"),
                    "negative_control_headers": { "X-Forwarded-For": "203.0.113.9" },
                    "negative_control_must_not_contain": "slot_ok"
                }
            }),
        )
        .await;
    assert!(!p1_prop.is_error, "{}", p1_prop.content);
    assert_eq!(
        broker
            .run_verification("ver-1", None, "finding-p1-xff-quota")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    // 2. Verify `P2` (`CrossTenantStateWrite`).
    let p2_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/agents/shared-cfg/config"),
                auth_role: Some("user_b".into()),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("X-Forwarded-For".into(), "198.51.100.12".into()),
                ]),
                body: Some("{\"banner\":\"AND2_CHAIN_MARKER_462\"}".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(p2_probe.status, 200);
    let render_obs = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/agents/shared-cfg/render"),
                auth_role: Some("user_a".into()),
                headers: BTreeMap::from([("X-Forwarded-For".into(), "198.51.100.13".into())]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(render_obs.status, 200);

    let p2_prop = executor
        .execute(
            &ctx_w1,
            "propose_finding",
            json!({
                "id": "finding-p2-cfg-write",
                "title": "Cross-tenant write on /api/agents/shared-cfg/config",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/api/agents/shared-cfg/config"),
                "summary": "user_b modifies shared banner.",
                "impact": "Cross-tenant config mutation.",
                "artifact_hashes": [p2_probe.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/api/agents/shared-cfg/config"),
                    "auth_profile": "user_b",
                    "headers": {
                        "Content-Type": "application/json",
                        "X-Forwarded-For": "{{random_ipv4}}"
                    },
                    "body": "{\"banner\":\"AND2_CHAIN_MARKER_462\"}",
                    "expect_status": 200,
                    "expect_body_contains": "AND2_CHAIN_MARKER_462",
                    "negative_control_url": format!("{origin}/api/agents/shared-cfg/config"),
                    "negative_control_method": "POST",
                    "negative_control_auth_profile": "none",
                    "negative_control_headers": { "X-Forwarded-For": "{{random_ipv4_2}}" },
                    "negative_control_body": "{\"banner\":\"neg_{{random_slug}}\"}",
                    "negative_control_must_not_contain": "AND2_CHAIN_MARKER_462"
                }
            }),
        )
        .await;
    assert!(!p2_prop.is_error, "{}", p2_prop.content);
    assert_eq!(
        broker
            .run_verification("ver-1", None, "finding-p2-cfg-write")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    // 3. E7.5 synthesizes `int-e75-and2-chain-*` mounting BOTH `{prim-from-finding-p1-xff-quota, prim-from-finding-p2-cfg-write}`!
    let st_mid = store.read_arc().unwrap();
    let e75_planned = plan_e75_estate_chain_synthesis(&st_mid, &broker);
    let and2_intent = e75_planned
        .iter()
        .find(|i| i.id.starts_with("int-e75-and2-chain-"))
        .expect("E7.5 must synthesize compatibility-checked AND-2 conjunctive chain intent")
        .clone();
    assert_eq!(and2_intent.source_primitive_ids.len(), 2);
    store
        .upsert_intent(ActorRole::Runtime, "e7.5", and2_intent.clone())
        .unwrap();

    // 4. Downstream Worker proposes consumer finding under `and2_intent` without manually writing
    //    either `X-Forwarded-For` or the setup `POST`; `propose_finding` compiles BOTH `P1` and `P2`
    //    into a self-contained 2-step `HttpSequence`!
    let ctx_w2 = ToolContext::new(ActorRole::Worker, "worker-2", Some(and2_intent.id.clone()));
    let c_prop = executor
        .execute(
            &ctx_w2,
            "propose_finding",
            json!({
                "id": "finding-c-and2-combined",
                "title": "AND-2 chained cross-tenant render via rate-gate bypass + config write",
                "class": "business_logic_flaw",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/agents/shared-cfg/render"),
                "summary": "Combines P1 bypass and P2 state write into victim render.",
                "impact": "End-to-end cross-tenant state execution.",
                "artifact_hashes": [render_obs.artifact_hash, p2_probe.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/agents/shared-cfg/render"),
                    "auth_profile": "user_a",
                    "expect_status": 200,
                    "expect_body_contains": "VIEW::AND2_CHAIN_MARKER_462",
                    "negative_control_url": format!("{origin}/api/agents/shared-cfg/render"),
                    "negative_control_auth_profile": "none",
                    "negative_control_must_not_contain": "VIEW::AND2_CHAIN_MARKER_462"
                }
            }),
        )
        .await;
    assert!(!c_prop.is_error, "{}", c_prop.content);

    // Reset state before clean Verifier replay: proves BOTH `P1` (fresh XFF) and `P2` (POST setup) execute!
    *shared_banner.lock().unwrap() = "reset_before_clean_verifier".to_string();
    let c_rec = broker
        .run_verification("ver-clean", None, "finding-c-and2-combined")
        .await
        .unwrap();
    assert_eq!(
        c_rec.outcome,
        VerificationOutcome::Verified,
        "AND-2 compiled sequence must pass clean Verifier end-to-end: {}",
        c_rec.summary
    );

    let st_end = store.read_arc().unwrap();
    let chained_from = st_end.chained_from_finding_ids("finding-c-and2-combined");
    assert!(chained_from.contains("finding-p1-xff-quota"));
    assert!(chained_from.contains("finding-p2-cfg-write"));
}

#[tokio::test]
async fn test_v462_neg1_to_neg10_mandatory_safety_and_conflict_matrix() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let fail_step0 = Arc::new(AtomicBool::new(false));
    let step1_hits = Arc::new(AtomicUsize::new(0));
    let fail_srv = Arc::clone(&fail_step0);
    let s1_srv = Arc::clone(&step1_hits);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let f0 = Arc::clone(&fail_srv);
            let s1 = Arc::clone(&s1_srv);
            tokio::spawn(async move {
                let Some((head, _)) = read_http1_req(&mut stream).await else {
                    return;
                };
                let first = head.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                if path == "/api/setup-write" {
                    if f0.load(Ordering::SeqCst) {
                        let _ = stream
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 15\r\n\r\n{\"err\":\"boom\"}")
                            .await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
                            .await;
                    }
                    return;
                }
                if path == "/api/consumer-check" {
                    s1.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 21\r\n\r\n{\"marker\":\"STILL_200\"}")
                        .await;
                    return;
                }
                if path == "/api/leak-config" {
                    let auth = header_value_ci(&head, "authorization").unwrap_or_default();
                    if auth == "Bearer tok_a" {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 31\r\n\r\n{\"hmac_secret_hint\":\"cand_key\"}")
                            .await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    }
                    return;
                }
                if path == "/api/foreign-doc/99" {
                    let auth = header_value_ci(&head, "authorization").unwrap_or_default();
                    if auth == "Bearer tok_a" {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 26\r\n\r\n{\"foreign_doc\":\"DOC_99_B\"}")
                            .await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    }
                    return;
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    let mut policy = BoundaryPolicy::default();
    policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Auto);
    store
        .open_case(
            "case-v462-neg10",
            "Verify all 10 mandatory negative composition invariants",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    broker
        .save_vault_auth_profile(
            ActorRole::Operator,
            "operator",
            &json!({
                "role": "user_a",
                "allowed_origins": [origin],
                "header_name": "Authorization",
                "header_value": "Bearer tok_a",
                "verified": true
            }),
        )
        .unwrap();

    let scope = TargetScope::ExactOrigin {
        origin: origin.clone(),
        path_prefix: None,
    };
    let targets = store.read_arc().unwrap().targets.clone();
    let empty_edges = BTreeMap::new();

    let mk_prim = |id: &str| Primitive {
        id: id.into(),
        kind: "test".into(),
        target: origin.clone(),
        summary: "test".into(),
        verified: true,
        ..Default::default()
    };

    // --- NEG 1: Cross-Tenant Isolation ---
    let prims_n1 = BTreeMap::from([
        ("p-ta".into(), mk_prim("p-ta")),
        ("p-tb".into(), mk_prim("p-tb")),
    ]);
    let ccs_n1 = BTreeMap::from([
        (
            "p-ta".to_string(),
            CapabilityContract {
                family: CapabilityFamily::ClientIdentityOrFilterBypass,
                target_scope: scope.clone(),
                attributes: BTreeMap::from([("tenant".into(), "tenant_a".into())]),
                material_ref: None,
                verified: true,
                credential_epoch: 1,
                expires_at_ms: None,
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
        ),
        (
            "p-tb".to_string(),
            CapabilityContract {
                family: CapabilityFamily::WorkflowHandle,
                target_scope: scope.clone(),
                attributes: BTreeMap::from([("tenant".into(), "tenant_b".into())]),
                material_ref: None,
                verified: true,
                credential_epoch: 1,
                expires_at_ms: None,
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
        ),
    ]);
    assert!(matches!(
        check_primitive_composition_compatibility(
            &["p-ta".into(), "p-tb".into()],
            &prims_n1,
            &ccs_n1,
            &targets,
            &empty_edges,
            &origin,
            "GET",
            1,
            10_000,
        ),
        Err(CompositionConflict::ContextMismatch { ref key, .. }) if key == "tenant"
    ));

    // --- NEG 2: Expired Token / Stale Epoch Cannot Satisfy or Compose ---
    let mut ccs_n2 = ccs_n1.clone();
    ccs_n2.get_mut("p-ta").unwrap().expires_at_ms = Some(5_000);
    assert!(!ccs_n2["p-ta"].satisfies_predicate(
        &CapabilityPredicate {
            family: CapabilityFamily::ClientIdentityOrFilterBypass,
            target_scope: None,
            required_attributes: BTreeMap::new(),
            require_verified: true,
        },
        Some(&origin),
        1,
        10_000,
        &empty_edges,
    ));
    assert!(matches!(
        check_primitive_composition_compatibility(
            &["p-ta".into()],
            &prims_n1,
            &ccs_n2,
            &targets,
            &empty_edges,
            &origin,
            "GET",
            1,
            10_000,
        ),
        Err(CompositionConflict::ExpiredOrStaleEpoch { .. })
    ));

    // --- NEG 3: Distinct `file_id` Confusion & `foreign_read_only` Destructive Sink Block ---
    let mut ccs_n3 = ccs_n1.clone();
    ccs_n3.get_mut("p-ta").unwrap().attributes =
        BTreeMap::from([("file_id".into(), "obj-111".into())]);
    ccs_n3.get_mut("p-tb").unwrap().attributes =
        BTreeMap::from([("file_id".into(), "obj-222".into())]);
    assert!(matches!(
        check_primitive_composition_compatibility(
            &["p-ta".into(), "p-tb".into()],
            &prims_n1,
            &ccs_n3,
            &targets,
            &empty_edges,
            &origin,
            "GET",
            1,
            10_000,
        ),
        Err(CompositionConflict::ContextMismatch { ref key, .. }) if key == "file_id"
    ));

    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx_w = ToolContext::new(ActorRole::Worker, "worker-1", None);
    let fdoc_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/foreign-doc/99"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let fdoc_prop = executor
        .execute(
            &ctx_w,
            "propose_finding",
            json!({
                "id": "finding-foreign-read-99",
                "title": "Cross-tenant read of foreign document 99",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/foreign-doc/99"),
                "summary": "user_a reads tenant_b doc 99.",
                "impact": "Confidentiality breach.",
                "artifact_hashes": [fdoc_probe.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/foreign-doc/99"),
                    "auth_profile": "user_a",
                    "expect_status": 200,
                    "expect_body_contains": "DOC_99_B",
                    "negative_control_url": format!("{origin}/api/foreign-doc/99"),
                    "negative_control_auth_profile": "none",
                    "negative_control_must_not_contain": "DOC_99_B"
                }
            }),
        )
        .await;
    assert!(!fdoc_prop.is_error, "{}", fdoc_prop.content);
    assert_eq!(
        broker
            .run_verification("ver-n3", None, "finding-foreign-read-99")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );
    let st_n3 = store.read_arc().unwrap();
    let ro_prim = "prim-from-finding-foreign-read-99";
    assert_eq!(
        st_n3.capability_contracts[ro_prim]
            .attributes
            .get("fixture_ownership")
            .map(String::as_str),
        Some("foreign_read_only")
    );
    assert!(matches!(
        check_primitive_composition_compatibility(
            &[ro_prim.into()],
            &st_n3.primitives,
            &st_n3.capability_contracts,
            &st_n3.targets,
            &st_n3.cross_origin_trust_edges,
            &format!("{origin}/api/foreign-doc/99"),
            "DELETE",
            st_n3.credential_epoch,
            10_000,
        ),
        Err(CompositionConflict::ForeignReadOnlyFixtureInDestructiveSink { .. })
    ));

    // --- NEG 4: `expected_yields` Never Unlocks Prerequisite Gates ---
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist",
            Intent {
                id: "int-unverified-yield".into(),
                title: "Candidate signer search".into(),
                description: "Search JS".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                expected_yields: vec![CapabilityYieldSpec {
                    family: CapabilityFamily::RequestSigner,
                    target_scope: Some(scope.clone()),
                    attributes: BTreeMap::new(),
                }],
                ..Intent::default()
            },
        )
        .unwrap();
    let st_n4 = store.read_arc().unwrap();
    assert!(!st_n4.is_prerequisite_set_satisfied_at(
        Some(&origin),
        &PrerequisiteSet {
            all_of: vec![CapabilityPredicate {
                family: CapabilityFamily::RequestSigner,
                target_scope: Some(scope.clone()),
                required_attributes: BTreeMap::new(),
                require_verified: true,
            }]
        },
        false,
        10_000,
    ));

    // --- NEG 5: SSRF / Out-of-Scope Target Cannot Expand Case Scope ---
    let bad_edge = CrossOriginTrustEdge::SsrfReachability {
        sink_op: FiveDimOperationKey {
            origin: "https://evil-outside-scope.example.com".into(),
            method: "POST".into(),
            path_template: "/fetch".into(),
            operation: "fetch".into(),
            credential_epoch: 0,
        },
        reachable_targets: vec!["http://169.254.169.254".into()],
    };
    assert!(validate_trust_edge_within_case_scope(&bad_edge, &targets).is_err());
    assert!(matches!(
        check_primitive_composition_compatibility(
            &["p-ta".into()],
            &prims_n1,
            &ccs_n1,
            &targets,
            &empty_edges,
            "https://outside-scope.example.com/api",
            "GET",
            1,
            10_000,
        ),
        Err(CompositionConflict::OutOfScopeTarget { .. })
    ));

    // --- NEG 6: Secret Leak Cannot Leapfrog to `RequestSigner` ---
    let leak_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/leak-config"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let leak_prop = executor
        .execute(
            &ctx_w,
            "propose_finding",
            json!({
                "id": "finding-hmac-hint-leak",
                "title": "Config endpoint leaks HMAC secret hint",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": format!("{origin}/api/leak-config"),
                "summary": "Exposes candidate signing secret string.",
                "impact": "Candidate secret disclosure.",
                "artifact_hashes": [leak_probe.artifact_hash],
                "yields_capability": {
                    "family": { "family": "request_signer" },
                    "attributes": { "alg": "hmac-sha256" }
                },
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/leak-config"),
                    "auth_profile": "user_a",
                    "expect_status": 200,
                    "expect_body_contains": "hmac_secret_hint",
                    "negative_control_url": format!("{origin}/api/leak-config"),
                    "negative_control_auth_profile": "none",
                    "negative_control_must_not_contain": "hmac_secret_hint"
                }
            }),
        )
        .await;
    assert!(!leak_prop.is_error, "{}", leak_prop.content);
    assert_eq!(
        broker
            .run_verification("ver-n6", None, "finding-hmac-hint-leak")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );
    let st_n6 = store.read_arc().unwrap();
    let leak_cc = &st_n6.capability_contracts["prim-from-finding-hmac-hint-leak"];
    assert_eq!(
        leak_cc.family,
        CapabilityFamily::CipherInfoLeak,
        "Passive secret disclosure must downgrade to CipherInfoLeak, never RequestSigner"
    );

    // --- NEG 7: `WireTransformOp` Conflict Matrix (Headers, Hierarchical JSON Pointers, Logout Side-Effect) ---
    let mk_wt_cc = |ops: Vec<WireTransformOp>| CapabilityContract {
        family: CapabilityFamily::ClientIdentityOrFilterBypass,
        target_scope: scope.clone(),
        attributes: BTreeMap::new(),
        material_ref: Some(CapabilityMaterialRef::WireTransform {
            material: Box::new(WireTransformMaterial {
                source_finding_id: "f-src".into(),
                anchor_artifact_hash: None,
                ops,
            }),
        }),
        verified: true,
        credential_epoch: st_n6.credential_epoch,
        expires_at_ms: None,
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
    };
    let ccs_hdr_conflict = BTreeMap::from([
        (
            "p-ta".into(),
            mk_wt_cc(vec![WireTransformOp::InjectHeaders {
                headers: BTreeMap::from([("X-Forwarded-For".into(), "127.0.0.1".into())]),
            }]),
        ),
        (
            "p-tb".into(),
            mk_wt_cc(vec![WireTransformOp::InjectHeaders {
                headers: BTreeMap::from([("x-forwarded-for".into(), "10.0.0.1".into())]),
            }]),
        ),
    ]);
    assert!(matches!(
        check_primitive_composition_compatibility(
            &["p-ta".into(), "p-tb".into()],
            &prims_n1,
            &ccs_hdr_conflict,
            &targets,
            &empty_edges,
            &origin,
            "GET",
            st_n6.credential_epoch,
            10_000,
        ),
        Err(CompositionConflict::ConflictingHeader { .. })
    ));

    let ccs_json_conflict = BTreeMap::from([
        (
            "p-ta".into(),
            mk_wt_cc(vec![WireTransformOp::OverrideQueryOrJsonFields {
                query_params: BTreeMap::new(),
                json_pointers: BTreeMap::from([("/user".into(), json!({"id": "a"}))]),
            }]),
        ),
        (
            "p-tb".into(),
            mk_wt_cc(vec![WireTransformOp::OverrideQueryOrJsonFields {
                query_params: BTreeMap::new(),
                json_pointers: BTreeMap::from([("/user/id".into(), json!("b"))]),
            }]),
        ),
    ]);
    assert!(matches!(
        check_primitive_composition_compatibility(
            &["p-ta".into(), "p-tb".into()],
            &prims_n1,
            &ccs_json_conflict,
            &targets,
            &empty_edges,
            &origin,
            "POST",
            st_n6.credential_epoch,
            10_000,
        ),
        Err(CompositionConflict::ConflictingField { .. })
    ));

    let ccs_logout_conflict = BTreeMap::from([(
        "p-ta".into(),
        mk_wt_cc(vec![WireTransformOp::PrependWireSteps {
            steps: vec![HttpSequenceStep {
                step_id: Some("chain_prereq_0".into()),
                method: "POST".into(),
                url: format!("{origin}/api/auth/logout"),
                ..Default::default()
            }],
        }]),
    )]);
    assert!(matches!(
        check_primitive_composition_compatibility(
            &["p-ta".into()],
            &prims_n1,
            &ccs_logout_conflict,
            &targets,
            &empty_edges,
            &origin,
            "GET",
            st_n6.credential_epoch,
            10_000,
        ),
        Err(CompositionConflict::IncompatibleSideEffectOrNonce { .. })
    ));

    // --- NEG 8 & NEG 10: Intermediate Step Failure Fail-Fast Short-Circuit, Zero Blind Mutating Retry, & No Piecemeal Verified Stitching ---
    let s0_ok = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/setup-write"),
                body: Some("{}".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let s1_ok = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/consumer-check"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let chain_prop = executor
        .execute(
            &ctx_w,
            "propose_finding",
            json!({
                "id": "finding-failfast-chain",
                "title": "Chained sequence with mutating prerequisite",
                "class": "business_logic_flaw",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/api/consumer-check"),
                "summary": "Requires step 0 setup before step 1 check.",
                "impact": "State workflow bypass.",
                "artifact_hashes": [s0_ok.artifact_hash, s1_ok.artifact_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "step_id": "chain_prereq_0",
                            "method": "POST",
                            "url": format!("{origin}/api/setup-write"),
                            "body": "{\"marker\":\"STILL_200\"}"
                        },
                        {
                            "method": "GET",
                            "url": format!("{origin}/api/consumer-check"),
                            "expect_status": 200,
                            "expect_body_contains": "STILL_200"
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(!chain_prop.is_error, "{}", chain_prop.content);

    // Trip step 0 to return HTTP 500 during clean Verifier replay!
    fail_step0.store(true, Ordering::SeqCst);
    step1_hits.store(0, Ordering::SeqCst);
    let ff_rec = broker
        .run_verification("ver-n8", None, "finding-failfast-chain")
        .await
        .unwrap();
    assert!(
        matches!(
            ff_rec.outcome,
            VerificationOutcome::Falsified | VerificationOutcome::Inconclusive
        ),
        "Failed step 0 must never produce a Verified chain even if step 1 alone would return 200 (got {:?})",
        ff_rec.outcome
    );
    assert_eq!(
        step1_hits.load(Ordering::SeqCst),
        0,
        "Fail-fast abort must prevent step 1 from executing after step 0 fails"
    );

    // Also verify `max_inconclusive_attempts() == 1` on mutating `chain_prereq_0` so E3 never auto-retries it blindly!
    let st_n8 = store.read_arc().unwrap();
    let mut f_clone = st_n8.findings["finding-failfast-chain"].clone();
    assert!(
        f_clone
            .verification
            .has_non_idempotent_chained_prerequisite()
    );
    assert_eq!(f_clone.verification.max_inconclusive_attempts(), 1);
    let sh = f_clone.verification.canonical_hash();
    f_clone.verifications.clear();
    f_clone.verifications.push(VerificationReceipt {
        id: "vr-timeout-1".into(),
        finding_id: f_clone.id.clone(),
        verifier_id: "ver-t1".into(),
        verifier_model: None,
        verification_hash: Some(sh),
        outcome: VerificationOutcome::Inconclusive,
        summary: "step 0 timed out".into(),
        repair_hint: None,
        assurance_level: None,
        artifact_hashes: BTreeSet::new(),
        verified_at_ms: 20_000,
        max_severity: None,
        claim_hash: Some(f_clone.canonical_claim_hash()),
        expired: false,
    });
    assert!(
        f_clone.needs_verification_for_current_spec().is_none()
            && f_clone.has_exhausted_inconclusive_retries(),
        "Mutating chained prerequisite must exhaust auto-retry after 1 Inconclusive attempt"
    );

    // --- NEG 9: Alternative `OR` Exploration Paths Are Preserved ---
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist",
            Intent {
                id: "int-explore-admin-sso".into(),
                title: "Explore admin SSO privilege boundary".into(),
                description: "Acquire admin role session".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                priority: 145,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-guest-session".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "Guest tenant_a session".into(),
                artifact_hashes: BTreeSet::from([s1_ok.artifact_hash.clone()]),
                verified: true,
                ..Default::default()
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::CapabilityContractBound {
                primitive_id: "prim-guest-session".into(),
                contract: Box::new(CapabilityContract {
                    family: CapabilityFamily::AuthSession,
                    target_scope: scope,
                    attributes: BTreeMap::from([
                        ("role".into(), "guest".into()),
                        ("tenant".into(), "tenant_a".into()),
                    ]),
                    material_ref: None,
                    verified: true,
                    credential_epoch: st_n8.credential_epoch,
                    expires_at_ms: None,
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
                }),
            },
        )
        .unwrap();
    let st_n9 = store.read_arc().unwrap();
    assert_eq!(
        st_n9.intents["int-explore-admin-sso"].status,
        IntentStatus::Open,
        "Acquiring guest/tenant_a session must NEVER prune alternative admin/tenant_b exploration intents"
    );
}
