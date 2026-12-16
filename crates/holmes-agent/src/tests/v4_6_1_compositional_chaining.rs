//! Holmes v4.6.1 Compositional Capability Chaining, Transport Baseline & Session Renewal Tests.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CapabilityFamily, CapabilityMaterialRef, CaseStore,
    EndpointObservation, FindingStatus, Intent, IntentKind, IntentStatus, OriginPerimeterState,
    Primitive, RiskActionClass, RiskTier, TacticalPhase, TargetSpec, VerificationOutcome,
    VerificationSpec, WireTransformOp,
};
use holmes_runtime::{
    ApprovalHub, DEFAULT_BROWSER_USER_AGENT, HttpProbeRequest, RuntimeBroker, RuntimeEvent,
    encode_multipart_form_data_raw,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::graph::triggers::{evaluate_e2_worker_intent_claim, plan_e75_estate_chain_synthesis};
use crate::mcp::McpRegistry;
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
async fn test_vc1_vc2_vc5_capability_promotion_and_intra_origin_workflow_join() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let consumed_ips: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let consumed_srv = Arc::clone(&consumed_ips);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let consumed = Arc::clone(&consumed_srv);
            tokio::spawn(async move {
                let Some((head, _body)) = read_http1_req(&mut stream).await else {
                    return;
                };
                let first = head.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let ua = header_value_ci(&head, "user-agent").unwrap_or_default();
                if !ua.contains("Mozilla/5.0") {
                    let resp = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 19\r\n\r\n{\"err\":\"ua_policy\"}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if path.starts_with("/api/health") {
                    let resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let client_hdr = header_value_ci(&head, "x-forwarded-for");
                let fresh_ok = match client_hdr {
                    Some(ref ip) if !ip.is_empty() && ip != "203.0.113.1" => {
                        consumed.lock().unwrap().insert(ip.clone())
                    }
                    _ => false,
                };
                if !fresh_ok {
                    let resp = "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 23\r\n\r\n{\"err\":\"rate_throttled\"}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if path.starts_with("/api/files/doc-77") {
                    let auth = header_value_ci(&head, "authorization").unwrap_or_default();
                    if auth == "Bearer tok_member_b" {
                        let body = "{\"doc_id\":\"doc-77\",\"owner\":\"member_a\",\"marker\":\"CONFIDENTIAL_DOC_77\"}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 16\r\n\r\n{\"err\":\"unauth\"}";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    return;
                }
                if path.starts_with("/api/roles/editor") {
                    let resp = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 19\r\n\r\n{\"err\":\"forbidden\"}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let body = "{\"quota_status\":\"active_slot_granted\"}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    store
        .open_case(
            "case-vc1-vc2",
            "Verify compositional capability promotion",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    broker
        .save_vault_auth_profile(
            ActorRole::Operator,
            "operator",
            &json!({
                "role": "user_b",
                "allowed_origins": [origin],
                "header_name": "Authorization",
                "header_value": "Bearer tok_member_b",
                "verified": true
            }),
        )
        .unwrap();

    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx_w1 = ToolContext::new(ActorRole::Worker, "worker-1", None);

    // 1. Default desktop browser UA lets baseline health check pass; file route hits 429 gate block
    //    and role route records 403 surface status.
    let h_ok = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/health"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(h_ok.status, 200);

    let blocked_files = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/files/doc-77"),
                auth_role: Some("user_b".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(blocked_files.status, 429);

    let _ = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/roles/editor"),
                auth_role: Some("user_b".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 2. Worker probes gateway header differential, proposes finding with `{{random_ipv4}}`,
    //    Verifier replays with a fresh IPv4 -> Verified -> kernel auto-promotes `prim-from-*`!
    let pos_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/quota"),
                headers: BTreeMap::from([("X-Forwarded-For".into(), "198.51.100.42".into())]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pos_probe.status, 200);

    let prop_out = executor
        .execute(
            &ctx_w1,
            "propose_finding",
            json!({
                "id": "finding-header-gate-trust",
                "title": "Gateway trusts client X-Forwarded-For for quota enforcement",
                "class": "authentication_bypass",
                "claim_kind": "config",
                "severity_candidate": "medium",
                "target": format!("{origin}/api/quota"),
                "summary": "Client-supplied X-Forwarded-For rotates rate bucket.",
                "impact": "Per-IP rate throttling can be rotated per request.",
                "artifact_hashes": [pos_probe.artifact_hash, blocked_files.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/quota"),
                    "headers": { "X-Forwarded-For": "{{random_ipv4}}" },
                    "expect_status": 200,
                    "expect_body_contains": "active_slot_granted",
                    "negative_control_url": format!("{origin}/api/quota"),
                    "negative_control_headers": { "X-Forwarded-For": "203.0.113.1" },
                    "negative_control_must_not_contain": "active_slot_granted"
                }
            }),
        )
        .await;
    assert!(!prop_out.is_error, "propose failed: {}", prop_out.content);

    let receipt = broker
        .run_verification("verifier-1", None, "finding-header-gate-trust")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Verified,
        "fresh random_ipv4 macro must verify cleanly: {}",
        receipt.summary
    );

    let st_after_ver = store.read_arc().unwrap();
    let prim_id = "prim-from-finding-header-gate-trust";
    assert!(
        st_after_ver
            .primitives
            .get(prim_id)
            .is_some_and(|p| p.verified),
        "Verified header trust finding must auto-promote to verified Primitive"
    );
    let cc = st_after_ver.capability_contracts.get(prim_id).unwrap();
    assert_eq!(cc.family, CapabilityFamily::ClientIdentityOrFilterBypass);
    assert!(matches!(
        cc.material_ref,
        Some(CapabilityMaterialRef::WireTransform { .. })
    ));

    // 3. E7.5 deterministically synthesizes Intra-Origin unblock (`int-e75-unblock-*`) AND
    //    forward internal-trust escalation (`int-e75-trust-esc-*`) intents in 0 LLM tokens!
    let e75_planned = plan_e75_estate_chain_synthesis(&st_after_ver, &broker);
    let unblock_intent = e75_planned
        .iter()
        .find(|i| i.id.starts_with("int-e75-unblock-"))
        .expect("E7.5 must synthesize int-e75-unblock-* for blocked /api/files surface")
        .clone();
    assert!(unblock_intent.source_primitive_ids.contains(prim_id));
    assert!(
        e75_planned
            .iter()
            .any(|i| i.id.starts_with("int-e75-trust-esc-")),
        "E7.5 must synthesize forward internal-trust escalation intent for 403 /api/roles route"
    );

    store
        .upsert_intent(ActorRole::Runtime, "e7.5", unblock_intent.clone())
        .unwrap();

    // 4. Downstream Worker executing `unblock_intent` automatically gets `WireTransform` layered
    //    by `RuntimeBroker`, and `propose_finding` compiles a self-contained chained PoC!
    let downstream_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/files/doc-77"),
                intent_id: Some(unblock_intent.id.clone()),
                auth_role: Some("user_b".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        downstream_resp.status, 200,
        "RuntimeBroker must auto-layer upstream WireTransform onto chained intent requests"
    );

    let ctx_w2 = ToolContext::new(
        ActorRole::Worker,
        "worker-2",
        Some(unblock_intent.id.clone()),
    );
    let downstream_prop = executor
        .execute(
            &ctx_w2,
            "propose_finding",
            json!({
                "id": "finding-files-cross-account-read",
                "title": "Cross-account document read on /api/files/{id}",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/files/doc-77"),
                "summary": "Account user_b reads member_a document doc-77.",
                "impact": "Unauthorized cross-account document disclosure.",
                "artifact_hashes": [downstream_resp.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/files/doc-77"),
                    "auth_profile": "user_b",
                    "expect_status": 200,
                    "expect_body_contains": "CONFIDENTIAL_DOC_77",
                    "negative_control_url": format!("{origin}/api/files/doc-77"),
                    "negative_control_auth_profile": "none",
                    "negative_control_must_not_contain": "CONFIDENTIAL_DOC_77"
                }
            }),
        )
        .await;
    assert!(
        !downstream_prop.is_error,
        "downstream propose failed: {}",
        downstream_prop.content
    );

    let downstream_rec = broker
        .run_verification("verifier-2", None, "finding-files-cross-account-read")
        .await
        .unwrap();
    assert_eq!(
        downstream_rec.outcome,
        VerificationOutcome::Verified,
        "Self-contained chained VerificationSpec must verify independently in clean Verifier: {}",
        downstream_rec.summary
    );

    let final_st = store.read_arc().unwrap();
    assert_eq!(
        final_st
            .findings
            .get("finding-files-cross-account-read")
            .unwrap()
            .status,
        FindingStatus::Verified
    );
    assert!(
        final_st
            .chained_from_finding_ids("finding-files-cross-account-read")
            .contains("finding-header-gate-trust"),
        "Downstream finding must record chained_from_finding_ids provenance"
    );
}

#[tokio::test]
async fn test_vc3_perimeter_detector_header_diff_and_transport_profile() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let enforce_origin_hdr = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let enforce_srv = Arc::clone(&enforce_origin_hdr);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let enf = Arc::clone(&enforce_srv);
            tokio::spawn(async move {
                let Some((head, _)) = read_http1_req(&mut stream).await else {
                    return;
                };
                let ua = header_value_ci(&head, "user-agent").unwrap_or_default();
                assert!(ua.contains("Mozilla/5.0"), "unexpected UA: {ua}");
                if !ua.contains("HeadlessChrome") {
                    assert_eq!(ua, DEFAULT_BROWSER_USER_AGENT);
                }
                if enf.load(std::sync::atomic::Ordering::Relaxed)
                    && header_value_ci(&head, "origin").is_none()
                {
                    let resp = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 20\r\n\r\n{\"err\":\"missing_or\"}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}";
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    store
        .open_case(
            "case-vc3",
            "Verify perimeter circuit breaker and transport profile",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    // Seed prior working routes `/api/a` and `/api/b`.
    for p in ["/api/a", "/api/b"] {
        let r = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin}{p}"),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
    }

    // Enable perimeter header gate: 3 consecutive 403s across >=2 previously reachable routes trip `OriginPerimeterState::Blocked`.
    enforce_origin_hdr.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut last_blocked_hash = String::new();
    for p in ["/api/a", "/api/b", "/api/c"] {
        let r = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin}{p}"),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, 403);
        last_blocked_hash = r.artifact_hash;
    }

    let st_blocked = store.read_arc().unwrap();
    assert!(matches!(
        st_blocked.origin_perimeter_states.get(&origin),
        Some(OriginPerimeterState::Blocked { .. })
    ));

    // Routine business intent on blocked origin is paused while E7.5 spawns single-flight `int-perimeter-unblock-*`.
    let routine = Intent {
        id: "int-routine-work".into(),
        title: "Routine endpoint check".into(),
        description: "Check /api/a".into(),
        kind: IntentKind::DeepDive,
        target: Some(format!("{origin}/api/a")),
        priority: 140,
        status: IntentStatus::Open,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead", routine)
        .unwrap();
    let st_with_routine = store.read_arc().unwrap();
    assert!(
        st_with_routine
            .next_claimable_intents("worker-1", 10_000, 16)
            .is_empty(),
        "Routine intents must pause while OriginPerimeterState::Blocked is active"
    );

    // In v4.6.3, deterministic 0-token `E7.4` reflex runs first before spawning an LLM fallback
    // worker. Since this mock server requires an `Origin` header (not a client-IP header), reflex
    // exhausts cleanly and sets `reflex_exhausted = true`, unlocking `int-perimeter-unblock-*`.
    let reflex_out = broker
        .run_deterministic_perimeter_unblock_reflex(&origin, 0)
        .await;
    assert_eq!(
        reflex_out,
        holmes_runtime::broker::perimeter_reflex::PerimeterReflexOutcome::Exhausted
    );
    let st_after_reflex = store.read_arc().unwrap();
    let planned = plan_e75_estate_chain_synthesis(&st_after_reflex, &broker);
    assert!(
        planned
            .iter()
            .any(|i| i.id.starts_with("int-perimeter-unblock-")),
        "E7.5 must spawn single-flight int-perimeter-unblock-* diagnostic intent"
    );

    // Run `diff_browser_wire_headers`, verify with `Origin` header, and call `upsert_origin_transport_profile`.
    let diff = broker
        .diff_browser_wire_headers(ActorRole::Worker, "worker-1", &last_blocked_hash, None)
        .await
        .unwrap();
    assert!(
        diff["missing_in_raw_client"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.eq_ignore_ascii_case("origin"))
    );

    let verify_pass = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/a"),
                headers: BTreeMap::from([("Origin".into(), origin.clone())]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(verify_pass.status, 200);

    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx = ToolContext::new(ActorRole::Worker, "worker-1", None);
    let upsert_res = executor
        .execute(
            &ctx,
            "upsert_origin_transport_profile",
            json!({
                "origin": origin,
                "default_headers": { "Origin": origin },
                "anchor_artifact_hash": verify_pass.artifact_hash
            }),
        )
        .await;
    assert!(!upsert_res.is_error, "{}", upsert_res.content);

    // Subsequent requests inherit `Origin` automatically and routine intents immediately unblock!
    let inherited = broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/b"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(inherited.status, 200);
    let st_unblocked = store.read_arc().unwrap();
    assert_eq!(
        st_unblocked
            .next_claimable_intents("worker-2", 20_000, 16)
            .len(),
        1
    );
}

fn b64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        }
    }
    out
}

fn build_hs256_shaped_jwt(exp_secs: u64, sub: &str) -> String {
    let hdr = b64url_no_pad(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = b64url_no_pad(format!(r#"{{"sub":"{sub}","exp":{exp_secs}}}"#).as_bytes());
    format!("{hdr}.{payload}.sig_stub_value")
}

#[tokio::test]
async fn test_vc4_jwt_singleflight_renewal_and_burner_tier_isolation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let refresh_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fresh_exp = (holmes_kernel::unix_millis() / 1000) + 900;
    let fresh_jwt = build_hs256_shaped_jwt(fresh_exp, "user_a");
    let fresh_jwt_srv = fresh_jwt.clone();
    let refresh_srv = Arc::clone(&refresh_hits);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let rh = Arc::clone(&refresh_srv);
            let fjwt = fresh_jwt_srv.clone();
            tokio::spawn(async move {
                let Some((head, _)) = read_http1_req(&mut stream).await else {
                    return;
                };
                let first = head.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                if path == "/api/auth/refresh" {
                    rh.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let body = format!(r#"{{"token":"{fjwt}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if path == "/api/probe-ban" {
                    let body = r#"{"error":"Account is banned due to policy"}"#;
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let auth = header_value_ci(&head, "authorization").unwrap_or_default();
                if auth == format!("Bearer {fjwt}") {
                    let body = "{\"auth\":\"new\"}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let body = "{\"err\":\"expired\"}";
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    store
        .open_case(
            "case-vc4",
            "Verify 0-Token JWT refresh and burner isolation",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    let expiring_exp = (holmes_kernel::unix_millis() / 1000) + 10; // <= 60s pre-expiry window!
    let expiring_jwt = build_hs256_shaped_jwt(expiring_exp, "user_a");
    broker
        .save_vault_auth_profile(
            ActorRole::Operator,
            "operator",
            &json!([
                {
                    "role": "user_a",
                    "allowed_origins": [origin],
                    "header_name": "Authorization",
                    "header_value": format!("Bearer {expiring_jwt}"),
                    "refresh_url": format!("{origin}/api/auth/refresh"),
                    "refresh_token": "rt_secret_cookie_1",
                    "verified": true
                },
                {
                    "role": "burner_probe_1",
                    "allowed_origins": [origin],
                    "header_name": "Authorization",
                    "header_value": "Bearer burner_tok_1",
                    "verified": true
                }
            ]),
        )
        .unwrap();

    // Pre-expiry single-flight refresh renews `user_a` seamlessly before hitting `/api/profile`!
    let r_profile = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/profile"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r_profile.status, 200);
    assert_eq!(refresh_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Account ban on `burner_probe_1` tombstones ONLY `burner_probe_1`, leaving `user_a` (`clean_baseline`) active.
    let _ = broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/probe-ban"),
                auth_role: Some("burner_probe_1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let proj_raw =
        std::fs::read_to_string(store.workspace_dir().join("auth_profiles.json")).unwrap();
    let proj: serde_json::Value = serde_json::from_str(&proj_raw).unwrap();
    let arr = proj.as_array().unwrap();
    let ua_entry = arr.iter().find(|e| e["role"] == "user_a").unwrap();
    let burner_entry = arr.iter().find(|e| e["role"] == "burner_probe_1").unwrap();
    assert_eq!(ua_entry["principal_tier"], "clean_baseline");
    assert_eq!(ua_entry["tombstoned_banned"], false);
    assert_eq!(burner_entry["principal_tier"], "burner_probe");
    assert_eq!(burner_entry["tombstoned_banned"], true);
}

#[tokio::test]
async fn test_vc4_vc5_streaming_dag_phase3_cap_and_multipart_verbatim_filename() {
    // 1. VC5 & VC5.1: `encode_multipart_form_data_raw` orders non-file metadata fields BEFORE file
    //    streams (RFC 7578 §4.3 / Multer streaming compatibility), preserves relative/encoded
    //    `filename` byte-for-byte, and supports `value_base64: "{{minimal_png_base64}}"` binary payloads!
    let raw_parts = vec![
        holmes_kernel::MultipartPartSpec {
            name: "file".into(),
            filename: Some("..%2f..%2fpublic%2fcanary.txt".into()),
            content_type: Some("text/plain".into()),
            value: "canary_payload_461".into(),
            value_base64: None,
        },
        holmes_kernel::MultipartPartSpec {
            name: "file_id".into(),
            filename: None,
            content_type: None,
            value: "7e372c69-065f-4ea1-bcd4-d0d81fb32bc4".into(),
            value_base64: None,
        },
        holmes_kernel::MultipartPartSpec {
            name: "endpoint".into(),
            filename: None,
            content_type: None,
            value: "agents".into(),
            value_base64: None,
        },
    ];
    let (ct, wire_body) = encode_multipart_form_data_raw(&raw_parts).unwrap();
    assert!(ct.starts_with("multipart/form-data; boundary=----HolmesFormBoundary"));
    assert!(
        wire_body.contains("filename=\"..%2f..%2fpublic%2fcanary.txt\""),
        "multipart wire serializer must preserve encoded filename verbatim: {wire_body}"
    );
    let pos_file_id = wire_body.find("name=\"file_id\"").unwrap();
    let pos_endpoint = wire_body.find("name=\"endpoint\"").unwrap();
    let pos_file_stream = wire_body.find("name=\"file\"").unwrap();
    assert!(
        pos_file_id < pos_file_stream && pos_endpoint < pos_file_stream,
        "RFC 7578 §4.3: non-file text fields must precede file stream parts for Multer/Busboy compatibility"
    );

    let bin_expanded = holmes_runtime::expand_run_scoped_macros_in_multipart_parts(&[
        holmes_kernel::MultipartPartSpec {
            name: "file".into(),
            filename: Some("canary.png".into()),
            content_type: Some("image/png".into()),
            value: String::new(),
            value_base64: Some("{{minimal_png_base64}}".into()),
        },
        holmes_kernel::MultipartPartSpec {
            name: "file_id".into(),
            filename: None,
            content_type: None,
            value: "{{random_uuid}}".into(),
            value_base64: None,
        },
    ]);
    let (_bin_ct, bin_wire) = encode_multipart_form_data_raw(&bin_expanded).unwrap();
    assert!(
        bin_wire.starts_with(holmes_runtime::RAW_WIRE_BYTES_B64_PREFIX),
        "binary PNG multipart body must use lossless raw base64 wire transport"
    );

    // 1b. VC4.1: Strategist anti-omnibus sizing guard rejects 5+ bundled collections in one intent
    //     while permitting focused 1-2 module intents.
    assert!(
        crate::tools::detect_omnibus_exploitation_intent(
            "跨用户对象级授权：会话/消息/文件/预设/书签/共享链接",
            "Test cross-user isolation"
        )
        .is_some()
    );
    assert!(
        crate::tools::detect_omnibus_exploitation_intent(
            "Cross-user write-body ownership injection on /api/presets and /api/tags",
            "Test POST /api/presets body user field"
        )
        .is_none()
    );

    // 2. VC4: Streaming capability unblocking on active `Claimed` `ModuleMap` + `Phase3PerimeterHygiene` slot cap.
    let tmp = tempfile::tempdir().unwrap();
    let (store, _broker) = make_broker(tmp.path());
    let origin = "http://127.0.0.1:19080";
    let policy = BoundaryPolicy {
        max_concurrent_workers: 4,
        ..Default::default()
    };
    store
        .open_case(
            "case-vc4-sched",
            "Verify streaming DAG unlock and Phase 3 slot cap",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let art = store
        .store_artifact(ActorRole::Runtime, "rt", "text/plain", "seed", b"ok")
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-auth-ready".into(),
                kind: "auth_session".into(),
                target: origin.into(),
                summary: "Dual session ready".into(),
                artifact_hashes: BTreeSet::from([art.hash]),
                verified: true,
                ..Default::default()
            },
        )
        .unwrap();

    let recon_dep = Intent {
        id: "int-postauth-modulemap-1".into(),
        title: "Long post-auth module map".into(),
        description: "Scan JS chunks".into(),
        kind: IntentKind::ModuleMap,
        target: Some(origin.into()),
        priority: 140,
        status: IntentStatus::Open,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead", recon_dep)
        .unwrap();
    store
        .claim_intent(
            store.current_revision(),
            "int-postauth-modulemap-1",
            "worker-1",
            600_000,
        )
        .unwrap();

    let bola_downstream = Intent {
        id: "int-bola-crossuser-1".into(),
        title: "Cross-user BOLA sweep".into(),
        description: "Test cross-user endpoints".into(),
        kind: IntentKind::DeepDive,
        target: Some(origin.into()),
        priority: 150,
        status: IntentStatus::Open,
        depends_on_intent_ids: BTreeSet::from(["int-postauth-modulemap-1".to_string()]),
        required_capabilities: BTreeSet::from(["auth_session".to_string()]),
        tactical_phase: TacticalPhase::Phase2CoreImpact,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead", bola_downstream)
        .unwrap();

    // Before 5 API routes exist, downstream remains blocked on Claimed ModuleMap.
    let st_before = store.read_arc().unwrap();
    assert!(!st_before.is_intent_dag_ready_at(
        st_before.intents.get("int-bola-crossuser-1").unwrap(),
        10_000
    ));

    // Observe 5 non-static API routes while `int-postauth-modulemap-1` is STILL `Claimed`:
    let obs: Vec<EndpointObservation> = (1..=5)
        .map(|i| {
            serde_json::from_value::<EndpointObservation>(json!({
                "origin": origin,
                "method": "GET",
                "path": format!("/api/v1/res{i}"),
                "path_template": format!("/api/v1/res{i}"),
                "role": "user_a",
                "vector": "",
                "status": 200,
                "signal": "allowed",
                "content_type": "application/json",
                "body_len": 32,
                "actor": "worker",
                "execution_id": format!("exec-r{i}"),
                "on_wire": true,
                "observed_at_ms": 12_000
            }))
            .unwrap()
        })
        .collect();
    store
        .append_latest(
            ActorRole::Runtime,
            "rt",
            holmes_kernel::Event::EndpointsObserved {
                observations: obs,
                source: "runtime".into(),
            },
        )
        .unwrap();

    let st_streamed = store.read_arc().unwrap();
    assert!(
        st_streamed.is_intent_dag_ready_at(
            st_streamed.intents.get("int-bola-crossuser-1").unwrap(),
            15_000
        ),
        "Phase 2 BOLA intent must stream-unblock as soon as auth_session + >=5 API routes exist!"
    );

    // Add two `Phase3PerimeterHygiene` intents (one via `risk_area`, one via keyword derivation):
    // claim 1 on `worker-2`, verify `worker-4` refuses a 2nd `Phase 3` slot while `Phase 1/2` intents remain active!
    let now_base = holmes_kernel::unix_millis();
    for k in [1, 2] {
        let p3 = Intent {
            id: format!("int-cors-hygiene-{k}"),
            title: format!("CORS header hygiene check {k}"),
            description: "Check CORS headers".into(),
            kind: IntentKind::DeepDive,
            target: Some(origin.into()),
            priority: 125,
            status: IntentStatus::Open,
            risk_area: (k == 1).then(|| "cors_misconfig".to_string()),
            tactical_phase: TacticalPhase::Phase3PerimeterHygiene,
            ..Intent::default()
        };
        store.upsert_intent(ActorRole::Lead, "lead", p3).unwrap();
    }
    store
        .claim_intent(
            store.current_revision(),
            "int-cors-hygiene-1",
            "worker-2",
            600_000,
        )
        .unwrap();
    store
        .claim_intent(
            store.current_revision(),
            "int-bola-crossuser-1",
            "worker-3",
            600_000,
        )
        .unwrap();

    let st_cap = store.read_arc().unwrap();
    assert_eq!(
        st_cap
            .intents
            .get("int-cors-hygiene-2")
            .unwrap()
            .tactical_phase,
        TacticalPhase::Phase3PerimeterHygiene
    );
    let claim_w4 =
        evaluate_e2_worker_intent_claim(&st_cap, "worker-4", None, true, now_base + 5_000);
    assert!(
        claim_w4.is_none(),
        "Phase3PerimeterHygiene must be capped at <= 1 concurrent slot while Phase 1/2 work is active, got {claim_w4:?}"
    );
}

#[tokio::test]
async fn test_vc1_vc2_cross_tenant_state_write_prepend_wire_steps_second_order_chain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let shared_template = Arc::new(Mutex::new("default_clean_banner".to_string()));
    let tpl_srv = Arc::clone(&shared_template);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tpl = Arc::clone(&tpl_srv);
            tokio::spawn(async move {
                let Some((head, body)) = read_http1_req(&mut stream).await else {
                    return;
                };
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let auth = header_value_ci(&head, "authorization").unwrap_or_default();

                if method == "POST" && path == "/api/agents/shared-cfg/config" {
                    if auth == "Bearer tok_member_b" || auth == "Bearer tok_member_a" {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body)
                            && let Some(b_str) = v.get("banner").and_then(|x| x.as_str())
                        {
                            *tpl.lock().unwrap() = b_str.to_string();
                        }
                        let resp_body =
                            format!("{{\"updated_banner\":\"{}\"}}", *tpl.lock().unwrap());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let resp_body = "{\"err\":\"unauth\"}";
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    return;
                }
                if method == "GET" && path == "/api/agents/shared-cfg/render" {
                    if auth == "Bearer tok_member_a" {
                        let cur = tpl.lock().unwrap().clone();
                        let resp_body =
                            format!("{{\"tenant\":\"member_a\",\"rendered\":\"RENDERED::{cur}\"}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let resp_body = "{\"err\":\"forbidden\"}";
                        let resp = format!(
                            "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    return;
                }
                let resp =
                    "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";
                let _ = stream.write_all(resp.as_bytes()).await;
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
            "case-vc1-state-chain",
            "Verify CrossTenantStateWrite -> E7.5 state-chain -> PrependWireSteps PoC compilation",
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
                    "header_value": "Bearer tok_member_a",
                    "verified": true
                },
                {
                    "role": "user_b",
                    "allowed_origins": [origin],
                    "header_name": "Authorization",
                    "header_value": "Bearer tok_member_b",
                    "verified": true
                }
            ]),
        )
        .unwrap();

    // 1. Observe both producer (`/api/agents/shared-cfg/config`) and consumer (`/api/agents/shared-cfg/render`).
    let write_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/agents/shared-cfg/config"),
                auth_role: Some("user_b".into()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some("{\"banner\":\"SECOND_ORDER_MARKER_461\"}".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(write_probe.status, 200);

    let consumer_baseline = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/agents/shared-cfg/render"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(consumer_baseline.status, 200);

    // 2. Propose & verify upstream `CrossTenantStateWrite` finding (`claim_kind: "mutate"`).
    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx_w1 = ToolContext::new(ActorRole::Worker, "worker-1", None);
    let up_prop = executor
        .execute(
            &ctx_w1,
            "propose_finding",
            json!({
                "id": "finding-cross-tenant-cfg-write",
                "title": "Cross-tenant configuration write on /api/agents/shared-cfg/config",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/api/agents/shared-cfg/config"),
                "summary": "user_b overwrites member_a shared agent configuration.",
                "impact": "Cross-tenant state modification of agent banner template.",
                "artifact_hashes": [write_probe.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/api/agents/shared-cfg/config"),
                    "auth_profile": "user_b",
                    "headers": { "Content-Type": "application/json" },
                    "body": "{\"banner\":\"SECOND_ORDER_MARKER_461\"}",
                    "expect_status": 200,
                    "expect_body_contains": "SECOND_ORDER_MARKER_461",
                    "negative_control_url": format!("{origin}/api/agents/shared-cfg/config"),
                    "negative_control_method": "POST",
                    "negative_control_auth_profile": "none",
                    "negative_control_body": "{\"banner\":\"neg_{{random_slug}}\"}",
                    "negative_control_must_not_contain": "SECOND_ORDER_MARKER_461"
                }
            }),
        )
        .await;
    assert!(
        !up_prop.is_error,
        "upstream propose failed: {}",
        up_prop.content
    );

    let up_rec = broker
        .run_verification("verifier-1", None, "finding-cross-tenant-cfg-write")
        .await
        .unwrap();
    assert_eq!(
        up_rec.outcome,
        VerificationOutcome::Verified,
        "{}",
        up_rec.summary
    );

    let st_after_up = store.read_arc().unwrap();
    let prim_id = "prim-from-finding-cross-tenant-cfg-write";
    let cc = st_after_up
        .capability_contracts
        .get(prim_id)
        .expect("Verified mutate finding must auto-promote CrossTenantStateWrite capability");
    assert_eq!(cc.family, CapabilityFamily::CrossTenantStateWrite);
    assert!(matches!(
        &cc.material_ref,
        Some(CapabilityMaterialRef::WireTransform { material })
            if matches!(material.ops.first(), Some(WireTransformOp::PrependWireSteps { .. }))
    ));

    // 3. E7.5 synthesizes `int-e75-state-chain-*` targeting consumer `/api/agents/shared-cfg/render`!
    let e75_intents = plan_e75_estate_chain_synthesis(&st_after_up, &broker);
    let chain_intent = e75_intents
        .iter()
        .find(|i| i.id.starts_with("int-e75-state-chain-"))
        .expect("E7.5 must synthesize int-e75-state-chain-* for downstream consumer route")
        .clone();
    assert!(chain_intent.source_primitive_ids.contains(prim_id));
    store
        .upsert_intent(ActorRole::Runtime, "e7.5", chain_intent.clone())
        .unwrap();

    // 4. Worker 2 proposes downstream second-order consumer finding using a simple 1-step `http_replay`
    //    `GET /api/agents/shared-cfg/render` under `chain_intent`; `propose_finding` compiles it into a
    //    self-contained 2-step `HttpSequence` (`chain_prereq_0` POST + consumer GET)!
    let ctx_w2 = ToolContext::new(ActorRole::Worker, "worker-2", Some(chain_intent.id.clone()));
    let down_prop = executor
        .execute(
            &ctx_w2,
            "propose_finding",
            json!({
                "id": "finding-second-order-consumer-render",
                "title": "Second-order cross-tenant template injection rendered in member_a workspace",
                "class": "business_logic_flaw",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/agents/shared-cfg/render"),
                "summary": "Cross-tenant config write propagates into member_a render endpoint.",
                "impact": "Second-order cross-tenant payload rendering in victim context.",
                "artifact_hashes": [consumer_baseline.artifact_hash, write_probe.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/agents/shared-cfg/render"),
                    "auth_profile": "user_a",
                    "expect_status": 200,
                    "expect_body_contains": "RENDERED::SECOND_ORDER_MARKER_461",
                    "negative_control_url": format!("{origin}/api/agents/shared-cfg/render"),
                    "negative_control_auth_profile": "none",
                    "negative_control_must_not_contain": "RENDERED::SECOND_ORDER_MARKER_461"
                }
            }),
        )
        .await;
    assert!(
        !down_prop.is_error,
        "downstream propose failed: {}",
        down_prop.content
    );

    // Reset server state BEFORE running clean Verifier: proves compiled `HttpSequence` genuinely
    // replays the prepended `chain_prereq_0` producer write step before checking consumer render!
    *shared_template.lock().unwrap() = "reset_clean_state_before_verifier".to_string();

    let down_rec = broker
        .run_verification("verifier-2", None, "finding-second-order-consumer-render")
        .await
        .unwrap();
    assert_eq!(
        down_rec.outcome,
        VerificationOutcome::Verified,
        "Compiled 2-step PrependWireSteps HttpSequence must independently re-seed state and verify: {}",
        down_rec.summary
    );

    let final_st = store.read_arc().unwrap();
    let down_f = final_st
        .findings
        .get("finding-second-order-consumer-render")
        .unwrap();
    assert!(matches!(
        &down_f.verification,
        VerificationSpec::HttpSequence { steps }
            if steps.len() == 2 && steps[0].is_chained_prerequisite()
    ));
    assert!(
        final_st
            .chained_from_finding_ids("finding-second-order-consumer-render")
            .contains("finding-cross-tenant-cfg-write")
    );
}
