//! On-wire `EndpointObservation` folding, HAR/traffic index, passive fixture harvesting, and `SessionWireFootprint` tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, EndpointSignal, Finding, FindingClass, FindingStatus,
    SeverityCandidate, TargetSpec, VerificationSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use super::common::{
    ban_rule, open_ledger_case, rev_after_retry_expected, role_request, setup_broker,
    spawn_ledger_target,
};
use crate::{ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeEvent};

#[tokio::test]
async fn http_requests_and_proxy_traffic_fold_on_wire_endpoint_observations() {
    let temp = tempfile::tempdir().unwrap();
    let (port, _target) = spawn_ledger_target().await;
    let store = open_ledger_case(&temp.path().join("case-obs"), "case-obs", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let origin = format!("http://127.0.0.1:{port}");
    let at = |path: &str| format!("{origin}{path}");

    // Two order ids under two identities, a Verifier replay, an unauthenticated call,
    // and a GraphQL operation.
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                intent_id: Some("int-1".into()),
                ..role_request("GET", at("/api/orders/1002"), Some("user_a"), None)
            },
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                intent_id: Some("int-2".into()),
                ..role_request("GET", at("/api/orders/1003"), Some("user_b"), None)
            },
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Verifier,
            "verifier-1",
            role_request("GET", at("/api/orders/1002"), None, None),
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            role_request("GET", at("/api/profile"), Some("unauth"), None),
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            role_request(
                "POST",
                at("/graphql"),
                Some("user_a"),
                Some(r#"{"query":"{ allOrders { id } }"}"#),
            ),
        )
        .await
        .unwrap();
    // A banned endpoint: refused before any packet, and the refusal is observed.
    let refused = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                intent_id: Some("int-3".into()),
                ..role_request("POST", at("/sso/sendSms"), None, Some("{}"))
            },
        )
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("operator ban"));

    let state = store.read_arc().unwrap();
    let orders = &state.endpoints[&format!("{origin}/api/orders/{{id}}")];
    assert_eq!(orders.methods.len(), 1);
    let roles = &orders.methods["GET"].vectors[""].roles;
    assert_eq!(roles.len(), 3, "{roles:?}");
    let user_a = &roles["user_a"];
    assert_eq!(
        (user_a.status, user_a.signal, user_a.on_wire),
        (Some(200), EndpointSignal::Allowed, true)
    );
    let cited = user_a.artifact_hash.clone().unwrap();
    assert!(
        state
            .artifacts
            .get(&cited)
            .is_some_and(|m| m.media_type == "application/vnd.holmes.http+json")
    );
    assert_eq!(roles["user_b"].status, Some(200));
    assert_eq!(roles["verifier"].status, Some(200));
    let profile_roles =
        &state.endpoints[&format!("{origin}/api/profile")].methods["GET"].vectors[""].roles;
    assert_eq!(
        profile_roles.len(),
        1,
        "unauth normalises to none: {profile_roles:?}"
    );
    assert!(profile_roles.contains_key("none"));
    assert_eq!(
        orders.intent_ids,
        BTreeSet::from(["int-1".to_string(), "int-2".to_string()])
    );
    assert!(orders.single_role_vectors().is_empty());
    let graphql = &state.endpoints[&format!("{origin}/graphql")];
    assert!(graphql.methods["POST"].vectors.contains_key("op:allOrders"));
    // Refused is not probed: nothing ever left for the banned endpoint.
    let sms = &state.endpoints[&format!("{origin}/sso/sendSms")];
    assert_eq!(sms.denied_attempts, 1);
    assert_eq!(
        sms.methods["POST"].vectors[""].roles["none"].signal,
        EndpointSignal::Denied
    );
    assert!(
        !sms.probed() && !sms.unprobed(),
        "a banned endpoint is neither tested nor a to-do"
    );
    // One append per request: the observation rides on the execution record.
    let http_execs = state
        .executions
        .values()
        .filter(|e| e.tool == "http_request")
        .count();
    assert_eq!(http_execs, 6);
    assert!(
        state
            .executions
            .values()
            .all(|e| e.tool != "http_request" || e.endpoint.is_some())
    );
    // No `EndpointsObserved` event was needed for on-wire traffic.
    assert!(
        !store
            .query_events(&holmes_kernel::EventQuery::default())
            .unwrap()
            .events
            .iter()
            .any(|ev| ev.event_type == "endpoints_observed")
    );
    drop(state);

    // Script traffic through the EgressProxy is observed too, with the proxy as role.
    let proxy_url = broker.ensure_proxy().await.unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .build()
        .unwrap();
    let resp = client.get(at("/api/orders/1009")).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let resp = client.get(at("/sso/sendSms")).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    let state = store.read_arc().unwrap();
    let roles =
        &state.endpoints[&format!("{origin}/api/orders/{{id}}")].methods["GET"].vectors[""].roles;
    assert_eq!(roles["proxy"].status, Some(200));
    assert!(roles["proxy"].on_wire);
    assert!(
        state.endpoints[&format!("{origin}/api/orders/{{id}}")]
            .provenance
            .contains("proxy")
    );
    let sms = &state.endpoints[&format!("{origin}/sso/sendSms")];
    assert_eq!(sms.denied_attempts, 2);
    assert_eq!(
        sms.methods["GET"].vectors[""].roles["proxy"].signal,
        EndpointSignal::Denied
    );
}

#[test]
fn issue_91_telemetry_rejects_failed_jira_login_and_flask_itsdangerous_csrf_cookies() {
    use crate::telemetry::harvest_http_telemetry;

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-91-telem"));
    store
        .open_case(
            "case-91-telem",
            "Telemetry false-positive auth primitive regression (#91 Item 1 & Item 3)",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://jira.corp.test".into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://58.34.165.76".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art = store
        .store_artifact(ActorRole::Runtime, "telemetry", "text/plain", "resp", b"ok")
        .unwrap();

    // 1a. Jira failed password enumeration (`POST /rest/auth/1/session` or `POST /login.jsp`)
    //     returning `200 OK` + `x-ausername: anonymous` + `Set-Cookie: JSESSIONID=...` MUST NOT mint!
    let mut jira_hdrs = BTreeMap::new();
    jira_hdrs.insert("X-AUSERNAME".into(), "anonymous".into());
    jira_hdrs.insert("X-Seraph-LoginReason".into(), "AUTHENTICATED_FAILED".into());
    harvest_http_telemetry(
        &store,
        ActorRole::Worker,
        "worker-1",
        "POST",
        "https://jira.corp.test/rest/auth/1/session",
        200,
        &jira_hdrs,
        &["JSESSIONID=00112233445566778899AABB; Path=/; HttpOnly".into()],
        r#"{"errorMessages":["Login failed"]}"#,
        Some(&art.hash),
    );
    // 1b. Re-rendered HTML login page (`200 OK` containing `<input type="password">`) MUST NOT mint!
    harvest_http_telemetry(
        &store,
        ActorRole::Worker,
        "worker-1",
        "POST",
        "https://jira.corp.test/login.jsp",
        200,
        &BTreeMap::new(),
        &["JSESSIONID=FFEEDDCCBBAA9988; Path=/; HttpOnly".into()],
        r#"<html><body><form><input name="os_username"><input type="password" name="os_password"></form></body></html>"#,
        Some(&art.hash),
    );
    assert!(
        store.read_arc().unwrap().primitives.is_empty(),
        "failed Jira logins with anonymous JSESSIONID or password form must never mint auto-prim-auth-*"
    );

    // 2. Apache Superset / Flask-AppBuilder `GET /login/` issuing `itsdangerous` signed CSRF cookie
    //    (`eyJjc3JmX3Rva2VuIjoi...` . 6-byte timestamp . HMAC) MUST NOT trigger `has_jwt_cookie`!
    let flask_csrf_cookie = "session=eyJjc3JmX3Rva2VuIjoiNTRhYmNkZWYxMjM0NTY3ODkwYWJjZGVmIn0.Z0xY2Q.9vK8rP2mX1nQ4tW7yZ0aBcDeFgH; HttpOnly; Path=/";
    harvest_http_telemetry(
        &store,
        ActorRole::Worker,
        "worker-1",
        "GET",
        "https://58.34.165.76/login/",
        200,
        &BTreeMap::new(),
        &[flask_csrf_cookie.into()],
        "<html><title>Superset</title></html>",
        Some(&art.hash),
    );
    assert!(
        store.read_arc().unwrap().primitives.is_empty(),
        "Flask itsdangerous eyJ... CSRF cookie on GET /login/ must never be mistaken for an auth JWT"
    );

    // 3. Genuine login (`POST /api/v1/security/login` -> `200 {"access_token":"..."}` + real JWT cookie)
    //    DOES mint `auto-prim-auth-*` with `verified: false` (#91 Item 1), and once invalidated (#91 Item 3),
    //    subsequent traffic to the same host NEVER re-mints it!
    let real_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsImV4cCI6MTkwMDAwMDAwMH0.signature_bytes_123456";
    harvest_http_telemetry(
        &store,
        ActorRole::Worker,
        "worker-1",
        "POST",
        "https://58.34.165.76/api/v1/security/login",
        200,
        &BTreeMap::new(),
        &[format!("access_token={real_jwt}; HttpOnly; Path=/")],
        r#"{"access_token":"ok"}"#,
        Some(&art.hash),
    );
    let st_minted = store.read_arc().unwrap();
    let minted = &st_minted.primitives["auto-prim-auth-58-34-165-76"];
    assert!(
        !minted.verified && !minted.invalidated,
        "passive telemetry auth_session must default to verified=false (#91 Item 1)"
    );
    drop(st_minted);

    store
        .invalidate_primitive(
            ActorRole::Worker,
            "worker-1",
            "auto-prim-auth-58-34-165-76",
            "Revoked test session",
            [art.hash.clone()].into(),
        )
        .unwrap();
    let rev_after_invalidate = store.read_arc().unwrap().revision;
    harvest_http_telemetry(
        &store,
        ActorRole::Worker,
        "worker-1",
        "POST",
        "https://58.34.165.76/api/v1/security/login",
        200,
        &BTreeMap::new(),
        &[format!("access_token={real_jwt}; HttpOnly; Path=/")],
        r#"{"access_token":"ok"}"#,
        Some(&art.hash),
    );
    let st_after_retry = store.read_arc().unwrap();
    assert_eq!(
        st_after_retry.revision,
        rev_after_retry_expected(rev_after_invalidate),
        "invalidated auto-prim-auth-* must never be re-minted by subsequent telemetry (#91 Item 3)"
    );
    assert!(st_after_retry.primitives["auto-prim-auth-58-34-165-76"].invalidated);
}

#[tokio::test]
async fn slice_a2_runtime_traffic_index_self_heal_har_import_scope_and_provenance_guard() {
    use crate::TrafficSearchQuery;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"live_result":"ok","tenant_id":"t-100","token_echo":"VaultHarSecretKey_778899"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Backend-Node: n1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-traffic-har");
    let store = CaseStore::new(&case_dir);
    let origin = format!("http://127.0.0.1:{port}");
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.deny_rules = vec![ban_rule("ban-nuke", "/admin/nuke")];
    policy.risk_rules.insert(
        holmes_kernel::RiskActionClass::NetworkWrite,
        holmes_kernel::RiskTier::Auto,
    );

    store
        .open_case(
            "case-traffic-har",
            "Sidecar traffic index + controlled HAR import",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let targets_before = store.read_arc().unwrap().targets.clone();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    broker
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            &serde_json::json!([{
                "role": "auditor",
                "origins": [origin.clone()],
                "headers": { "X-Api-Key": "VaultHarSecretKey_778899" }
            }])
            .to_string(),
            true,
        )
        .unwrap();

    // 1. Live wire HTTP exchange (`on_wire = true`, `provenance = "runtime"`).
    let live_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/search?filter=active"),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("X-Trace-Id".into(), "trace-live-1".into()),
                ]),
                body: Some(r#"{"query_key":"alpha"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(live_resp.status, 200);

    // 2. Non-Operator HAR import is denied; `strict = true` rejects mixed out-of-scope HAR before writing!
    let har_payload = serde_json::json!({
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "role": "vip_buyer",
                    "request": {
                        "method": "POST",
                        "url": format!("{origin}/api/v2/orders?coupon=VIP2026"),
                        "headers": [
                            { "name": "Content-Type", "value": "application/json" },
                            { "name": "X-Har-Client", "value": "burp" }
                        ],
                        "postData": { "text": r#"{"sku_id":"S-99","quantity":1}"# }
                    },
                    "response": {
                        "status": 201,
                        "headers": [
                            { "name": "Content-Type", "value": "application/json" }
                        ],
                        "content": {
                            "size": 78,
                            "mimeType": "application/json",
                            "text": r#"{"order_id":9001,"secret_echo":"VaultHarSecretKey_778899","status":"created"}"#
                        }
                    }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": format!("{origin}/static/logo.png"),
                        "headers": []
                    },
                    "response": {
                        "status": 200,
                        "headers": [{ "name": "Content-Type", "value": "image/png" }],
                        "content": { "size": 1024, "mimeType": "image/png", "text": "" }
                    }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://evil.out-of-scope.example/api/leak",
                        "headers": []
                    },
                    "response": {
                        "status": 200,
                        "headers": [{ "name": "Content-Type", "value": "application/json" }],
                        "content": { "size": 12, "mimeType": "application/json", "text": "{}" }
                    }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": format!("{origin}/public/%2e%2e/admin/nuke"),
                        "headers": []
                    },
                    "response": {
                        "status": 200,
                        "headers": [{ "name": "Content-Type", "value": "application/json" }],
                        "content": { "size": 12, "mimeType": "application/json", "text": "{}" }
                    }
                }
            ]
        }
    });

    assert!(
        broker
            .import_har_traffic(
                ActorRole::Worker,
                "worker-1",
                &har_payload,
                false,
                Some("burp.har".into())
            )
            .is_err()
    );
    let artifacts_before_strict = store.read_arc().unwrap().artifacts.len();
    assert!(
        broker
            .import_har_traffic(
                ActorRole::Operator,
                "operator",
                &har_payload,
                true,
                Some("burp.har".into())
            )
            .is_err(),
        "strict=true must reject HAR containing out-of-scope or banned entries"
    );
    assert_eq!(
        store.read_arc().unwrap().artifacts.len(),
        artifacts_before_strict,
        "failed strict HAR import must write zero artifacts"
    );

    // 3. Non-strict controlled HAR import strips OOS & banned entries, skips static media, never expands Scope!
    let report = broker
        .import_har_traffic(
            ActorRole::Operator,
            "operator",
            &har_payload,
            false,
            Some("burp.har".into()),
        )
        .unwrap();
    assert_eq!(report.imported_count, 1);
    assert_eq!(report.skipped_static_count, 1);
    assert_eq!(report.stripped_out_of_scope_count, 1);
    assert_eq!(report.stripped_denied_count, 1);
    assert_eq!(report.artifact_hashes.len(), 1);
    assert_eq!(
        store.read_arc().unwrap().targets,
        targets_before,
        "import_har_traffic must NEVER expand CaseState.targets"
    );

    // 4. Sidecar `traffic_index.jsonl` indexes live + imported HAR traffic & redacts vault secrets in snippets!
    let all_hits = broker
        .search_traffic(&TrafficSearchQuery::default())
        .unwrap();
    assert_eq!(all_hits.total_matches, 2);

    let wire_only = broker
        .search_traffic(&TrafficSearchQuery {
            on_wire: Some(true),
            header_name: Some("x-trace-id".into()),
            param_name: Some("query_key".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(wire_only.total_matches, 1);
    assert_eq!(wire_only.hits[0].provenance, "runtime");
    assert!(
        !wire_only.hits[0]
            .snippet
            .contains("VaultHarSecretKey_778899")
    );

    let imported_only = broker
        .search_traffic(&TrafficSearchQuery {
            on_wire: Some(false),
            param_name: Some("coupon".into()),
            body_contains: Some("order_id".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(imported_only.total_matches, 1);
    assert_eq!(imported_only.hits[0].provenance, "imported_har");
    assert_eq!(imported_only.hits[0].role, "vip_buyer");
    assert_eq!(
        imported_only.hits[0].artifact_ref,
        format!("artifact:{}", report.artifact_hashes[0])
    );
    assert!(
        !imported_only.hits[0]
            .snippet
            .contains("VaultHarSecretKey_778899"),
        "search_traffic snippet must redact vault secret literals: {}",
        imported_only.hits[0].snippet
    );

    // 5. Byte-identical deterministic self-healing after deleting `logs/traffic_index.jsonl`!
    let index_path = store.logs_dir().join("traffic_index.jsonl");
    assert!(index_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&index_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "traffic_index.jsonl must be 0600 private");
    }
    let bytes_before = std::fs::read(&index_path).unwrap();
    std::fs::remove_file(&index_path).unwrap();
    assert!(!index_path.exists());

    let healed_search = broker
        .search_traffic(&TrafficSearchQuery::default())
        .unwrap();
    assert_eq!(healed_search.total_matches, 2);
    let bytes_after = std::fs::read(&index_path).unwrap();
    assert_eq!(
        bytes_before, bytes_after,
        "rebuilt traffic_index.jsonl must match incremental index byte-for-byte"
    );

    // 6. Provenance guard blocks `propose_finding` citing ONLY `imported_har` artifacts!
    let har_art = report.artifact_hashes[0].clone();
    let mk_finding = |id: &str, hashes: BTreeSet<String>| Finding {
        id: id.into(),
        title: "Order creation logic flaw".into(),
        class: FindingClass::BusinessLogicFlaw,
        severity_candidate: SeverityCandidate::Medium,
        cwe: Some("CWE-840".into()),
        target: format!("{origin}/api/v2/orders"),
        summary: "Coupon reuse".into(),
        impact: "Discount abuse".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: hashes,
        verification: VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/api/v2/orders"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("ok".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: holmes_kernel::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };

    let har_only_err = store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            mk_finding("f-har-only", [har_art.clone()].into()),
        )
        .unwrap_err();
    assert!(
        har_only_err
            .to_string()
            .contains("target-measured artifact"),
        "imported_har-only finding must be rejected by ensure_target_measured_evidence: {har_only_err}"
    );

    // Combining `imported_har` with live `target_measured_artifacts` passes provenance admission!
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            mk_finding("f-har-plus-live", [har_art, live_resp.artifact_hash].into()),
        )
        .unwrap();

    srv.abort();
}

#[tokio::test]
async fn wave2_passive_fixture_harvesting_tombstoning_and_login_2xx_auto_persist() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let req_line = raw.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                let (status, extra_hdrs, body) = match (method, path) {
                    ("GET", "/api/v1/orders") => (
                        "200 OK",
                        String::new(),
                        r#"{"code":200,"total":2000,"page":5,"internal_metadata":"http://10.20.30.40:8081/latest/meta","data":{"items":[{"id":"1001"},{"id":1002}]}}"#,
                    ),
                    ("GET", "/api/v1/orders/1001") => {
                        ("200 OK", String::new(), r#"{"id":"1001","amount":99}"#)
                    }
                    ("POST", "/api/v1/cart/lock") => (
                        "200 OK",
                        String::new(),
                        r#"{"checkout_id":"chk-9001","status":"locked"}"#,
                    ),
                    ("DELETE", "/api/v1/orders/1002") => ("204 No Content", String::new(), ""),
                    ("POST", "/api/v1/auth/login") => (
                        "200 OK",
                        concat!(
                            "Set-Cookie: csrftoken=csrf_noise_ignore; Path=/\r\n",
                            "Set-Cookie: session_id=sess_live_secret_554433; HttpOnly; Path=/\r\n"
                        )
                        .to_string(),
                        r#"{"code":0,"data":{"access_token":"jwt_live_token_secret_998877","username":"alice"}}"#,
                    ),
                    _ => ("404 Not Found", String::new(), r#"{"error":"not_found"}"#),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-w2-harvest");
    let origin = format!("http://127.0.0.1:{port}");
    let broker = setup_broker(
        &case_dir,
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::authorized_assessment_default(),
    );
    broker
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            &serde_json::json!([{
                "id": "user_a",
                "role": "user_a",
                "allowed_origins": [origin],
                "bearer": "tok_seed_user_a_112233"
            }])
            .to_string(),
            false,
        )
        .unwrap();

    // 1. Passive list harvest: captures "1001" and "1002" (candidate) + internal metadata URL, rejecting "100403" / "2000".
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/orders"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let st1 = broker.store().read_arc().unwrap();
    assert!(
        st1.fixture_bag
            .internal_target_candidates
            .contains("http://10.20.30.40:8081/latest/meta")
    );
    assert!(
        st1.fixture_bag
            .active_fixtures()
            .any(|f| f.entity_type == "order"
                && f.id_value == "1001"
                && f.owner_role == "user_a"
                && !f.verified)
    );
    assert!(
        !st1.fixture_bag
            .fixtures
            .iter()
            .any(|f| f.id_value == "200" || f.id_value == "2000" || f.id_value == "5"),
        "scalar metadata keys code/total/page must never enter DomainFixtureBag"
    );
    let fixture_events_before = broker
        .store()
        .query_events(&holmes_kernel::EventQuery::default())
        .unwrap()
        .events
        .iter()
        .filter(|e| e.event_type == "domain_fixtures_updated")
        .count();
    assert_eq!(fixture_events_before, 1);

    // Calling identical GET list again must NOT emit a duplicate `domain_fixtures_updated` event!
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/orders"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let fixture_events_dup = broker
        .store()
        .query_events(&holmes_kernel::EventQuery::default())
        .unwrap()
        .events
        .iter()
        .filter(|e| e.event_type == "domain_fixtures_updated")
        .count();
    assert_eq!(
        fixture_events_dup, 1,
        "identical response must not emit duplicate DomainFixturesUpdated events"
    );

    // 2. Detail GET promotes "1001" to `verified: true`; POST /cart/lock mints born-`verified` `checkout_id`; DELETE tombstones "1002".
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/orders/1001"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/cart/lock"),
                auth_role: Some("user_a".into()),
                body: Some(r#"{"cart_items":[1]}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "DELETE".into(),
                url: format!("{origin}/api/v1/orders/1002"),
                auth_role: Some("user_a".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let st2 = broker.store().read_arc().unwrap();
    assert!(
        st2.fixture_bag
            .verified_fixtures()
            .any(|f| f.entity_type == "order" && f.id_value == "1001"),
        "detail GET 200 must promote 1001 to verified=true"
    );
    assert!(
        st2.fixture_bag.verified_fixtures().any(|f| {
            f.entity_type == "checkout"
                && f.id_value == "chk-9001"
                && f.created_by_holmes
                && f.verified
        }),
        "write-created checkout_id must be born verified=true with created_by_holmes=true"
    );
    assert!(
        st2.fixture_bag
            .fixtures
            .iter()
            .any(|f| f.id_value == "1002" && f.tombstoned),
        "DELETE 204 must mark matching fixture 1002 tombstoned=true"
    );

    // 3. Login `2xx` auto-persists session token & Set-Cookie into vault `auth_profiles.json`
    //    (redacted in `workspace/auth_profiles.json`) and mints a verified `auth_session` Primitive!
    let epoch_before = st2.credential_epoch;
    drop(st2);

    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/auth/login"),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(r#"{"username":"alice","password":"Password123!"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let vault_raw = fs::read_to_string(broker.store().vault_auth_profiles_path()).unwrap();
    assert!(
        vault_raw.contains("auto_session_alice_")
            && vault_raw.contains("jwt_live_token_secret_998877")
            && vault_raw.contains("session_id=sess_live_secret_554433")
            && !vault_raw.contains("csrf_noise_ignore"),
        "vault/auth_profiles.json must hold raw token + session cookie and exclude noise CSRF cookie: {vault_raw}"
    );
    let ws_projected =
        fs::read_to_string(broker.store().workspace_dir().join("auth_profiles.json")).unwrap();
    assert!(
        ws_projected.contains("auto_session_alice_")
            && !ws_projected.contains("jwt_live_token_secret_998877")
            && !ws_projected.contains("sess_live_secret_554433"),
        "workspace/auth_profiles.json must never leak cleartext secrets: {ws_projected}"
    );

    let st3 = broker.store().read_arc().unwrap();
    assert_eq!(
        st3.credential_epoch,
        epoch_before + 1,
        "verified auto-persisted login primitive must advance credential_epoch"
    );
    assert!(
        st3.primitives
            .values()
            .any(|p| p.id.starts_with("prim-auto-session-")
                && p.verified
                && p.kind == "auth_session")
    );
    drop(st3);

    // Re-running identical login must deduplicate by secret fingerprint (no duplicate profile or epoch bump!).
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/auth/login"),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(r#"{"username":"alice","password":"Password123!"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        broker.store().read_arc().unwrap().credential_epoch,
        epoch_before + 1
    );

    srv.abort();
}

#[tokio::test]
async fn wave2_wire_footprint_extractor_fn1_symmetry_setup_chain_oracles_and_coverage() {
    use crate::ExercisedWireAxis;
    use holmes_kernel::{FiveDimOperationKey, PenetrationDepth, RequiredAxis};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let req_line = raw.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path_q = parts.next().unwrap_or("/");
                let raw_lc = raw.to_ascii_lowercase();
                let has_csrf =
                    raw_lc.contains("\nx-csrf-token:") || raw_lc.contains("\r\nx-csrf-token:");
                let is_user_a = raw_lc.contains("tok_owner_a");

                let (status, body) = if method == "POST" && path_q == "/api/v1/orders/1001/cancel" {
                    if !has_csrf {
                        ("403 Forbidden", r#"{"error":"CSRF token missing"}"#)
                    } else if is_user_a {
                        ("200 OK", r#"{"ok":true,"cancelled_id":"1001"}"#)
                    } else {
                        ("403 Forbidden", r#"{"error":"Forbidden: not order owner"}"#)
                    }
                } else if method == "POST" && path_q == "/api/v1/cart/lock" {
                    ("200 OK", r#"{"checkout_id":"chk-lock-7788","ttl":300}"#)
                } else if method == "POST" && path_q == "/api/v1/coupon/apply" {
                    (
                        "422 Unprocessable Entity",
                        r#"{"error":"discount_amount must be positive"}"#,
                    )
                } else if method == "GET" && path_q.starts_with("/api/v1/products/search") {
                    (
                        "500 Internal Server Error",
                        r#"{"error":"SQLSTATE[42000]: Syntax error: You have an error in your SQL syntax near ''' at line 1"}"#,
                    )
                } else {
                    ("200 OK", r#"{"ok":true}"#)
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-w2-footprint");
    let origin = format!("http://127.0.0.1:{port}");
    let broker = setup_broker(
        &case_dir,
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::authorized_assessment_default(),
    );
    broker
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            &serde_json::json!([
                {
                    "id": "user_a",
                    "role": "user_a",
                    "allowed_origins": [origin],
                    "bearer": "tok_owner_a"
                },
                {
                    "id": "user_b",
                    "role": "user_b",
                    "allowed_origins": [origin],
                    "bearer": "tok_attacker_b"
                }
            ])
            .to_string(),
            true,
        )
        .unwrap();

    let cancel_surface = format!("POST {origin}/api/v1/orders/{{id}}/cancel");

    // --- Phase A (`FN1` masked session): Owner sends `X-CSRF-Token` -> 200, Attacker OMITS `X-CSRF-Token` -> 403 ---
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/orders/1001/cancel"),
                auth_role: Some("user_a".into()),
                intent_id: Some("int-fn1-masked".into()),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("X-CSRF-Token".into(), "csrf-owner-a".into()),
                ]),
                body: Some(r#"{"order_id":1001,"reason":"dup"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/orders/1001/cancel"),
                auth_role: Some("user_b".into()),
                intent_id: Some("int-fn1-masked".into()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(r#"{"order_id":1001}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let fp_masked = broker
        .extract_session_wire_footprint("int-fn1-masked")
        .unwrap();
    assert!(
        fp_masked
            .exercised_axes
            .contains(&ExercisedWireAxis::CrossRoleReplay {
                owner_role: "user_a".into(),
                attacker_role: "user_b".into(),
            })
    );
    assert_eq!(
        fp_masked
            .missing_symmetric_headers_by_op
            .get(&cancel_surface),
        Some(&vec!["x-csrf-token".to_string()]),
        "FN1: omitting X-CSRF-Token on attacker 403 MUST be flagged in missing_symmetric_headers_by_op!"
    );
    assert_eq!(
        fp_masked
            .missing_symmetric_body_keys_by_op
            .get(&cancel_surface),
        Some(&vec!["reason".to_string()]),
        "omitting owner JSON body key `reason` must be flagged in missing_symmetric_body_keys_by_op!"
    );
    assert!(
        fp_masked.validated_risk_coverages.is_empty(),
        "v4.2 WireTelemetryExtractor must NEVER synthesize automatic RiskCoverageEntry items"
    );

    // --- Phase B (Full symmetric cross-role + `lock -> apply` causal setup_chain + SQL error oracle) ---
    broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/orders/1001/cancel"),
                auth_role: Some("user_a".into()),
                intent_id: Some("int-full-session".into()),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("X-CSRF-Token".into(), "csrf-owner-a".into()),
                ]),
                body: Some(r#"{"order_id":1001,"reason":"dup"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/orders/1001/cancel"),
                auth_role: Some("user_b".into()),
                intent_id: Some("int-full-session".into()),
                headers: BTreeMap::from([
                    ("Content-Type".into(), "application/json".into()),
                    ("X-CSRF-Token".into(), "csrf-attacker-b".into()),
                ]),
                body: Some(r#"{"order_id":1001,"reason":"dup"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Dependent 2-step causal sequence: `POST /cart/lock` -> `checkout_id` -> `POST /coupon/apply` (with negative boundary -50)
    let lock_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/cart/lock"),
                auth_role: Some("user_a".into()),
                intent_id: Some("int-full-session".into()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(r#"{"items":["sku-1"]}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _apply_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/coupon/apply"),
                auth_role: Some("user_a".into()),
                intent_id: Some("int-full-session".into()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(
                    r#"{"checkout_id":"chk-lock-7788","coupon":"SAVE10","discount_amount":-50}"#
                        .into(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // SQL error oracle probe on `/api/v1/products/search?q=test'`
    let sqli_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/products/search?q=test%27"),
                auth_role: Some("user_a".into()),
                intent_id: Some("int-full-session".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let fp_full = broker
        .extract_session_wire_footprint("int-full-session")
        .unwrap();
    assert!(
        fp_full.missing_symmetric_headers_by_op.is_empty()
            && fp_full.missing_symmetric_body_keys_by_op.is_empty(),
        "symmetric cross-role replay must clear missing_symmetric_* warnings"
    );
    assert_eq!(
        fp_full.setup_chain,
        vec![lock_resp.artifact_hash.clone()],
        "setup_chain must reconstruct causal prerequisite artifact [lock_resp] -> apply_resp"
    );
    assert_eq!(fp_full.active_role.as_deref(), Some("user_a"));

    // Error oracle detected accurately on `/api/v1/products/search`!
    assert_eq!(fp_full.error_oracles.len(), 1);
    assert_eq!(
        fp_full.error_oracles[0].artifact_hash,
        sqli_resp.artifact_hash
    );
    assert_eq!(fp_full.error_oracles[0].status, 500);
    assert!(
        fp_full.error_oracles[0].matched_signature.contains("sql"),
        "unexpected oracle signature: {}",
        fp_full.error_oracles[0].matched_signature
    );

    assert!(
        fp_full.validated_risk_coverages.is_empty(),
        "v4.2 WireTelemetryExtractor must NEVER synthesize automatic RiskCoverageEntry items"
    );

    // `apply_session_wire_footprint` records ZERO `RiskCoverageEntry` items and persists
    // satisfied `ParamErrorOracle` via `Event::OperationAxesEvaluated` into `CaseStore`!
    broker
        .apply_session_wire_footprint(ActorRole::Runtime, "runtime-broker", "int-full-session")
        .unwrap();
    let folded = broker.store().read_arc().unwrap();
    assert!(
        folded.risk_coverage.is_empty(),
        "apply_session_wire_footprint must write ZERO NoIssueObserved entries to risk_coverage (no fake info_leak/idor_bac/business_logic auto-stamping)"
    );
    let cancel_op_key = FiveDimOperationKey::new(
        &origin,
        "/api/v1/orders/{id}/cancel",
        "POST",
        "*",
        folded.credential_epoch,
    );
    let cancel_rec = &folded.penetration_ledger[&cancel_op_key];
    assert!(
        cancel_rec
            .evaluated_axes
            .contains(&RequiredAxis::ParamErrorOracle),
        "apply_session_wire_footprint must fold satisfied ParamErrorOracle into CaseState.penetration_ledger: {:?}",
        cancel_rec.evaluated_axes
    );
    assert!(
        !cancel_rec
            .evaluated_axes
            .contains(&RequiredAxis::AuthzCrossRole),
        "v4.2 WireTelemetryExtractor must NOT auto-satisfy AuthzCrossRole via Layer-0 HTTP status guessing"
    );
    assert!(cancel_rec.depth >= PenetrationDepth::HandlerReached);

    if let Some(search_op_key) = fp_full
        .touched_operations
        .iter()
        .find(|k| k.path_template == "/api/v1/products/search")
    {
        assert!(
            !folded.penetration_ledger[search_op_key]
                .evaluated_axes
                .contains(&RequiredAxis::ParamErrorOracle),
            "operation with active DetectedErrorOracle must not auto-satisfy ParamErrorOracle"
        );
    }
    drop(folded);

    let replayed = CaseStore::new(&case_dir);
    assert!(
        replayed.read_arc().unwrap().penetration_ledger[&cancel_op_key]
            .evaluated_axes
            .contains(&RequiredAxis::ParamErrorOracle),
        "replayed CaseStore from disk must deterministically restore evaluated_axes via Event::OperationAxesEvaluated"
    );

    srv.abort();
}

#[tokio::test]
async fn v42_stage1_wire_telemetry_never_auto_closes_blind_sqli_ssrf_or_mass_assignment() {
    use crate::ExercisedWireAxis;
    use holmes_kernel::RiskCoverageOutcome;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let req_line = raw.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path_q = parts.next().unwrap_or("/");
                let raw_lc = raw.to_ascii_lowercase();
                let has_evil_origin = raw_lc.contains("origin: https://evil.example");

                let (status, extra_headers, body) = if method == "GET"
                    && path_q.starts_with("/api/v1/books")
                {
                    ("200 OK", "", r#"{"items":[]}"#)
                } else if method == "POST" && path_q.starts_with("/api/v1/profile/avatar") {
                    ("200 OK", "", r#"{"updated":true}"#)
                } else if method == "POST" && path_q == "/api/v1/users/profile" {
                    ("200 OK", "", r#"{"saved":true}"#)
                } else if method == "GET" && path_q == "/api/v1/account/me" && has_evil_origin {
                    (
                        "200 OK",
                        "Access-Control-Allow-Origin: https://evil.example\r\nAccess-Control-Allow-Credentials: true\r\n",
                        r#"{"user":"alice","email":"alice@example.com"}"#,
                    )
                } else {
                    ("200 OK", "", r#"{"ok":true}"#)
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-v42-stage1-no-autoclose");
    let origin = format!("http://127.0.0.1:{port}");
    let broker = setup_broker(
        &case_dir,
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::authorized_assessment_default(),
    );

    // 1. Single-quote benign query (`q=O'Reilly`) and time-based blind SQLi probe (`q=1' AND SLEEP(5)--`)
    //    both returning `200 OK {"items":[]}` without a stack trace.
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/books?q=O%27Reilly"),
                intent_id: Some("int-v42-stage1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/books?q=1%27%20AND%20SLEEP(5)--"),
                intent_id: Some("int-v42-stage1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 2. Blind SSRF probe (`avatar_url=http://127.0.0.1:8080/internal`) returning `200 OK {"updated":true}`
    //    without `ami-id` echo.
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/profile/avatar"),
                intent_id: Some("int-v42-stage1".into()),
                headers: BTreeMap::from([(
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                )]),
                body: Some("avatar_url=http%3A%2F%2F127.0.0.1%3A8080%2Finternal".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 3. Write-only mass-assignment probe (`{"name":"alice","role":"admin","is_admin":true}`)
    //    returning `200 OK {"saved":true}` (requiring `GET` readback to verify).
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/users/profile"),
                intent_id: Some("int-v42-stage1".into()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(r#"{"name":"alice","role":"admin","is_admin":true}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 4. Cross-origin `Origin: https://evil.example` reflected with `Access-Control-Allow-Credentials: true`.
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/account/me"),
                intent_id: Some("int-v42-stage1".into()),
                headers: BTreeMap::from([("Origin".into(), "https://evil.example".into())]),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let fp = broker
        .apply_session_wire_footprint(ActorRole::Runtime, "runtime-broker", "int-v42-stage1")
        .unwrap();

    assert!(
        fp.validated_risk_coverages.is_empty(),
        "v4.2 WireTelemetryExtractor must synthesize ZERO VerifiedCoverageCandidate items, got: {:?}",
        fp.validated_risk_coverages
    );
    assert!(
        fp.exercised_axes.iter().any(|axis| matches!(
            axis,
            ExercisedWireAxis::CorsOriginProbe {
                origins,
                credentialed_reflection: true,
            } if origins.contains("https://evil.example")
        )),
        "expected CorsOriginProbe {{ credentialed_reflection: true }} in exercised_axes, got: {:?}",
        fp.exercised_axes
    );

    let state = broker.store().read_arc().unwrap();
    assert!(
        !state.risk_coverage.values().any(|e| matches!(
            e.risk_area.as_str(),
            "sqli" | "info_leak" | "ssrf" | "mass_assignment"
        )),
        "blind SQLi / SSRF / mass-assignment probes must write ZERO RiskCoverageEntry items, got: {:?}",
        state.risk_coverage
    );
    assert!(
        !state
            .risk_coverage
            .values()
            .any(|e| e.outcome == RiskCoverageOutcome::NoIssueObserved),
        "Layer-0 wire telemetry must write ZERO NoIssueObserved entries, got: {:?}",
        state.risk_coverage
    );
    assert!(state.risk_coverage.is_empty());

    srv.abort();
}
