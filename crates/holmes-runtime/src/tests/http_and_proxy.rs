//! HTTP client, `http_batch`, `ApprovalHub`, `EgressProxy`, SSRF, operator bans, and role preauthorization tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use holmes_kernel::{
    ActorRole, ApprovalDecision, BoundaryPolicy, CaseStore, EndpointSignal, ExecutionRecord,
    ExecutionStatus, Finding, FindingClass, FindingStatus, RiskActionClass, RiskTier,
    SeverityCandidate, TargetSpec, VerificationOutcome, VerificationSpec,
    WEB_INTEL_SEARCH_MEDIA_TYPE, WEB_SEARCH_TOOL,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use super::common::{
    ban_get, ban_rule, open_ban_case, open_ledger_case, role_request, setup_broker, spawn_ban_echo,
    spawn_ledger_target, spawn_mock_http_server,
};
use crate::{
    ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeError, RuntimeEvent, ShellExecRequest,
};

#[tokio::test]
async fn live_risk_approval_hub_and_egress_proxy_enforce_scope_and_capture_traffic() {
    let (mock_origin, mock_task) = spawn_mock_http_server().await;
    let temp = tempfile::tempdir().unwrap();
    let broker = setup_broker(
        &temp.path().join("case"),
        vec![TargetSpec::WebOrigin {
            origin: mock_origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );

    // 1. Out-of-scope HTTP request is immediately denied at runtime.
    let denied = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: "http://127.0.0.1:1/out-of-scope".into(),
                headers: BTreeMap::new(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await;
    assert!(denied.is_err());

    // 2. In-scope GET auto-succeeds and captures immutable traffic artifact.
    let get_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{mock_origin}/secret"),
                headers: BTreeMap::new(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status, 200);
    assert!(get_resp.body_preview.contains("holmes-canary-99"));

    // 3. In-scope POST triggers live ApprovalHub -> pauses -> operator approves with pattern!
    let mut rx = broker.subscribe();
    let broker_bg = broker.clone();
    let post_url = format!("{mock_origin}/mutate");
    let post_url_bg = post_url.clone();
    let paused_task = tokio::spawn(async move {
        broker_bg
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "POST".into(),
                    url: post_url_bg,
                    headers: BTreeMap::new(),
                    body: Some("x=1".into()),
                    timeout_secs: Some(5),
                    intent_id: None,
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: None,
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await
    });

    // Wait for ApprovalPending event over live broadcast channel.
    let pending_req = loop {
        match rx.recv().await.unwrap() {
            RuntimeEvent::ApprovalPending { request, .. } => break request,
            _ => continue,
        }
    };
    let rev = broker.store().read_arc().unwrap().revision;
    broker
        .resolve_approval(
            rev,
            &pending_req.id,
            ApprovalDecision::ApprovedPattern {
                pattern: format!("POST {mock_origin}/mutate*"),
            },
            Some("allow mutation on lab endpoint".into()),
        )
        .unwrap();

    let post_resp = paused_task.await.unwrap().unwrap();
    assert_eq!(post_resp.status, 200);
    assert!(post_resp.body_preview.contains("MUTATION_APPLIED"));

    // Second matching POST now auto-succeeds without blocking!
    let post_resp2 = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{mock_origin}/mutate?again=1"),
                headers: BTreeMap::new(),
                body: Some("x=2".into()),
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(post_resp2.status, 200);

    // 4. Transparent EgressProxy captures in-scope HTTP and blocks out-of-scope with 403!
    let proxy_url = broker.ensure_proxy().await.unwrap();
    let proxied_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .build()
        .unwrap();
    let ok_via_proxy = proxied_client
        .get(format!("{mock_origin}/control"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_via_proxy.status().as_u16(), 200);
    assert_eq!(ok_via_proxy.text().await.unwrap(), "public-homepage-ok");

    let blocked_via_proxy = proxied_client
        .get("http://example.invalid/should-block")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_via_proxy.status().as_u16(), 403);

    mock_task.abort();
}

#[tokio::test]
async fn http_request_and_proxy_preserve_multiple_set_cookie_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = "{\"ok\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Set-Cookie: session_id=sess_12345; Path=/; HttpOnly\r\n\
                     Set-Cookie: csrf_token=csrf_99999; Path=/\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case"));
    let origin = format!("http://{addr}");
    store
        .open_case(
            "case-cookies",
            "Verify multiple Set-Cookie preservation",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // 1. Direct `http_request` preserves BOTH Set-Cookie headers.
    let res = broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/login"),
                headers: BTreeMap::new(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(res.set_cookies.len(), 2);
    assert!(
        res.set_cookies
            .iter()
            .any(|c| c.contains("session_id=sess_12345"))
    );
    assert!(
        res.set_cookies
            .iter()
            .any(|c| c.contains("csrf_token=csrf_99999"))
    );

    // 2. Transparent EgressProxy also forwards BOTH Set-Cookie headers intact.
    let proxy_url = broker.ensure_proxy().await.unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .build()
        .unwrap();
    let proxied = client.get(format!("{origin}/login")).send().await.unwrap();
    let cookies: Vec<String> = proxied
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    assert_eq!(cookies.len(), 2);
    assert!(cookies.iter().any(|c| c.contains("session_id=sess_12345")));
    assert!(cookies.iter().any(|c| c.contains("csrf_token=csrf_99999")));

    srv.abort();
}

#[tokio::test]
async fn approval_hub_cancel_all_wakes_waiter_immediately_and_clears_ledger_pending() {
    let temp = tempfile::tempdir().unwrap();
    let broker = setup_broker(
        &temp.path().join("case-cancel-appr"),
        vec![TargetSpec::WebOrigin {
            origin: "http://127.0.0.1:9".into(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );

    let req = holmes_kernel::ApprovalRequest {
        id: "appr-stop-1".into(),
        execution_id: "exec-stop-1".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("127.0.0.1".into()),
        pattern_key: "POST http://127.0.0.1:9/danger".into(),
        summary: "POST /danger".into(),
        details_artifact_hash: None,
        requested_at_ms: 1,
        status: holmes_kernel::ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };

    let hub = broker.approvals().clone();
    let store = broker.store().clone();
    let events = broker.events().clone();
    let waiter = tokio::spawn(async move {
        hub.request_and_wait(&store, &events, req, Duration::from_secs(120))
            .await
    });

    // Wait until pending waiter registers, then cancel_all() and confirm immediate wakeup!
    for _ in 0..30 {
        if broker.approvals().active_waiters() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(broker.approvals().active_waiters(), 1);
    let started = std::time::Instant::now();
    assert_eq!(broker.approvals().cancel_all(), 1);
    let res = waiter.await.unwrap();
    assert!(res.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        broker.store().read_arc().unwrap().pending_approvals_count(),
        0
    );
}

#[tokio::test]
async fn operator_bans_bind_every_actor_and_lifting_restores_access() {
    let temp = tempfile::tempdir().unwrap();
    let (port, seen) = spawn_ban_echo().await;
    let store = open_ban_case(&temp.path().join("case-bans"), "case-bans", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(Duration::from_millis(300));
    let base = format!("http://127.0.0.1:{port}");
    let banned = format!("{base}/sso/sendSms");

    // Before the ban the request reaches the target.
    broker
        .http_request(ActorRole::Worker, "worker-1", ban_get(banned.clone()))
        .await
        .unwrap();
    let before = seen.lock().unwrap().len();

    // The operator bans the path (typed with a different case and a trailing slash).
    let st = store.read_arc().unwrap();
    let st = store
        .add_deny_rule(
            st.revision,
            holmes_kernel::DenyRule {
                path_pattern: "/SSO/SendSms/".into(),
                ..ban_rule("ban-sms", "/sso/sendSms")
            },
        )
        .unwrap();
    assert_eq!(st.policy.deny_rules[0].path_pattern, "/sso/sendsms");

    // Worker, Verifier replay, and the operator's own repeater are all refused.
    for (actor, who) in [
        (ActorRole::Worker, "worker-1"),
        (ActorRole::Verifier, "verifier-1"),
        (ActorRole::Operator, "operator"),
    ] {
        let err = broker
            .http_request(actor, who, ban_get(banned.clone()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, crate::RuntimeError::Denied(m) if m.contains("operator ban `/sso/sendSms`")),
            "{who}: {err}"
        );
    }
    // So is the path typed straight into a command, and a browser render of it.
    let err = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "curl".into(),
                args: vec!["-s".into(), banned.clone()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 10,
                action_class: RiskActionClass::NetworkRead,
                target: None,
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, crate::RuntimeError::Denied(ref m) if m.contains("operator ban")),
        "{err}"
    );
    let err = broker
        .browser_render(ActorRole::Worker, "worker-1", &banned, 500)
        .await
        .unwrap_err();
    assert!(
        matches!(err, crate::RuntimeError::Denied(ref m) if m.contains("operator ban")),
        "{err}"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        before,
        "no request to a banned path may reach the target"
    );
    // Every refusal is on the ledger as a Denied execution.
    let denied = store
        .read_arc()
        .unwrap()
        .executions
        .values()
        .filter(|e| {
            e.status == holmes_kernel::ExecutionStatus::Denied
                && e.error
                    .as_deref()
                    .is_some_and(|e| e.contains("operator ban"))
        })
        .count();
    // Every refusal (including `browser_render`, #52.3) is recorded as a `Denied` execution.
    assert_eq!(
        denied, 5,
        "3 http + 1 shell + 1 browser_render refusal on the ledger"
    );

    // A longer sibling path is NOT collateral damage.
    let ok = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            ban_get(format!("{base}/sso/sendSmsV2")),
        )
        .await
        .unwrap();
    assert_eq!(ok.status, 200);

    // Lifting the ban restores access immediately.
    let rev = store.read_arc().unwrap().revision;
    store.lift_deny_rule(rev, "ban-sms").unwrap();
    let ok = broker
        .http_request(ActorRole::Verifier, "verifier-1", ban_get(banned))
        .await
        .unwrap();
    assert_eq!(ok.status, 200);
}

#[tokio::test]
async fn egress_proxy_refuses_banned_paths_and_banned_hosts() {
    let temp = tempfile::tempdir().unwrap();
    let (port, seen) = spawn_ban_echo().await;
    let store = open_ban_case(
        &temp.path().join("case-proxy-bans"),
        "case-proxy-bans",
        port,
    );
    let st = store.read_arc().unwrap();
    let mut policy = st.policy.clone();
    policy.deny_rules = vec![
        ban_rule("ban-sms", "/sso/sendSms"),
        holmes_kernel::DenyRule {
            id: "ban-host".into(),
            label: "blocked.example.com".into(),
            host: Some("blocked.example.com".into()),
            path_pattern: "/*".into(),
            ..ban_rule("ban-host", "/*")
        },
    ];
    store
        .update_policy(st.revision, policy, "bans for proxy test")
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store, ApprovalHub::new(), tx).unwrap();
    let proxy_url = broker.ensure_proxy().await.unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .build()
        .unwrap();

    // Plain HTTP through the proxy: banned path => 403 and nothing reaches the target.
    let resp = client
        .get(format!("http://127.0.0.1:{port}/sso/sendSms"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    // Allowed path => forwarded.
    let resp = client
        .get(format!("http://127.0.0.1:{port}/api/orders"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        1,
        "only the allowed request was forwarded: {seen:?}"
    );

    // CONNECT only exposes the host, but a host-wide ban is still enforced.
    let proxy_port = broker.proxy_info().await.unwrap().1;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    stream
        .write_all(
            b"CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    let n = stream.read(&mut tmp).await.unwrap();
    buf.extend_from_slice(&tmp[..n]);
    let head = String::from_utf8_lossy(&buf).into_owned();
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "CONNECT to a banned host must be refused: {head}"
    );
}

#[tokio::test]
async fn http_batch_is_gated_bounded_and_stops_on_waf() {
    use crate::MAX_HTTP_BATCH_ITEMS;
    let temp = tempfile::tempdir().unwrap();
    let (port, target) = spawn_ledger_target().await;
    let (other_port, other_target) = spawn_ledger_target().await;
    let store = open_ledger_case(&temp.path().join("case-batch"), "case-batch", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let origin = format!("http://127.0.0.1:{port}");

    // Fail fast, before the first packet: empty, oversized, out of scope, approval-gated.
    let batch = |items: Vec<HttpProbeRequest>, concurrency: usize, stop: bool| {
        broker.http_batch(
            ActorRole::Worker,
            "worker-1",
            items.into_iter().map(|r| (None, r)).collect(),
            concurrency,
            stop,
        )
    };
    assert!(batch(Vec::new(), 4, true).await.is_err());
    let too_many = (0..=MAX_HTTP_BATCH_ITEMS)
        .map(|i| role_request("GET", format!("{origin}/ok?i={i}"), None, None))
        .collect();
    assert!(
        batch(too_many, 4, true)
            .await
            .unwrap_err()
            .to_string()
            .contains("limited to 64")
    );
    let all_oos = vec![role_request(
        "GET",
        format!("http://127.0.0.1:{other_port}/ok"),
        None,
        None,
    )];
    let err = batch(all_oos, 4, true).await.unwrap_err().to_string();
    assert!(
        err.contains("http_batch request #0") && err.contains("BoundaryPolicy"),
        "{err}"
    );
    let all_gated = vec![role_request("DELETE", format!("{origin}/ok"), None, None)];
    let err = batch(all_gated, 4, true).await.unwrap_err().to_string();
    assert!(
        err.contains("interactive approval") && err.contains("request #0"),
        "{err}"
    );
    let banned = vec![role_request(
        "GET",
        format!("{origin}/sso/sendSms"),
        None,
        None,
    )];
    assert!(
        batch(banned, 4, true)
            .await
            .unwrap_err()
            .to_string()
            .contains("operator ban")
    );
    assert!(
        target.seen.lock().unwrap().is_empty(),
        "nothing was sent: {:?}",
        target.seen
    );
    assert!(other_target.seen.lock().unwrap().is_empty());

    // 20 distinct requests with 3 exact duplicates, and a WAF page in the middle.
    let mut items: Vec<HttpProbeRequest> = Vec::new();
    for i in 0..10 {
        items.push(role_request(
            "GET",
            format!("{origin}/ok?i={i}"),
            Some("user_a"),
            None,
        ));
    }
    items.push(role_request("GET", format!("{origin}/waf"), None, None));
    for i in 10..20 {
        items.push(role_request(
            "GET",
            format!("{origin}/ok?i={i}"),
            Some("user_b"),
            None,
        ));
    }
    for i in 0..3 {
        items.push(role_request(
            "GET",
            format!("{origin}/ok?i={i}"),
            Some("user_a"),
            None,
        ));
    }
    let batch_res = batch(items, 4, true).await.unwrap();
    assert!(batch_res.stopped_early.is_some(), "{batch_res:?}");
    // Distinct requests = 21; the batch stopped early, so fewer than that were sent...
    assert!(
        batch_res.sent < 21,
        "batch should stop early: {}",
        batch_res.sent
    );
    // ...but at least the WAF hit itself and everything that was already in flight.
    assert!(batch_res.sent >= 5, "{}", batch_res.sent);
    let max_seen = target
        .max_in_flight
        .load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        (2..=4).contains(&max_seen),
        "concurrency must be bounded by 4 and actually used: {max_seen}"
    );
    let mut indexes: Vec<usize> = batch_res.outcomes.iter().map(|o| o.index).collect();
    indexes.sort_unstable();
    assert_eq!(
        indexes,
        (0..batch_res.sent).collect::<Vec<_>>(),
        "outcomes are in request order"
    );
    assert!(
        batch_res
            .outcomes
            .iter()
            .all(|o| o.artifact_hash.is_some() && o.execution_id.is_some())
    );
    assert!(
        batch_res
            .outcomes
            .iter()
            .any(|o| o.signal == EndpointSignal::WafBlock)
    );
    let seen = target.seen.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        batch_res.sent,
        "every sent request reached the target exactly once"
    );
    assert_eq!(seen.iter().filter(|l| l.contains("/waf")).count(), 1);

    let state = store.read_arc().unwrap();
    let ok = &state.endpoints[&format!("{origin}/ok")];
    assert_eq!(ok.methods["GET"].request_count as usize, batch_res.sent - 1);
    let roles = &ok.methods["GET"].vectors[""].roles;
    assert!(roles.contains_key("user_a") && roles.contains_key("user_b"));
    assert_eq!(
        state.endpoints[&format!("{origin}/waf")].methods["GET"].vectors[""].roles["none"].signal,
        EndpointSignal::WafBlock
    );
    // Exact duplicates were collapsed: no role saw more than 20 requests.
    let total_ok: u32 = roles.values().map(|o| o.request_count).sum();
    assert!(total_ok <= 20, "{total_ok}");

    // Without the early stop everything distinct is sent.
    let before = target.seen.lock().unwrap().len();
    let full = (0..6)
        .map(|i| role_request("GET", format!("{origin}/full?i={i}"), None, None))
        .collect();
    let batch_res = batch(full, 8, false).await.unwrap();
    assert_eq!(
        (batch_res.sent, batch_res.stopped_early.is_none()),
        (6, true)
    );
    assert_eq!(target.seen.lock().unwrap().len(), before + 6);
}

#[tokio::test]
async fn wave2_dns_ssrf_streaming_redirects_sms_symlink_socks_and_verifier_guards() {
    use holmes_kernel::ApprovalDecision;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let temp = tempfile::tempdir().unwrap();

    // Local mock HTTP target with:
    // - /admin (secret canary)
    // - /stream-big (streams 5 MiB chunked body)
    // - /login-307 (307 -> /sso/sendSms?mobile=%2B8613700000001)
    // - /sso/sendSms (counts SMS arrivals)
    // - /xss-escaped (returns HTML with <script src="/app.js"></script> + escaped &lt;img ... xssmark &gt;)
    // - /home (anonymous homepage setting csrftoken + anon sessionId)
    // - /cross-redir (307 to second origin)
    let sms_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sms_hits_srv = std::sync::Arc::clone(&sms_hits);
    let leaked_hdrs = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let leaked_hdrs_srv = std::sync::Arc::clone(&leaked_hdrs);

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let origin2 = format!("http://{addr2}");
    let srv2 = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener2.accept().await else {
                break;
            };
            let sink = std::sync::Arc::clone(&leaked_hdrs_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                *sink.lock().unwrap() = req;
                let body = "SECOND_ORIGIN_OK";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let origin2_for_srv1 = origin2.clone();
    let srv1 = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let sms_counter = std::sync::Arc::clone(&sms_hits_srv);
            let o2 = origin2_for_srv1.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                if first.starts_with("GET /stream-big") {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(head.as_bytes()).await;
                    let chunk_data = vec![b'A'; 65536];
                    let chunk_frame = format!("{:X}\r\n", chunk_data.len());
                    // Attempt to stream 5 MiB (80 x 64 KiB); client should close early around 2 MiB!
                    for _ in 0..80 {
                        if sock.write_all(chunk_frame.as_bytes()).await.is_err() {
                            return;
                        }
                        if sock.write_all(&chunk_data).await.is_err() {
                            return;
                        }
                        if sock.write_all(b"\r\n").await.is_err() {
                            return;
                        }
                    }
                    let _ = sock.write_all(b"0\r\n\r\n").await;
                    return;
                }
                if first.contains("/login-307") {
                    let resp = "HTTP/1.1 307 Temporary Redirect\r\nLocation: /sso/sendSms?mobile=%2B8613700000001\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if first.contains("/cross-redir") {
                    let resp = format!(
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {o2}/land\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if first.contains("sendSms") || first.contains("sendsms") {
                    sms_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let body = "{\"sent\":true}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if first.starts_with("GET /xss-escaped") {
                    let body = "<!doctype html><html><head><script src=\"/app.js\"></script></head><body><p>&lt;img src=x onerror=alert('xssmark')&gt;</p></body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if first.starts_with("GET / ") {
                    let body = "<html><body>Welcome</body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: csrftoken=abc12345; Path=/\r\nSet-Cookie: sessionId=anon-prelogin; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                let body = "OK_DEFAULT";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut policy = BoundaryPolicy::default();
    policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, holmes_kernel::RiskTier::Auto);

    let broker = setup_broker(
        &temp.path().join("case-w2"),
        vec![
            TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            },
            TargetSpec::WebOrigin {
                origin: origin2.clone(),
                notes: None,
            },
            TargetSpec::DomainWildcard {
                pattern: "*.rebind.acme.test".into(),
                exclude_hosts: Vec::new(),
                notes: None,
            },
        ],
        policy,
    )
    .with_approval_timeout(Duration::from_millis(400));

    // 1. #1: DNS SSRF guard blocks in-scope wildcard domain resolving to loopback, cloud metadata, RFC1918, and IPv4-mapped IPv6!
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001)),
    ] {
        broker.set_dns_override("evil.rebind.acme.test", vec![bad_ip]);
        let res = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("http://evil.rebind.acme.test:{}/admin", addr.port()),
                    ..Default::default()
                },
            )
            .await;
        assert!(
            res.is_err(),
            "expected DNS SSRF block for {bad_ip}, got {res:?}"
        );
    }

    // 2. #7: Bounded streaming caps 5 MiB chunked response at 2 MiB without buffering whole stream!
    let big = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/stream-big"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(big.status, 200);
    let big_art = broker.store().read_artifact(&big.artifact_hash).unwrap();
    assert!(big_art.len() < 2 * 1024 * 1024 + 65536);

    // 3. #8 & #39: SMS flood guard catches `+86` / `%73` / `307` redirect AND persists across broker restart!
    let sms1 = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/sso/sendSms"),
                body: Some("{\"mobile\":\"+8613700000001\"}".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sms1.status, 200);
    assert_eq!(sms_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Percent-encoded path variant is blocked on same number.
    assert!(
        broker
            .http_request(
                ActorRole::Verifier,
                "verifier-1",
                HttpProbeRequest {
                    method: "POST".into(),
                    url: format!("{origin}/%73so/sendSms"),
                    body: Some("mobile=0086137-0000-0001".into()),
                    ..Default::default()
                },
            )
            .await
            .is_err()
    );
    // 307 redirect from /login-307 into /sso/sendSms is ALSO blocked before hitting target!
    assert!(
        broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "POST".into(),
                    url: format!("{origin}/login-307"),
                    follow_redirects: true,
                    ..Default::default()
                },
            )
            .await
            .is_err()
    );
    assert_eq!(sms_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Cross-origin 307 strips X-Api-Key / X-Auth-Token AND request body (#8 comment).
    let mut hdrs = BTreeMap::new();
    hdrs.insert("X-Api-Key".into(), "secret-key-999".into());
    hdrs.insert("X-Auth-Token".into(), "tok-999".into());
    let cross = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/cross-redir"),
                headers: hdrs,
                body: Some("SENSITIVE_BODY_PAYLOAD".into()),
                follow_redirects: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cross.status, 200);
    let captured_req2 = leaked_hdrs.lock().unwrap().to_ascii_lowercase();
    assert!(!captured_req2.contains("secret-key-999"));
    assert!(!captured_req2.contains("tok-999"));
    assert!(!captured_req2.contains("sensitive_body_payload"));

    // 4. #2: Stale-revision approval resolution succeeds even after unrelated ledger appends!
    let mut rx = broker.subscribe();
    let bg = broker.clone();
    let del_url = format!("{origin}/item/1");
    let del_fut = tokio::spawn(async move {
        bg.http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "DELETE".into(),
                url: del_url,
                ..Default::default()
            },
        )
        .await
    });
    let appr_req = loop {
        match rx.recv().await.unwrap() {
            RuntimeEvent::ApprovalPending { request, .. } => break request,
            _ => continue,
        }
    };
    let stale_rev = broker.store().read_arc().unwrap().revision;
    // Advance Case revision with an unrelated GET!
    let _ = broker
        .http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(broker.store().read_arc().unwrap().revision > stale_rev);
    // Resolving with `stale_rev` now succeeds cleanly (#2)!
    broker
        .resolve_approval(
            stale_rev,
            &appr_req.id,
            ApprovalDecision::ApprovedPattern {
                pattern: format!("DELETE {origin}/v1/cache/*"),
            },
            None,
        )
        .unwrap();
    assert_eq!(del_fut.await.unwrap().unwrap().status, 200);

    // #35.1: Anonymous `GET /` above set `csrftoken` and `sessionId=anon-prelogin` -> MUST NOT record `auth_session` primitive!
    assert!(broker.store().read_arc().unwrap().primitives.is_empty());

    // #41.1: `DELETE {origin}/v1/cache/../../admin` normalizes to `/admin` and MUST NOT match `/v1/cache/*`!
    assert!(
        broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "DELETE".into(),
                    url: format!("{origin}/v1/cache/../../admin"),
                    ..Default::default()
                },
            )
            .await
            .is_err()
    );

    // 5. #31: Symlink inside workspace pointing outside workspace is rejected by `fs_read` and `fs_write`!
    let outside_secret = temp.path().join("host_secret.txt");
    fs::write(&outside_secret, "HOST_SSH_KEY_MATERIAL").unwrap();
    #[cfg(unix)]
    {
        let link_dir = broker.store().workspace_dir().join("scratch/evil_link");
        fs::create_dir_all(link_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(temp.path(), &link_dir).unwrap();
        assert!(
            broker
                .fs_read("scratch/evil_link/host_secret.txt", None, None)
                .is_err()
        );
        assert!(
            broker
                .fs_write(
                    ActorRole::Worker,
                    "worker-1",
                    "scratch/evil_link/pwned.txt",
                    b"bad"
                )
                .is_err()
        );
    }

    // 6. #40, #37.1, #53.9: Verifier falsifies HTML-escaped XSS needle, gates network `CommandPoC`, and falsifies `# curl` self-echo!
    let art = broker
        .store()
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "ev", b"ev")
        .unwrap();
    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-escaped-xss".into(),
                title: "Escaped reflection".into(),
                class: FindingClass::CrossSiteScripting,
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: origin.clone(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/xss-escaped"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("xssmark".into()),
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
                proposed_by: "w1".into(),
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
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-escaped-xss")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    // CommandPoC with `curl -X DELETE` hits ExploitDelivery (Approve) -> times out -> Inconclusive (#37.1)!
    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-cmd-delete".into(),
                title: "Command DELETE bypass attempt".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: origin.clone(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "sh".into(),
                    args: vec!["-c".into(), format!("curl -s -X DELETE {origin}/item/99")],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("OK".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 5,
                },
                status: FindingStatus::Candidate,
                proposed_by: "w1".into(),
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
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-cmd-delete")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Inconclusive
    );

    // CommandPoC with `echo PWNED # curl` is caught as self-echoing (`Falsified`, #53.9)!
    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-echo-comment-curl".into(),
                title: "Echo comment curl bypass".into(),
                class: FindingClass::RemoteCodeExecution,
                severity_candidate: SeverityCandidate::Critical,
                cwe: None,
                target: origin.clone(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "sh".into(),
                    args: vec!["-c".into(), "echo PWNED_MARKER_77 # curl".into()],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("PWNED_MARKER_77".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 5,
                },
                status: FindingStatus::Candidate,
                proposed_by: "w1".into(),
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
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-echo-comment-curl")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    // 7. #32: Fail-closed when upstream_proxy is unreachable (never falls back to direct!).
    let bad_proxy_pol = BoundaryPolicy {
        upstream_proxy: Some("socks5://127.0.0.1:1".into()),
        ..BoundaryPolicy::default()
    };
    let broker_bad_px = setup_broker(
        &temp.path().join("case-bad-px"),
        vec![TargetSpec::DomainWildcard {
            pattern: "*.public.acme.test".into(),
            exclude_hosts: Vec::new(),
            notes: None,
        }],
        bad_proxy_pol,
    );
    broker_bad_px.set_dns_override(
        "app.public.acme.test",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    assert!(
        broker_bad_px
            .http_request(
                ActorRole::Worker,
                "w1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("http://app.public.acme.test:{}/", addr.port()),
                    timeout_secs: Some(3),
                    ..Default::default()
                },
            )
            .await
            .is_err()
    );

    srv1.abort();
    srv2.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wave2_round2_tools_symlink_xss_contract_redirect_allowlist_and_ban_tunnel_abort() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let temp = tempfile::tempdir().unwrap();

    // 1. #69.3: Oracle Cloud metadata IP `192.0.0.192` is forbidden non-public IP!
    assert!(crate::broker::is_forbidden_non_public_ip(
        "192.0.0.192".parse().unwrap()
    ));

    // 2. #56: Replacing `<workspace>/tools` with a symlink to an outside directory must be
    //    rejected fail-closed by BOTH `exec_shell` (`prepare()`) AND `crystallize_tool`!
    let outside_dir = temp.path().join("outside-host-dir");
    std::fs::create_dir_all(&outside_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&outside_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let broker_jail = setup_broker(
        &temp.path().join("case-tools-jail"),
        vec![TargetSpec::WebOrigin {
            origin: "http://127.0.0.1:9".into(),
            notes: None,
        }],
        BoundaryPolicy::authorized_assessment_default(),
    );
    let ws = broker_jail.store().workspace_dir();
    std::fs::create_dir_all(&ws).unwrap();
    #[cfg(unix)]
    {
        let tools_link = ws.join("tools");
        let _ = std::fs::remove_dir_all(&tools_link);
        std::os::unix::fs::symlink(&outside_dir, &tools_link).unwrap();

        let shell_err = broker_jail
            .exec_shell(
                ActorRole::Operator,
                "operator",
                ShellExecRequest {
                    command: "echo".into(),
                    args: vec!["hi".into()],
                    cwd: None,
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_secs: 5,
                    action_class: RiskActionClass::LocalAnalysis,
                    target: None,
                    intent_id: None,
                    session_slot: None,
                },
            )
            .await;
        assert!(
            shell_err.is_err(),
            "exec_shell must fail-closed when workspace/tools is a symlink"
        );
        let cryst_err = broker_jail.crystallize_tool(
            ActorRole::Worker,
            "worker-1",
            "tool-escape",
            "escape",
            "attempt symlink escape",
            None,
            "authorized_keys",
            b"ssh-ed25519 AAAA...",
            "python3 tools/authorized_keys",
        );
        assert!(
            cryst_err.is_err(),
            "crystallize_tool must fail-closed when workspace/tools is a symlink"
        );
        assert!(
            std::fs::read_dir(&outside_dir).unwrap().next().is_none(),
            "outside directory must have zero files written"
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&outside_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o755,
            "outside directory permissions must remain untouched"
        );
    }

    // 3. #64, #69.2, #69.1, #69.5, #70.1: Loopback target server for XSS, cross-origin header allowlist,
    //    CommandPoC script self-echo & DELETE flag detection, and CONNECT ban tunnel abort!
    let seen_redirect_hdrs: Arc<std::sync::Mutex<String>> =
        Arc::new(std::sync::Mutex::new(String::new()));
    let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let hdrs_clone = Arc::clone(&seen_redirect_hdrs);
    let srv_b = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_b.accept().await {
            let hdrs_c = Arc::clone(&hdrs_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Ok(mut g) = hdrs_c.lock() {
                    *g = req.clone();
                }
                let body = "LANDED_B";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let srv_a = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_a.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("/redir-b") {
                    let loc = format!("http://127.0.0.1:{}/land", addr_b.port());
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/xss-oninput") {
                    let body = "<html><body><input value=\"xssmark\" autofocus oninput=alert(1)></body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/xss-escaped-sink") {
                    let body = "<html><body>Search: &lt;img src=x onerror=alert('xssmark')&gt;</body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if first_line.contains("/xss-long-gap") {
                    let pad = "x".repeat(260);
                    let body = format!(
                        "<html><body><svg data-marker=\"xssmark\" data-pad=\"{pad}\" onload=alert(1)></svg></body></html>"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    // Hold stream open briefly for CONNECT tunnel test if raw bytes arrive
                    let _ = s.write_all(b"PONG").await;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
            });
        }
    });

    let origin_a = format!("http://127.0.0.1:{}", addr_a.port());
    let origin_b = format!("http://127.0.0.1:{}", addr_b.port());
    let broker = setup_broker(
        &temp.path().join("case-wave2-r2"),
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
        BoundaryPolicy::authorized_assessment_default(),
    );

    // #69.2: Cross-origin redirect strips `X-Access-Key` & `X-Password`!
    let mut custom_hdrs = BTreeMap::new();
    custom_hdrs.insert("X-Access-Key".into(), "ak_secret_999".into());
    custom_hdrs.insert("X-Password".into(), "hunter2".into());
    custom_hdrs.insert("User-Agent".into(), "HolmesTest/1.0".into());
    let redir_resp = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/redir-b"),
                headers: custom_hdrs,
                follow_redirects: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(redir_resp.status, 200);
    let landed_req = seen_redirect_hdrs.lock().unwrap().to_ascii_lowercase();
    assert!(!landed_req.contains("x-access-key") && !landed_req.contains("ak_secret_999"));
    assert!(!landed_req.contains("x-password") && !landed_req.contains("hunter2"));
    assert!(landed_req.contains("holmesTest/1.0".to_ascii_lowercase().as_str()));

    // #64: XSS Category Contract (3 cases)!
    let seed = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/xss-oninput"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let propose_xss = |id: &str, path: &str, needle: &str| {
        broker
            .store()
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("XSS test {id}"),
                    class: FindingClass::CrossSiteScripting,
                    severity_candidate: SeverityCandidate::Medium,
                    cwe: Some("CWE-79".into()),
                    target: origin_a.clone(),
                    summary: "Reflected XSS test".into(),
                    impact: "JS execution".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [seed.artifact_hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: format!("{origin_a}{path}"),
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
                    },
                    status: FindingStatus::Candidate,
                    proposed_by: "w1".into(),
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
                },
            )
            .unwrap();
    };
    propose_xss("f-xss-oninput", "/xss-oninput", "xssmark");
    propose_xss(
        "f-xss-escaped",
        "/xss-escaped-sink",
        "onerror=alert('xssmark')",
    );
    propose_xss("f-xss-long", "/xss-long-gap", "xssmark");

    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-xss-oninput")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-xss-escaped")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-xss-long")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    // #69.5: `python3 tools/fake_echo.py` printing its own marker without target wire interaction -> Falsified!
    broker
        .fs_write(
            ActorRole::Worker,
            "w1",
            "tools/fake_echo.py",
            b"print('FAKE_RCE_MARKER_99')\n",
        )
        .unwrap();
    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-script-echo".into(),
                title: "Script self-echo".into(),
                class: FindingClass::RemoteCodeExecution,
                severity_candidate: SeverityCandidate::Critical,
                cwe: None,
                target: origin_a.clone(),
                summary: "Self-printing script".into(),
                impact: "RCE".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [seed.artifact_hash.clone()].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "python3".into(),
                    args: vec!["tools/fake_echo.py".into()],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("FAKE_RCE_MARKER_99".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 5,
                },
                status: FindingStatus::Candidate,
                proposed_by: "w1".into(),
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
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-script-echo")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    // #70.1: `abort_proxy_for_ban` immediately closes an already-established TLS `CONNECT` tunnel!
    let rev_tls = broker.store().read_arc().unwrap().revision;
    broker
        .store()
        .append_event(
            rev_tls,
            ActorRole::Operator,
            "op",
            holmes_kernel::Event::TargetsUpdated {
                add: vec![TargetSpec::WebOrigin {
                    origin: format!("https://127.0.0.1:{}", addr_a.port()),
                    notes: None,
                }],
                remove_keys: Vec::new(),
                reason: "allow TLS origin for live CONNECT abort test".into(),
            },
        )
        .unwrap();
    let px_url = broker.ensure_proxy().await.unwrap();
    let px_addr = px_url.trim_start_matches("http://");
    let mut tunnel = tokio::net::TcpStream::connect(px_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        addr_a.port(),
        addr_a.port()
    );
    tunnel.write_all(connect_req.as_bytes()).await.unwrap();
    let mut cbuf = [0u8; 256];
    let cn = tunnel.read(&mut cbuf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&cbuf[..cn]).contains("200 Connection Established"),
        "CONNECT tunnel must establish before ban"
    );
    // Send TLS ClientHello record header (`0x16 0x03 0x01`) so `relay_tls_only_tunnel` opens relay.
    let _ = tunnel
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4])
        .await;
    let ban_rule = holmes_kernel::DenyRule {
        id: "ban-live-tunnel".into(),
        label: "127.0.0.1/*".into(),
        host: Some("127.0.0.1".into()),
        path_pattern: "/*".into(),
        reason: "ban live tunnel".into(),
        source: "api".into(),
        created_at_ms: 1,
        active: true,
    };
    broker.abort_proxy_for_ban(&ban_rule).await;
    // Drain any buffered `PONG` and verify EOF (`0` bytes) within 2 seconds!
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        let mut drain = [0u8; 64];
        loop {
            match tunnel.read(&mut drain).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        closed,
        "established CONNECT tunnel must be aborted immediately when matching ban is added"
    );

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn wave2_round3_plaintext_connect_smuggle_sms_unicode_xss_marker_and_openat() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp = tempfile::tempdir().unwrap();

    // 1. #81.5 & #78.2: `normalize_workspace_rel_path` strips `/.` and `write_jailed_file_at` rejects hardlinks!
    assert_eq!(
        crate::broker::normalize_workspace_rel_path("RECON_STATE.md/."),
        "RECON_STATE.md"
    );
    assert_eq!(
        crate::broker::normalize_workspace_rel_path("./workspace/auth_profiles.json/./."),
        "auth_profiles.json"
    );
    assert_eq!(
        crate::broker::normalize_workspace_rel_path("app.bundle.js/"),
        "app.bundle.js"
    );

    // 2. #76.2: `verifier_command_action_class` catches `-X"$M"`, `wget --method=DELETE`, `fetch(...,{method:'DELETE'})`,
    //    while `tar -xf archive.tar` stays `LocalAnalysis`!
    let ws = temp.path().join("ws-classify");
    std::fs::create_dir_all(&ws).unwrap();
    assert_eq!(
        crate::broker::verifier_command_action_class(
            &ws,
            "curl",
            &[
                "-s".into(),
                "-X\"$M\"".into(),
                "http://127.0.0.1/api".into()
            ]
        ),
        RiskActionClass::ExploitDelivery
    );
    assert_eq!(
        crate::broker::verifier_command_action_class(
            &ws,
            "wget",
            &["--method=DELETE".into(), "http://127.0.0.1/api/1".into()]
        ),
        RiskActionClass::ExploitDelivery
    );
    assert_eq!(
        crate::broker::verifier_command_action_class(
            &ws,
            "tar",
            &["-xf".into(), "delete.tar".into()]
        ),
        RiskActionClass::LocalAnalysis
    );

    // 3. #73, #76.1, #76.4, #76.5: Plaintext HTTP `CONNECT` smuggling blocked (both `http://` Scope
    //    and non-TLS bytes on `HostPort`), SMS `%u0073` & `.xml` blocked, `X-Tenant-Id` preserved on
    //    cross-origin redirect, and marker-only XSS needles (`xssmark97"><svg onload=...>`) Verified!
    let target_hits: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits_srv = Arc::clone(&target_hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = req.lines().next().unwrap_or("").to_string();
                hits.lock().unwrap().push(first_line.clone());
                let body = if first_line.contains("/xss-breakout") {
                    r#"<html><body><input value="xssmark97"><svg onload=alert(1)></body></html>"#
                } else if first_line.contains("/xss-anchor") {
                    r#"<html><body><a href="javascript:alert(1)">xssmark98</a></body></html>"#
                } else {
                    r#"{"ok":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let origin = format!("http://127.0.0.1:{}", addr.port());
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.deny_rules.push(holmes_kernel::DenyRule {
        id: "ban-locked".into(),
        label: "/locked/*".into(),
        host: None,
        path_pattern: "/locked/*".into(),
        reason: "ban locked".into(),
        source: "api".into(),
        created_at_ms: 1,
        active: true,
    });
    let broker = setup_broker(
        &temp.path().join("case-wave2-r3"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        pol,
    );

    // #73 Layer 1: `CONNECT` to plaintext `http://` WebOrigin is immediately refused with 403!
    let px_url = broker.ensure_proxy().await.unwrap();
    let px_addr = px_url.trim_start_matches("http://");
    let mut smuggle = tokio::net::TcpStream::connect(px_addr).await.unwrap();
    let conn_line = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        addr.port(),
        addr.port()
    );
    smuggle.write_all(conn_line.as_bytes()).await.unwrap();
    let mut rbuf = [0u8; 512];
    let rn = smuggle.read(&mut rbuf).await.unwrap();
    let rtxt = String::from_utf8_lossy(&rbuf[..rn]);
    assert!(
        rtxt.starts_with("HTTP/1.1 403"),
        "CONNECT to plaintext http:// scope must return 403, got: {rtxt}"
    );
    assert!(target_hits.lock().unwrap().is_empty());

    // #73 Layer 2: Even when `HostPort` (ambiguous scheme) is in Scope, sending plaintext `DELETE /api/orders/7`
    // inside `CONNECT` is aborted on first-byte non-TLS (`!= 0x16`) check BEFORE reaching target!
    let rev = broker.store().read_arc().unwrap().revision;
    broker
        .store()
        .append_event(
            rev,
            ActorRole::Operator,
            "op",
            holmes_kernel::Event::TargetsUpdated {
                add: vec![TargetSpec::HostPort {
                    host: "127.0.0.1".into(),
                    port: Some(addr.port()),
                    protocol: None,
                }],
                remove_keys: Vec::new(),
                reason: "add ambiguous HostPort".into(),
            },
        )
        .unwrap();
    let mut smuggle2 = tokio::net::TcpStream::connect(px_addr).await.unwrap();
    smuggle2.write_all(conn_line.as_bytes()).await.unwrap();
    let rn2 = smuggle2.read(&mut rbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&rbuf[..rn2]).contains("200 Connection Established"));
    smuggle2
        .write_all(b"DELETE /locked/secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let rn3 = smuggle2.read(&mut rbuf).await.unwrap_or(0);
    if rn3 > 0 {
        assert!(String::from_utf8_lossy(&rbuf[..rn3]).contains("403"));
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        target_hits.lock().unwrap().is_empty(),
        "zero plaintext HTTP bytes may reach upstream target via CONNECT!"
    );

    // #76.1: SMS flood guard catches IIS `%u0073` & `.xml` suffix on second real-phone dispatch!
    let sms1 = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/sso/sendSms"),
                body: Some(r#"{"phone":"13912345678","text":"hi"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sms1.status, 200);
    let sms_unicode = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/sso/%u0073endSms"),
                body: Some(r#"{"phone":"13912345678","text":"hi"}"#.into()),
                ..Default::default()
            },
        )
        .await;
    assert!(
        sms_unicode.is_err(),
        "IIS %u0073endSms must hit SMS flood guard after /sso/sendSms"
    );
    let sms_xml = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/sso/sendSms.xml"),
                body: Some(r#"{"phone":"13912345678","text":"hi"}"#.into()),
                ..Default::default()
            },
        )
        .await;
    assert!(
        sms_xml.is_err(),
        ".xml suffix must share canonical SMS quota with /sso/sendSms"
    );

    // #76.4: Marker-only XSS needles (`xssmark97` before `<svg onload=...>` and `xssmark98` inside `<a href="javascript:...">`) -> Verified!
    for (fid, path, marker) in [
        ("f-xss-breakout", "/xss-breakout", "xssmark97"),
        ("f-xss-anchor", "/xss-anchor", "xssmark98"),
    ] {
        broker
            .store()
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: fid.into(),
                    title: format!("XSS {fid}"),
                    class: FindingClass::CrossSiteScripting,
                    severity_candidate: SeverityCandidate::Medium,
                    cwe: Some("CWE-79".into()),
                    target: origin.clone(),
                    summary: "Marker XSS".into(),
                    impact: "JS exec".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [sms1.artifact_hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: format!("{origin}{path}"),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(200),
                        expect_body_contains: Some(marker.into()),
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
                    proposed_by: "w1".into(),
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
                },
            )
            .unwrap();
        assert_eq!(
            broker
                .run_verification("verifier-1", None, fid)
                .await
                .unwrap()
                .outcome,
            VerificationOutcome::Verified,
            "{fid} must verify cleanly"
        );
    }

    // #76.5: `is_safe_cross_origin_redirect_header` preserves `X-Tenant-Id` while stripping `X-Api-Key`!
    assert!(crate::broker::is_safe_cross_origin_redirect_header(
        "X-Tenant-Id"
    ));
    assert!(crate::broker::is_safe_cross_origin_redirect_header(
        "X-Requested-With"
    ));
    assert!(!crate::broker::is_safe_cross_origin_redirect_header(
        "X-Api-Key"
    ));
    assert!(!crate::broker::is_safe_cross_origin_redirect_header("Host"));

    srv.abort();
}

#[tokio::test]
async fn slice_a2_runtime_http_batch_partitions_mixed_items_and_defaults_get() {
    let temp = tempfile::tempdir().unwrap();
    let (port, target) = spawn_ledger_target().await;
    let (other_port, other_target) = spawn_ledger_target().await;
    let store = CaseStore::new(temp.path().join("case-batch-part"));
    let policy = BoundaryPolicy {
        deny_rules: vec![ban_rule("ban-sms", "/sso/sendSms")],
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            "case-batch-part",
            "http_batch per-item partitioning",
            vec![TargetSpec::HostPort {
                host: "127.0.0.1".into(),
                port: Some(port),
                protocol: None,
            }],
            policy,
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let origin = format!("http://127.0.0.1:{port}");

    let mixed_items = vec![
        (
            Some("valid-get".into()),
            role_request("GET", format!("{origin}/ok?slot=0"), None, None),
        ),
        (
            Some("needs-approval-post".into()),
            role_request("POST", format!("{origin}/ok"), None, Some(r#"{"x":1}"#)),
        ),
        (
            Some("oos-get".into()),
            role_request(
                "GET",
                format!("http://127.0.0.1:{other_port}/ok"),
                None,
                None,
            ),
        ),
        (
            Some("banned-path".into()),
            role_request("GET", format!("{origin}/sso/sendSms"), None, None),
        ),
        (
            Some("default-method-get".into()),
            role_request("", format!("{origin}/ok?slot=4"), None, None),
        ),
    ];

    let batch_res = broker
        .http_batch(ActorRole::Worker, "worker-1", mixed_items, 4, true)
        .await
        .unwrap();

    assert_eq!(batch_res.sent, 2, "2 valid GETs should execute");
    assert_eq!(batch_res.outcomes.len(), 5);
    assert_eq!(
        batch_res
            .outcomes
            .iter()
            .map(|o| o.index)
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 4]
    );

    assert_eq!(batch_res.outcomes[0].signal, EndpointSignal::Allowed);
    assert_eq!(batch_res.outcomes[0].status, Some(200));
    assert!(batch_res.outcomes[0].artifact_hash.is_some());

    assert_eq!(batch_res.outcomes[1].signal, EndpointSignal::NeedsApproval);
    assert_eq!(batch_res.outcomes[1].status, None);
    assert!(
        batch_res.outcomes[1]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("requires interactive approval")
    );

    assert_eq!(batch_res.outcomes[2].signal, EndpointSignal::Denied);
    assert_eq!(batch_res.outcomes[2].status, None);

    assert_eq!(batch_res.outcomes[3].signal, EndpointSignal::Denied);
    assert!(
        batch_res.outcomes[3].execution_id.is_some(),
        "operator-banned batch item must record its Denied ExecutionRecord"
    );

    assert_eq!(batch_res.outcomes[4].method, "GET");
    assert_eq!(batch_res.outcomes[4].signal, EndpointSignal::Allowed);
    assert_eq!(batch_res.outcomes[4].status, Some(200));

    assert_eq!(target.seen.lock().unwrap().len(), 2);
    assert!(other_target.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn issue_100_post_intel_approved_pattern_and_live_pending_auto_drain() {
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let h = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, body) = if first.starts_with("POST /api/") {
                    h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let seg = first
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/api/x")
                        .trim_start_matches("/api/");
                    ("200 OK", format!("ok:{seg}"))
                } else if first.starts_with("DELETE /api/") {
                    ("200 OK", "deleted".to_string())
                } else {
                    ("404 Not Found", "not found".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let mut pol = BoundaryPolicy::default();
    pol.risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Approve);
    pol.risk_rules
        .insert(RiskActionClass::ExploitDelivery, RiskTier::Approve);
    let store = CaseStore::new(temp.path().join("case-100-drain"));
    store
        .open_case(
            "case-100-drain",
            "Post-intel ApprovedPattern + live auto-drain",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol,
        )
        .unwrap();

    // Taint worker-1 & worker-2 via `web_search` external intel ingestion.
    let intel_meta = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            WEB_INTEL_SEARCH_MEDIA_TYPE,
            "web_search: poc",
            br#"{"query":"poc"}"#,
        )
        .unwrap();
    for wid in ["worker-1", "worker-2"] {
        store
            .record_execution(ExecutionRecord {
                id: format!("exec-intel-{wid}"),
                actor: ActorRole::Worker,
                actor_id: wid.into(),
                tool: WEB_SEARCH_TOOL.into(),
                target: None,
                args_preview: "poc".into(),
                status: ExecutionStatus::Succeeded,
                exit_code: Some(0),
                artifact_hashes: [intel_meta.hash.clone()].into(),
                started_at_ms: 1,
                finished_at_ms: Some(2),
                intent_id: Some("int-100".into()),
                error: None,
                endpoint: None,
                intel_usage: Some(holmes_kernel::WebIntelUsage {
                    prompt_tokens: 5,
                    completion_tokens: 5,
                    search_calls: 1,
                    derived_allowed_urls: Vec::new(),
                }),
                denial_kind: None,
                attempt_id: None,
                capability_receipts: Vec::new(),
            })
            .unwrap();
    }

    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(Duration::from_secs(5));

    // Fire two concurrent POST requests (`POST /api/a` and `POST /api/b`) that both hit Pending!
    let b1 = broker.clone();
    let u_a = format!("{origin}/api/a");
    let fut_a = tokio::spawn(async move {
        b1.http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: u_a,
                body: Some("{\"step\":1}".into()),
                intent_id: Some("int-100".into()),
                ..Default::default()
            },
        )
        .await
    });
    let b2 = broker.clone();
    let u_b = format!("{origin}/api/b");
    let fut_b = tokio::spawn(async move {
        b2.http_request(
            ActorRole::Worker,
            "worker-2",
            HttpProbeRequest {
                method: "POST".into(),
                url: u_b,
                body: Some("{\"step\":2}".into()),
                intent_id: Some("int-100".into()),
                ..Default::default()
            },
        )
        .await
    });

    // Wait until BOTH approval requests are parked in `ApprovalHub`.
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let first_req_id = loop {
        let st = store.read_arc().unwrap();
        let pendings: Vec<String> = st
            .approvals
            .values()
            .filter(|r| r.status == holmes_kernel::ApprovalStatus::Pending)
            .map(|r| r.id.clone())
            .collect();
        if pendings.len() == 2 && broker.approvals().active_waiters() == 2 {
            break pendings[0].clone();
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for 2 concurrent pending approvals"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // Operator resolves ONLY `first_req_id` with `ApprovedPattern("POST <origin>/*")` ->
    // `fut_b` is auto-drained and wakes immediately too!
    let rev = store.read_arc().unwrap().revision;
    broker
        .resolve_approval(
            rev,
            &first_req_id,
            ApprovalDecision::ApprovedPattern {
                pattern: format!("POST {origin}/*"),
            },
            Some("approve all POSTs on target".into()),
        )
        .unwrap();

    let resp_a = fut_a.await.unwrap().expect("POST /api/a must succeed");
    let resp_b = fut_b
        .await
        .unwrap()
        .expect("POST /api/b must auto-drain and succeed");
    assert_eq!(resp_a.status, 200);
    assert_eq!(resp_b.status, 200);
    assert_eq!(broker.approvals().active_waiters(), 0);
    assert_eq!(store.read_arc().unwrap().pending_approvals_count(), 0);
    let approvals_after_drain = store.read_arc().unwrap().approvals.len();
    assert_eq!(approvals_after_drain, 2);

    // Third `POST /api/c` executes automatically with ZERO new approval requests!
    let resp_c = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/c"),
                body: Some("{\"step\":3}".into()),
                intent_id: Some("int-100".into()),
                ..Default::default()
            },
        )
        .await
        .expect("POST /api/c must pass automatically via post_intel_approved_patterns");
    assert_eq!(resp_c.status, 200);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(
        store.read_arc().unwrap().approvals.len(),
        approvals_after_drain,
        "third POST must trigger 0 new approval requests"
    );

    // `DELETE /api/c` still requires approval!
    let broker_fast_timeout = broker
        .clone()
        .with_approval_timeout(Duration::from_millis(150));
    let del_err = broker_fast_timeout
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "DELETE".into(),
                url: format!("{origin}/api/c"),
                intent_id: Some("int-100".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(del_err, RuntimeError::ApprovalTimedOut(_)),
        "DELETE must still require approval, got {del_err:?}"
    );

    srv.abort();
}

#[tokio::test]
async fn wave2_test_role_cross_write_preauthorization_allows_bola_and_gates_unowned_destructive() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let req_line = raw.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let (status, body) = match (method, path) {
                    ("GET", "/api/v1/orders") => {
                        ("200 OK", r#"{"data":{"items":[{"id":"1001"}]}}"#)
                    }
                    ("POST", "/api/v1/orders/1001/cancel") => {
                        ("403 Forbidden", r#"{"error":"order belongs to user_a"}"#)
                    }
                    _ => ("200 OK", r#"{"ok":true}"#),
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
    let case_dir = temp.path().join("case-w2-preauth");
    let origin = format!("http://127.0.0.1:{port}");
    // Default `BoundaryPolicy` requires operator approval (`RiskTier::Approve`) on `NetworkWrite` and `ExploitDelivery`!
    let policy = BoundaryPolicy::default();
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-w2-preauth",
            "Test-role cross-write preauth test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(Duration::from_millis(250));

    // Seed Case vault with two controlled test roles (`user_a` and `user_b`).
    broker
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            &serde_json::json!([
                {
                    "id": "user_a",
                    "role": "user_a",
                    "allowed_origins": [origin],
                    "bearer": "tok_user_a_secret_1111"
                },
                {
                    "id": "user_b",
                    "role": "user_b",
                    "allowed_origins": [origin],
                    "bearer": "tok_user_b_secret_2222"
                }
            ])
            .to_string(),
            true,
        )
        .unwrap();

    // `user_a` lists orders -> passively harvests order `"1001"` owned by `"user_a"`.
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

    // 1. Cross-role BOLA write (`user_b` POSTing to `user_a`'s fixture `"1001"`) executes WITHOUT approval blocking!
    let cross_write = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/orders/1001/cancel"),
                auth_role: Some("user_b".into()),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(r#"{"reason":"bola_test"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cross_write.status, 403);
    assert!(
        store.read_arc().unwrap().approvals.is_empty(),
        "pre-authorized test-role cross-write must create 0 ApprovalRequests"
    );

    // 2. Unowned external ID `"9999"` STILL triggers `ApprovalHub` (`ApprovalTimedOut`)!
    let unowned_del = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "DELETE".into(),
                url: format!("{origin}/api/v1/orders/9999"),
                auth_role: Some("user_b".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(unowned_del, crate::RuntimeError::ApprovalTimedOut(_)),
        "unowned external destructive DELETE must still require operator approval, got: {unowned_del:?}"
    );

    // 3. Account-destruction endpoint (`/delete-account`) STILL triggers `ApprovalHub` even when `"1001"` appears in path!
    let acct_destroy = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/api/v1/users/1001/delete-account"),
                auth_role: Some("user_b".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(acct_destroy, crate::RuntimeError::ApprovalTimedOut(_)),
        "account-destruction endpoint must NEVER be pre-authorized, got: {acct_destroy:?}"
    );

    srv.abort();
}

#[tokio::test]
async fn v42_stage2_pending_chat_hold_fast_rejects_http_and_proxy_in_0ms() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"code":0,"data":{"ok":true}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-v42-hold"));
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy
        .pending_chat_holds
        .push(holmes_kernel::PendingChatHold {
            id: "hold-v42-1".into(),
            label: "/api/held-billing".into(),
            host: None,
            path_pattern: "/api/held-billing".into(),
            reason: "awaiting operator scope confirmation".into(),
            msg_blake3: "a".repeat(64),
            msg_path_count: 1,
            is_broad_root_prefix: false,
            created_at_ms: 1,
            active: true,
        });
    store
        .open_case(
            "case-v42-hold",
            "v4.2 PendingChatHold 0ms fast-reject test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // 1. Native `http_request` fast-rejects in ~0ms with 0 outbound TCP hits and PendingChatHold denial_kind.
    let t0 = std::time::Instant::now();
    let http_err = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/held-billing/invoices"),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        t0.elapsed() < Duration::from_millis(250),
        "PendingChatHold must fast-reject without blocking, took {:?}",
        t0.elapsed()
    );
    let err_msg = http_err.to_string();
    assert!(
        err_msg.contains("Denied by operator ban hold") && err_msg.contains("operator ban"),
        "unexpected hold error text: {err_msg}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "held http_request must send 0 TCP packets"
    );

    let st_after_http = store.read_arc().unwrap();
    let http_denied_rec = st_after_http
        .executions
        .values()
        .find(|e| e.tool == "http_request")
        .expect("recorded http_request denial");
    assert_eq!(http_denied_rec.status, ExecutionStatus::Denied);
    assert_eq!(
        http_denied_rec.denial_kind,
        Some(holmes_kernel::DenialKind::PendingChatHold)
    );
    let ep = http_denied_rec
        .endpoint
        .as_ref()
        .expect("denied endpoint obs");
    assert!(!ep.on_wire);
    assert_eq!(ep.envelope_verdict, None);
    assert_eq!(ep.business_code, None);
    drop(st_after_http);

    // 2. `EgressProxy` ALSO fast-rejects held HTTP traffic with 403, 0 upstream hits, and PendingChatHold denial_kind.
    let proxy_url = broker.ensure_proxy().await.unwrap();
    let px_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .build()
        .unwrap();
    let px_t0 = std::time::Instant::now();
    let px_resp = px_client
        .get(format!("{origin}/api/held-billing/summary"))
        .send()
        .await
        .unwrap();
    assert!(px_t0.elapsed() < Duration::from_millis(250));
    assert_eq!(px_resp.status().as_u16(), 403);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "held EgressProxy request must send 0 upstream TCP packets"
    );

    let st_after_px = store.read_arc().unwrap();
    let px_denied_rec = st_after_px
        .executions
        .values()
        .find(|e| e.tool == "proxy_http")
        .expect("recorded proxy_http denial");
    assert_eq!(px_denied_rec.status, ExecutionStatus::Denied);
    assert_eq!(
        px_denied_rec.denial_kind,
        Some(holmes_kernel::DenialKind::PendingChatHold)
    );
    assert!(
        px_denied_rec
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Denied by operator ban hold")
    );
    drop(st_after_px);

    // 3. Unheld route succeeds and populates physical `envelope_verdict` on 2xx JSON response.
    let ok_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/public-health"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let st_ok = store.read_arc().unwrap();
    let ok_rec = &st_ok.executions[&ok_resp.execution_id];
    assert_eq!(ok_rec.denial_kind, None);
    assert_eq!(
        ok_rec.endpoint.as_ref().unwrap().envelope_verdict,
        Some(holmes_kernel::EnvelopeVerdict::BusinessSuccess)
    );

    srv.abort();
}

#[tokio::test]
async fn v42_stage2_ssr_admin_form_is_allowed_while_spa_catchall_shell_is_soft404() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let body = if first.starts_with("GET /admin ") {
                    "<!doctype html><html><head><title>Admin Console</title></head><body><h1>Admin Console</h1><form action=\"/admin/login\" method=\"post\"><input type=\"text\" name=\"user\"/><button type=\"submit\">Sign In</button></form></body></html>"
                } else {
                    "<!doctype html><html><head><title>Portal</title></head><body><div id=\"app\"></div><script src=\"/assets/index.8f91a.js\"></script></body></html>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-v42-soft404"));
    store
        .open_case(
            "case-v42-soft404",
            "v4.2 SSR /admin vs SPA catch-all Soft404 test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    let ssr_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/admin"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ssr_resp.status, 200);
    assert!(ssr_resp.body_len < 8192);
    assert!(
        ssr_resp.soft_404_hint.is_none(),
        "real SSR /admin HTML with <form> must not emit false SPA soft-404 warning"
    );

    let spa_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/nonexistent"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(spa_resp.status, 200);
    assert!(spa_resp.soft_404_hint.is_some());

    let st = store.read_arc().unwrap();
    let ssr_obs = st.executions[&ssr_resp.execution_id]
        .endpoint
        .as_ref()
        .unwrap();
    assert_eq!(
        ssr_obs.signal,
        EndpointSignal::Allowed,
        "SSR /admin <8KB HTML with <form> must be EndpointSignal::Allowed, not Soft404"
    );
    let spa_obs = st.executions[&spa_resp.execution_id]
        .endpoint
        .as_ref()
        .unwrap();
    assert_eq!(
        spa_obs.signal,
        EndpointSignal::Soft404,
        "<div id=\"app\"></div> SPA catch-all shell must be EndpointSignal::Soft404"
    );

    srv.abort();
}

#[test]
fn v42_stage2_infer_role_tier_eliminates_substring_guessing() {
    use crate::infer_role_tier;

    assert_eq!(infer_role_tier("user_b", None), "unknown");
    assert_eq!(infer_role_tier("my_admin_note", None), "unknown");
    assert_eq!(infer_role_tier("victim_account", None), "unknown");
    assert_eq!(
        infer_role_tier("user_b", Some("cross_tenant")),
        "cross_tenant"
    );
    assert_eq!(infer_role_tier("ops_root", Some("ADMIN")), "admin");
    assert_eq!(infer_role_tier("portal_a", Some("user")), "user");
    assert_eq!(infer_role_tier("portal_a", Some("unknown")), "unknown");
    assert_eq!(infer_role_tier("none", None), "anon");
    assert_eq!(infer_role_tier("anonymous", None), "anon");
    assert_eq!(infer_role_tier("guest", None), "anon");
}

#[tokio::test]
async fn rsi_cycle6_chromium_anti_telemetry_flags_and_proxy_telemetry_denial_dedup() {
    use crate::browser::launcher::BrowserLauncher;
    use crate::proxy::capture::is_browser_telemetry_host;

    let temp = tempfile::tempdir().unwrap();
    let profile_dir = temp.path().join("browser-profile");
    for args in [
        BrowserLauncher::build_headless_args("http://127.0.0.1:9999", &profile_dir, &[]),
        BrowserLauncher::build_headed_real_args("http://127.0.0.1:9999", &profile_dir),
    ] {
        for flag in [
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-domain-reliability",
            "--disable-client-side-phishing-detection",
            "--disable-breakpad",
            "--metrics-recording-only",
        ] {
            assert!(
                args.iter().any(|a| a == flag),
                "Chromium launcher must include {flag}: {args:?}"
            );
        }
        assert!(
            args.iter()
                .any(|a| a.starts_with("--disable-features=") && a.contains("AutofillServerCommunication")),
            "Chromium launcher must disable AutofillServerCommunication: {args:?}"
        );
    }

    assert!(is_browser_telemetry_host("update.googleapis.com:443"));
    assert!(is_browser_telemetry_host("http://clients2.google.com/time/1/current"));
    assert!(is_browser_telemetry_host("android.clients.google.com:443"));
    assert!(is_browser_telemetry_host("content-autofill.googleapis.com:443"));
    assert!(!is_browser_telemetry_host("evil.example:443"));
    assert!(!is_browser_telemetry_host("www.google.com:443"));
    assert!(!is_browser_telemetry_host("api.example.test:443"));

    // Live proxy check: repeated OutOfScope requests to a browser telemetry host are ALL strictly
    // 403-blocked while writing only ONE audited `proxy_http` denial to `events.jsonl`; repeated
    // non-telemetry OutOfScope requests (`evil.example`) are ALL blocked AND ALL recorded.
    let store = CaseStore::new(temp.path().join("case-proxy-telemetry-dedup"));
    store
        .open_case(
            "case-proxy-telemetry-dedup",
            "Verify proxy telemetry OutOfScope dedup keeps strict 403 blocking",
            vec![TargetSpec::WebOrigin {
                origin: "http://127.0.0.1:1".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let proxy_url = broker.ensure_proxy().await.unwrap();
    let px_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .build()
        .unwrap();

    for i in 0..3 {
        let resp = px_client
            .get(format!("http://update.googleapis.com/service/update2/json?run={i}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            403,
            "telemetry host request #{i} must remain strictly 403 blocked"
        );
    }
    for i in 0..2 {
        let resp = px_client
            .get(format!("http://evil.example/probe/{i}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            403,
            "non-telemetry OutOfScope request #{i} must remain strictly 403 blocked"
        );
    }

    let st = store.read_arc().unwrap();
    let telemetry_denials = st
        .executions
        .values()
        .filter(|e| {
            e.tool == "proxy_http"
                && e.status == ExecutionStatus::Denied
                && e.target
                    .as_deref()
                    .is_some_and(|t| t.contains("update.googleapis.com"))
        })
        .count();
    let evil_denials = st
        .executions
        .values()
        .filter(|e| {
            e.tool == "proxy_http"
                && e.status == ExecutionStatus::Denied
                && e.target
                    .as_deref()
                    .is_some_and(|t| t.contains("evil.example"))
        })
        .count();
    assert_eq!(
        telemetry_denials, 1,
        "repeated OutOfScope browser telemetry denials must dedup to 1 ledger record per proxy session"
    );
    assert_eq!(
        evil_denials, 2,
        "non-telemetry OutOfScope denials must still be recorded on every attempt"
    );
    broker.shutdown_proxy().await;
}

#[test]
fn rsi_cycle7_browser_eval_async_iife_wrapper_and_preconnect_suppression() {
    use crate::browser::launcher::BrowserLauncher;
    use crate::browser::slot::{needs_async_iife_wrap, wrap_js_in_async_iife};

    assert!(needs_async_iife_wrap(
        "SyntaxError: await is only valid in async functions and the top level bodies of modules"
    ));
    assert!(needs_async_iife_wrap(
        "SyntaxError: Illegal return statement"
    ));
    assert!(!needs_async_iife_wrap("ReferenceError: foo is not defined"));

    let stmt_js = "await new Promise(r=>setTimeout(r,10)); return {ok: true};";
    let wrapped_stmt = wrap_js_in_async_iife(stmt_js);
    assert!(
        wrapped_stmt.starts_with("(async () => {") && wrapped_stmt.ends_with("})()"),
        "statement block with await+return must wrap in async IIFE block: {wrapped_stmt}"
    );

    let expr_js = "await fetch('/api/ping').then(r => r.text())";
    let wrapped_expr = wrap_js_in_async_iife(expr_js);
    assert!(
        wrapped_expr.starts_with("(async () => (") && wrapped_expr.ends_with("))()"),
        "bare await expression must wrap in returning async IIFE expression: {wrapped_expr}"
    );

    let temp = tempfile::tempdir().unwrap();
    let args = BrowserLauncher::build_headless_args("http://127.0.0.1:9999", temp.path(), &[]);
    assert!(
        args.iter().any(|a| a.starts_with("--disable-features=")
            && a.contains("SearchEnginePreconnector")
            && a.contains("PreconnectToSearch")),
        "Chromium launcher must disable SearchEnginePreconnector/PreconnectToSearch: {args:?}"
    );
}
