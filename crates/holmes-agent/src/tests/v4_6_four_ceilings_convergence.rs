//! Holmes v4.6 Four-Ceilings Breakthrough & Orthogonal Convergence Suite (`WS1..WS4` & `R1..R5`).

use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use holmes_kernel::{
    ActorRole, BASELINE_UNEXPOSED_ASSET_ID, BoundaryPolicy, CaseStore, EndpointObservation,
    EnvelopeVerdict, EpisodicCard, ExperienceTelemetry, ExperienceTelemetryStore, FindingClass,
    FindingStatus, HttpRaceMode, MindPalaceKind, MindPalaceSearchQuery, MindPalaceStore,
    PlatformEvolutionStore, TacticalPlaybookSpec, TargetSpec, VerificationOutcome,
    VerificationSpec, select_playbooks_for_attempt_with_bandit,
};
use holmes_runtime::{
    ApprovalHub, CodeGraphQueryRequest, FuzzCampaignRequest, HttpCohortOptions, HttpProbeRequest,
    MAX_CODE_GRAPH_OUTPUT_BYTES, RuntimeBroker, RuntimeEvent,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::engine::AblationSwitches;
use crate::mcp::McpRegistry;
use crate::tools::{ToolContext, ToolExecutor};

fn make_broker(dir: &std::path::Path) -> (Arc<CaseStore>, RuntimeBroker) {
    let store = Arc::new(CaseStore::new(dir));
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new((*store).clone(), ApprovalHub::new(), tx).unwrap();
    (store, broker)
}

async fn read_full_http1_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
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
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = head_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_end = (header_end + content_len).min(buf.len());
    let body_str = String::from_utf8_lossy(&buf[header_end..body_end]).to_string();
    Some((head_str, body_str))
}

#[tokio::test]
async fn test_ws1_cross_origin_r1_anchor_curator_r2_and_uniform_200_envelope() {
    // 1. WS1.4: Uniform HTTP 200 gateway business-code envelope differential (`4003`, `errno`, GraphQL).
    let (v_ok, c_ok) = EndpointObservation::classify_envelope_with_spec(
        200,
        Some("application/json"),
        br#"{"errno":0,"data":{"org":"victim"}}"#,
        None,
        None,
    );
    assert_eq!(v_ok, EnvelopeVerdict::BusinessSuccess);
    assert_eq!(c_ok.as_deref(), Some("0"));

    let (v_4003, c_4003) = EndpointObservation::classify_envelope_with_spec(
        200,
        Some("application/json"),
        br#"{"code":4003,"msg":"permission denied"}"#,
        None,
        None,
    );
    assert_eq!(v_4003, EnvelopeVerdict::BusinessDenied);
    assert_eq!(c_4003.as_deref(), Some("4003"));

    let (v_gql, c_gql) = EndpointObservation::classify_envelope_with_spec(
        200,
        Some("application/json"),
        br#"{"errors":[{"message":"Denied","extensions":{"code":"FORBIDDEN"}}]}"#,
        None,
        None,
    );
    assert_eq!(v_gql, EnvelopeVerdict::BusinessDenied);
    assert_eq!(c_gql.as_deref(), Some("FORBIDDEN"));

    // 2. Spin up dual-port mock enterprise app (`fe_origin` = SSR frontend, `api_origin` = backend API).
    let fe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fe_addr = fe_listener.local_addr().unwrap();
    let fe_origin = format!("http://127.0.0.1:{}", fe_addr.port());

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_origin = format!("http://127.0.0.1:{}", api_addr.port());

    let fe_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = fe_listener.accept().await {
            tokio::spawn(async move {
                if let Some((head, _)) = read_full_http1_request(&mut s).await {
                    let body = if head.starts_with("GET /join") {
                        r#"{"orgId":"org-victim-uuid-77","orgName":"VictimCorp"}"#
                    } else {
                        r#"<html><body>Login Page</body></html>"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let last_joined_email = Arc::new(std::sync::Mutex::new(String::new()));
    let last_joined_cl = Arc::clone(&last_joined_email);
    let api_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = api_listener.accept().await {
            let lj = Arc::clone(&last_joined_cl);
            tokio::spawn(async move {
                if let Some((head, body_in)) = read_full_http1_request(&mut s).await {
                    let (st, body) = if head.starts_with("POST /auth/signup")
                        && body_in.contains("org-victim-uuid-77")
                    {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body_in)
                            && let Some(em) = v.get("email").and_then(|x| x.as_str())
                        {
                            *lj.lock().unwrap() = em.to_string();
                        }
                        ("200 OK", r#"{"token":"tok_joined_victim_77"}"#.to_string())
                    } else if head.starts_with("GET /v1/users/me/org")
                        && head.to_ascii_lowercase().contains("tok_joined_victim_77")
                    {
                        let em = lj.lock().unwrap().clone();
                        (
                            "200 OK",
                            format!(
                                r#"{{"id":"org-victim-uuid-77","plan":"enterprise_secret","memberEmail":"{em}"}}"#
                            ),
                        )
                    } else if head.starts_with("GET /v1/orgs/err") {
                        (
                            "500 Internal Server Error",
                            r#"ERROR: column "billing_internal" does not exist"#.to_string(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            r#"{"error":"unauthorized"}"#.to_string(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let case_dir = tmp.path().join("case-ws1");
    let (store, broker) = make_broker(&case_dir);
    let targets = vec![
        TargetSpec::WebOrigin {
            origin: fe_origin.clone(),
            notes: None,
        },
        TargetSpec::WebOrigin {
            origin: api_origin.clone(),
            notes: None,
        },
    ];
    let policy = BoundaryPolicy::authorized_assessment_default();
    store
        .open_case("case-ws1", "WS1 Verification", targets, policy)
        .unwrap();

    // Capture a wire artifact on `api_origin` to ground findings.
    let probe1 = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{api_origin}/v1/orgs/err"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let wctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-1".into()));

    // 3. WS1.1 + R1: Cross-origin sequence (`Step 0: fe_origin/join` -> `Step 1..2: api_origin`)
    //    anchored on `api_origin` MUST PASS proposal and physical verification!
    let cross_prop = exec
        .execute(
            &wctx,
            "propose_finding",
            json!({
                "id": "finding-cross-port-join",
                "title": "Cross-port orgId leak to arbitrary organization join",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": api_origin,
                "summary": "SSR join route leaks orgId consumed by backend signup.",
                "impact": "Arbitrary tenant join.",
                "artifact_hashes": [probe1.artifact_hash.clone()],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "step_id": "fe_leak",
                            "method": "GET",
                            "url": format!("{fe_origin}/join"),
                            "expect_status": 200,
                            "extract_json_pointers": { "leaked_org": "/orgId" }
                        },
                        {
                            "step_id": "api_join",
                            "method": "POST",
                            "url": format!("{api_origin}/auth/signup"),
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"email\":\"u-{{random_slug}}@t.test\",\"orgId\":\"{{fe_leak.leaked_org}}\"}",
                            "expect_status": 200,
                            "extract_json_pointers": { "jwt": "/token" }
                        },
                        {
                            "step_id": "witness_org",
                            "method": "GET",
                            "url": format!("{api_origin}/v1/users/me/org"),
                            "headers": { "Authorization": "Bearer {{api_join.jwt}}" },
                            "expect_status": 200,
                            "expect_body_contains": "u-{{random_slug}}@t.test"
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(
        !cross_prop.is_error,
        "WS1.1 legitimate cross-port sequence should pass, got: {}",
        cross_prop.content
    );
    let receipt = broker
        .run_verification(
            "verifier-1",
            Some("deterministic".into()),
            "finding-cross-port-join",
        )
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Verified);

    // 4. R1 Guard: Anchoring `finding.target` on `fe_origin` when `fe_origin` is ONLY a setup step
    //    and all claim-bearing attack/witness steps hit `api_origin` MUST BE REJECTED!
    let r1_abuse = exec
        .execute(
            &wctx,
            "propose_finding",
            json!({
                "id": "finding-r1-setup-spoof",
                "title": "Spoofed target on setup step",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": fe_origin,
                "summary": "Tries to anchor on benign setup step.",
                "impact": "Spoof.",
                "artifact_hashes": [probe1.artifact_hash.clone()],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "method": "GET",
                            "url": format!("{fe_origin}/join"),
                            "expect_status": 200,
                            "extract_json_pointers": { "leaked_org": "/orgId" }
                        },
                        {
                            "method": "POST",
                            "url": format!("{api_origin}/auth/signup"),
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"email\":\"u-{{random_slug}}@t.test\",\"orgId\":\"{{leaked_org}}\"}",
                            "expect_status": 200,
                            "extract_json_pointers": { "jwt": "/token" }
                        },
                        {
                            "method": "GET",
                            "url": format!("{api_origin}/v1/users/me/org"),
                            "headers": { "Authorization": "Bearer {{jwt}}" },
                            "expect_status": 200,
                            "expect_body_contains": "u-{{random_slug}}@t.test"
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(
        r1_abuse.is_error && r1_abuse.content.contains("target"),
        "R1 must reject sequence whose only target-matching step is a setup/extractor step, got: {}",
        r1_abuse.content
    );

    // 5. WS1.3 + R2: Propose & verify a `WebApi` error leak, then curate `class` to
    //    `SensitiveDataExposure` -> MUST STAY `Verified` (even after cold ledger replay!),
    //    whereas escalating `class` to `RemoteCodeExecution` without new verification MUST FAIL!
    let err_prop = exec
        .execute(
            &wctx,
            "propose_finding",
            json!({
                "id": "finding-sql-err-leak",
                "title": "Raw SQL column error leak",
                "class": "web_api",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{api_origin}/v1/orgs/err"),
                "summary": "Leaks raw Postgres error.",
                "impact": "Schema disclosure.",
                "artifact_hashes": [probe1.artifact_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{api_origin}/v1/orgs/err"),
                    "expect_status": 500,
                    "expect_body_contains": "billing_internal"
                }
            }),
        )
        .await;
    assert!(!err_prop.is_error, "err_prop failed: {}", err_prop.content);
    let r_err = broker
        .run_verification(
            "verifier-2",
            Some("deterministic".into()),
            "finding-sql-err-leak",
        )
        .await
        .unwrap();
    assert_eq!(r_err.outcome, VerificationOutcome::Verified);

    let cctx = ToolContext::new(ActorRole::Curator, "curator-1", None);
    let ok_curate = exec
        .execute(
            &cctx,
            "curate_findings",
            json!({
                "patches": [{
                    "finding_id": "finding-sql-err-leak",
                    "class": "sensitive_data_exposure",
                    "title": "Curated CWE-209 PostgreSQL Error Leak"
                }]
            }),
        )
        .await;
    assert!(
        !ok_curate.is_error,
        "ok_curate failed: {}",
        ok_curate.content
    );
    let st_after_curate = store.read_arc().unwrap();
    assert_eq!(
        st_after_curate.findings["finding-sql-err-leak"].status,
        FindingStatus::Verified,
        "WS1.3 editorial taxonomy refinement WebApi -> SensitiveDataExposure must preserve Verified!"
    );
    assert_eq!(
        st_after_curate.findings["finding-sql-err-leak"].class,
        FindingClass::SensitiveDataExposure
    );

    // R2: Cross-mechanism jump `SensitiveDataExposure -> RemoteCodeExecution` without new verification must be rejected!
    let bad_jump = exec
        .execute(
            &cctx,
            "curate_findings",
            json!({
                "patches": [{
                    "finding_id": "finding-sql-err-leak",
                    "class": "remote_code_execution"
                }]
            }),
        )
        .await;
    assert!(
        bad_jump.content.contains("cross-mechanism class jump"),
        "R2 must block unverified cross-mechanism class jump, got: {}",
        bad_jump.content
    );

    // Cold ledger replay preserves Verified status!
    let cold = CaseStore::new(&case_dir).read_arc().unwrap();
    assert_eq!(
        cold.findings["finding-sql-err-leak"].status,
        FindingStatus::Verified
    );

    fe_srv.abort();
    api_srv.abort();
}

#[tokio::test]
async fn test_ws2_true_rfc9113_h2_single_packet_coalescing_and_async_state_poll() {
    // 1. WS2.1: Embedded raw RFC 9113 `h2c` server asserting that ALL 4 terminal `DATA(END_STREAM=1)`
    //    frames arrive after pre-staging in a single coalesced TCP read buffer!
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    let h2_origin = format!("http://127.0.0.1:{}", h2_addr.port());
    let coalesced_end_streams_in_one_read = Arc::new(AtomicUsize::new(0));
    let coalesced_cl = Arc::clone(&coalesced_end_streams_in_one_read);

    let h2_srv = tokio::spawn(async move {
        let Ok((mut sock, _)) = h2_listener.accept().await else {
            return;
        };
        let mut preface = [0u8; 24];
        sock.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        // Send server SETTINGS frame (empty payload) on stream 0.
        sock.write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0])
            .await
            .unwrap();
        sock.flush().await.unwrap();

        let mut staged_streams = BTreeSet::new();
        let mut completed_streams = Vec::new();
        let mut raw_buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 4096];

        while completed_streams.len() < 4 {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            raw_buf.extend_from_slice(&tmp[..n]);
            let mut end_streams_in_this_read = 0usize;

            while raw_buf.len() >= 9 {
                let flen = ((raw_buf[0] as usize) << 16)
                    | ((raw_buf[1] as usize) << 8)
                    | (raw_buf[2] as usize);
                if raw_buf.len() < 9 + flen {
                    break;
                }
                let ftype = raw_buf[3];
                let fflags = raw_buf[4];
                let sid = u32::from_be_bytes([raw_buf[5], raw_buf[6], raw_buf[7], raw_buf[8]])
                    & 0x7fff_ffff;
                raw_buf.drain(..9 + flen);

                if ftype == 0x04 && (fflags & 0x01) == 0 {
                    // Acknowledge client SETTINGS.
                    let _ = sock.write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0]).await;
                } else if ftype == 0x01 {
                    staged_streams.insert(sid);
                } else if ftype == 0x00 && (fflags & 0x01) != 0 && sid > 0 {
                    end_streams_in_this_read += 1;
                    completed_streams.push(sid);
                }
            }
            if end_streams_in_this_read > 0 {
                let prev = coalesced_cl.load(Ordering::SeqCst);
                coalesced_cl.store(prev.max(end_streams_in_this_read), Ordering::SeqCst);
            }
        }

        // Reply `:status 200` (HPACK indexed static entry 8 => `0x88`) + JSON DATA(END_STREAM=1) for each stream.
        for sid in completed_streams {
            let mut resp_frames = Vec::new();
            let sid_bytes = sid.to_be_bytes();
            // HEADERS (len=1, type=0x01, flags=END_HEADERS=0x04, sid, payload=[0x88]).
            resp_frames.extend_from_slice(&[0, 0, 1, 0x01, 0x04]);
            resp_frames.extend_from_slice(&sid_bytes);
            resp_frames.push(0x88);
            let body = format!(r#"{{"won":true,"sid":{sid}}}"#);
            let blen = body.len();
            resp_frames.extend_from_slice(&[
                ((blen >> 16) & 0xff) as u8,
                ((blen >> 8) & 0xff) as u8,
                (blen & 0xff) as u8,
                0x00,
                0x01,
            ]);
            resp_frames.extend_from_slice(&sid_bytes);
            resp_frames.extend_from_slice(body.as_bytes());
            sock.write_all(&resp_frames).await.unwrap();
        }
        let _ = sock.flush().await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let case_dir = tmp.path().join("case-ws2");
    let (store, broker) = make_broker(&case_dir);

    // 2. WS2.2: Also start an async delayed-job HTTP/1.1 server (`POST /async-job` fires once,
    //    `GET /async-job/status` materializes witness after `900ms`).
    let poll_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let poll_addr = poll_listener.local_addr().unwrap();
    let poll_origin = format!("http://127.0.0.1:{}", poll_addr.port());
    let trigger_count = Arc::new(AtomicUsize::new(0));
    let trigger_count_cl = Arc::clone(&trigger_count);
    let trigger_time = Arc::new(std::sync::Mutex::new(None::<std::time::Instant>));
    let trigger_time_cl = Arc::clone(&trigger_time);

    let poll_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = poll_listener.accept().await {
            let tc = Arc::clone(&trigger_count_cl);
            let tt = Arc::clone(&trigger_time_cl);
            tokio::spawn(async move {
                if let Some((head, _)) = read_full_http1_request(&mut s).await {
                    let body = if head.starts_with("POST /async-job") {
                        tc.fetch_add(1, Ordering::SeqCst);
                        *tt.lock().unwrap() = Some(std::time::Instant::now());
                        r#"{"job_id":"job-777","queued":true}"#
                    } else if head.starts_with("GET /async-job/job-777") {
                        let ready = tt
                            .lock()
                            .unwrap()
                            .is_some_and(|t0| t0.elapsed() >= Duration::from_millis(850));
                        if ready {
                            r#"{"state":"done","secret_export":"DELAYED_SECOND_ORDER_PWN_777"}"#
                        } else {
                            r#"{"state":"processing"}"#
                        }
                    } else {
                        r#"{"error":"not_found"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let targets = vec![
        TargetSpec::WebOrigin {
            origin: h2_origin.clone(),
            notes: None,
        },
        TargetSpec::WebOrigin {
            origin: poll_origin.clone(),
            notes: None,
        },
    ];
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.allow_http_race = true;
    store
        .open_case("case-ws2", "WS2 Race & AsyncStatePoll", targets, policy)
        .unwrap();

    // Run 4-stream `H2SinglePacket` cohort against embedded `h2c` server!
    let race_out = broker
        .http_concurrency_cohort(
            ActorRole::Worker,
            "worker-1",
            vec![(
                Some("h2stream".into()),
                HttpProbeRequest {
                    method: "POST".into(),
                    url: format!("{h2_origin}/redeem"),
                    body: Some(r#"{"i":{{race_idx}}}"#.into()),
                    ..Default::default()
                },
            )],
            HttpCohortOptions {
                mode: HttpRaceMode::H2SinglePacket,
                repeat: 4,
                settle_ms: 40,
                fail_warmup_at_index: None,
            },
        )
        .await
        .unwrap();

    assert_eq!(race_out.telemetry.coordination_mode, "h2_single_packet");
    assert_eq!(race_out.telemetry.negotiated_protocol, "h2c");
    assert!(race_out.telemetry.single_syscall_release);
    assert!(race_out.telemetry.client_dispatch_only);
    assert_eq!(
        race_out.telemetry.coalesced_final_record_bytes, 40,
        "4 streams * (9B DATA frame header + 1B withheld final byte) = 40 coalesced bytes"
    );
    assert_eq!(
        coalesced_end_streams_in_one_read.load(Ordering::SeqCst),
        4,
        "all 4 END_STREAM DATA frames must arrive in one single TCP read on loopback!"
    );
    assert_eq!(race_out.telemetry.status_histogram.get("200"), Some(&4));

    // Propose & verify `AsyncStatePoll` finding on `poll_origin`:
    let seed_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{poll_origin}/async-job/job-777"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let wctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-poll".into()));
    let prop_poll = exec
        .execute(
            &wctx,
            "propose_finding",
            json!({
                "id": "finding-async-mq-export",
                "title": "Delayed MQ export second-order privilege leak",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": poll_origin,
                "summary": "Queued job materializes cross-tenant export after async worker tick.",
                "impact": "Cross-tenant export disclosure.",
                "artifact_hashes": [seed_probe.artifact_hash],
                "verification": {
                    "kind": "async_state_poll",
                    "trigger_steps": [{
                        "step_id": "enqueue",
                        "method": "POST",
                        "url": format!("{poll_origin}/async-job"),
                        "expect_status": 200,
                        "extract_json_pointers": { "jid": "/job_id" }
                    }],
                    "witness_steps": [{
                        "method": "GET",
                        "url": format!("{poll_origin}/async-job/{{{{enqueue.jid}}}}"),
                        "expect_status": 200,
                        "expect_body_contains": "DELAYED_SECOND_ORDER_PWN_777"
                    }],
                    "poll_intervals_secs": [1, 2]
                }
            }),
        )
        .await;
    assert!(
        !prop_poll.is_error,
        "AsyncStatePoll proposal failed: {}",
        prop_poll.content
    );

    // First Verifier run triggers `POST /async-job` once and immediately parks in `PendingAsyncOob`!
    let r1 = broker
        .run_verification(
            "verifier-poll-1",
            Some("deterministic".into()),
            "finding-async-mq-export",
        )
        .await
        .unwrap();
    assert_eq!(r1.outcome, VerificationOutcome::PendingAsyncOob);
    assert!(!r1.expired);
    assert_eq!(
        trigger_count.load(Ordering::SeqCst),
        1,
        "trigger_steps must fire once on initial pass"
    );

    // Wait 1.05s so both delayed state (`850ms`) and `poll_intervals_secs[0] = 1s` mature.
    tokio::time::sleep(Duration::from_millis(1050)).await;
    let due = broker.due_async_state_poll_finding_ids(holmes_kernel::unix_millis());
    assert!(
        due.iter().any(|(fid, _)| fid == "finding-async-mq-export"),
        "AsyncStatePoll finding must report due after 1s backoff"
    );

    // Second Verifier wakeup polls ONLY `witness_steps` (`trigger_count` stays 1!) and promotes to `Verified`!
    let r2 = broker
        .run_verification(
            "verifier-poll-2",
            Some("deterministic".into()),
            "finding-async-mq-export",
        )
        .await
        .unwrap();
    assert_eq!(r2.outcome, VerificationOutcome::Verified);
    assert_eq!(
        trigger_count.load(Ordering::SeqCst),
        1,
        "subsequent AsyncStatePoll wakeups must NEVER re-fire mutating trigger_steps!"
    );
    assert_eq!(
        store.read_arc().unwrap().findings["finding-async-mq-export"].status,
        FindingStatus::Verified
    );

    h2_srv.abort();
    poll_srv.abort();
}

#[test]
fn test_ws3_doubly_robust_lcb_bandit_r4_operator_pin_r5_soft_quarantine_and_palace_decay() {
    let tmp = tempfile::tempdir().unwrap();
    let evo_dir = tmp.path().join("platform/evolution");
    let evo = PlatformEvolutionStore::new(&evo_dir);
    evo.ensure_seeded().unwrap();

    // Save 3 custom playbooks sharing trigger `"api"`:
    // - `pb-elite`: high verified yield, low token cost
    // - `pb-noisy`: zero verified yield, high token burn & false-narrowed rate -> must SoftQuarantine (`R5`)
    // - `pb-rare-pinned`: negative average utility on common targets, but pinned by Operator (`R4`) -> NEVER quarantined!
    for (id, prio) in [("pb-elite", 0), ("pb-noisy", 5), ("pb-rare-pinned", 0)] {
        evo.save_playbook(
            ActorRole::Operator,
            TacticalPlaybookSpec {
                id: id.into(),
                title: format!("Playbook {id}"),
                priority: prio,
                enabled: true,
                triggers: vec!["api".into()],
                content: format!("[PLAYBOOK {id}] test guidance"),
            },
        )
        .unwrap();
    }
    evo.set_playbook_operator_pinned(ActorRole::Operator, "pb-rare-pinned", true)
        .unwrap();

    let snap0 = evo.load_snapshot().unwrap();
    let digest_of = |id: &str| -> String {
        let p = snap0.playbooks.iter().find(|p| p.id == id).unwrap();
        holmes_kernel::compute_single_playbook_digest(p)
    };

    let telem = ExperienceTelemetryStore::new(&evo_dir);
    // Record 7 distinct Cases (`G = 7 >= 6`), 24 treated attempts each + baseline control attempts (`N_0 >= 6`).
    for case_idx in 0..7 {
        let cid = format!("case-hist-{case_idx}");
        // Control attempt (unexposed baseline)
        telem
            .record(ExperienceTelemetry {
                asset_id: BASELINE_UNEXPOSED_ASSET_ID.into(),
                content_digest: "baseline".into(),
                case_id: cid.clone(),
                attempt_id: format!("att-ctrl-{case_idx}"),
                intent_id: "int-ctrl".into(),
                model_route: "glm".into(),
                mission_phase: "deepdive".into(),
                coverage_delta: 1,
                token_cost: 8_000,
                recorded_at_ms: 1_000,
                ..Default::default()
            })
            .unwrap();

        for sub in 0..4 {
            // `pb-elite`: consistently verifies findings with low token burn.
            let aid_elite = format!("att-elite-{case_idx}-{sub}");
            telem
                .record(ExperienceTelemetry {
                    asset_id: "pb-elite".into(),
                    content_digest: digest_of("pb-elite"),
                    case_id: cid.clone(),
                    attempt_id: aid_elite,
                    intent_id: "int-e".into(),
                    model_route: "glm".into(),
                    mounted_card_ids: BTreeSet::from(["pb-elite".to_string()]),
                    explicitly_cited_card_ids: BTreeSet::from(["pb-elite".to_string()]),
                    mission_phase: "deepdive".into(),
                    coverage_delta: 4,
                    unlocked_gap_count: 1,
                    token_cost: 6_000,
                    verified_signed_outcome: Some("verified".into()),
                    recorded_at_ms: 1_000,
                    ..Default::default()
                })
                .unwrap();

            // `pb-noisy`: 7 * 4 = 28 treated attempts (`>= 20`), 0 verified, heavy token burn + false_narrowed!
            let aid_noisy = format!("att-noisy-{case_idx}-{sub}");
            telem
                .record(ExperienceTelemetry {
                    asset_id: "pb-noisy".into(),
                    content_digest: digest_of("pb-noisy"),
                    case_id: cid.clone(),
                    attempt_id: aid_noisy,
                    intent_id: "int-n".into(),
                    model_route: "glm".into(),
                    mounted_card_ids: BTreeSet::from(["pb-noisy".to_string()]),
                    mission_phase: "deepdive".into(),
                    coverage_delta: 0,
                    token_cost: 95_000,
                    verified_signed_outcome: Some("falsified".into()),
                    false_narrowed: sub % 2 == 0,
                    recorded_at_ms: 1_000,
                    ..Default::default()
                })
                .unwrap();

            // `pb-rare-pinned`: same negative historical stats, but protected by `R4` Operator pin!
            let aid_rare = format!("att-rare-{case_idx}-{sub}");
            telem
                .record(ExperienceTelemetry {
                    asset_id: "pb-rare-pinned".into(),
                    content_digest: digest_of("pb-rare-pinned"),
                    case_id: cid.clone(),
                    attempt_id: aid_rare,
                    intent_id: "int-r".into(),
                    model_route: "glm".into(),
                    mounted_card_ids: BTreeSet::from(["pb-rare-pinned".to_string()]),
                    mission_phase: "deepdive".into(),
                    coverage_delta: 0,
                    token_cost: 90_000,
                    verified_signed_outcome: Some("falsified".into()),
                    false_narrowed: true,
                    recorded_at_ms: 1_000,
                    ..Default::default()
                })
                .unwrap();
        }
    }

    let bandit_snap = evo.refresh_bandit_snapshot(10_000_000, 0).unwrap();
    assert!(
        bandit_snap.entries["pb-elite"].sutva_lcb_milli > 0,
        "high-yield playbook must have positive R5 SUTVA-adjusted LCB"
    );
    assert!(
        bandit_snap.entries["pb-noisy"].soft_quarantined,
        "high-token negative-UCB noisy playbook must be SoftQuarantined (`WS3` & `R5`)"
    );
    assert!(
        !bandit_snap.entries["pb-rare-pinned"].soft_quarantined,
        "R4 Operator-pinned playbook must NEVER be SoftQuarantined!"
    );

    // Verify `playbooks/pb-noisy.json` on disk was NOT mutated (`enabled` remains true).
    let reloaded = evo.load_snapshot().unwrap();
    assert!(
        reloaded
            .playbooks
            .iter()
            .find(|p| p.id == "pb-noisy")
            .unwrap()
            .enabled
    );
    // Audit log recorded `"playbook_soft_quarantined"`.
    let audit = evo.verify_audit_chain().unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.action == "playbook_soft_quarantined")
    );

    // Selection ordering check (deterministic without holdout draw when `case_id` is empty,
    // plus holdout calibration across 50 seeds):
    let subset: Vec<TacticalPlaybookSpec> = reloaded
        .playbooks
        .into_iter()
        .filter(|p| matches!(p.id.as_str(), "pb-elite" | "pb-noisy" | "pb-rare-pinned"))
        .collect();
    let det_sel = select_playbooks_for_attempt_with_bandit(
        &subset,
        "graphql api endpoint",
        3,
        Some(&bandit_snap),
        "",
        "",
    );
    let mounted_ids: Vec<&str> = det_sel
        .mounted
        .iter()
        .map(|(id, _, _)| id.as_str())
        .collect();
    assert_eq!(
        mounted_ids,
        vec!["pb-rare-pinned", "pb-elite"],
        "R4 pinned card mounts first, empirical LCB winner mounts second (overriding pb-noisy's static priority=5), and SoftQuarantined pb-noisy is pruned!"
    );

    // MindPalace empirical decay (`WS3` item 4):
    let palace_dir = tmp.path().join("platform/mind_palace");
    let palace = MindPalaceStore::new(&palace_dir);
    for cid in ["card-stale-noise", "card-fresh", "card-proven"] {
        palace
            .publish(
                MindPalaceKind::EpisodicCard,
                EpisodicCard {
                    id: cid.into(),
                    title: format!("API Authz pattern {cid}"),
                    class: FindingClass::BrokenAccessControl,
                    mechanism: "Check tenant orgId binding on API mutation".into(),
                    invariant_pattern: "caller.org_id == resource.org_id".into(),
                    signals: Vec::new(),
                    verification_hint: "Compare tenant A vs tenant B".into(),
                    tags: BTreeSet::from(["api".to_string()]),
                    source_case_id: "manual".into(),
                    published_at_ms: 1_000,
                    mechanism_template: None,
                },
                None,
                BTreeSet::new(),
                90,
            )
            .unwrap();
    }
    for case_idx in 0..6 {
        telem
            .record(ExperienceTelemetry {
                asset_id: "card-stale-noise".into(),
                content_digest: "d1".into(),
                case_id: format!("mp-case-{case_idx}"),
                attempt_id: format!("mp-att-{case_idx}"),
                intent_id: "int-mp".into(),
                model_route: "glm".into(),
                mounted_card_ids: BTreeSet::from(["card-stale-noise".to_string()]),
                mission_phase: "deepdive".into(),
                recorded_at_ms: 2_000,
                ..Default::default()
            })
            .unwrap();
    }
    telem
        .record(ExperienceTelemetry {
            asset_id: "card-proven".into(),
            content_digest: "d2".into(),
            case_id: "mp-case-win".into(),
            attempt_id: "mp-att-win".into(),
            intent_id: "int-mp".into(),
            model_route: "glm".into(),
            mounted_card_ids: BTreeSet::from(["card-proven".to_string()]),
            explicitly_cited_card_ids: BTreeSet::from(["card-proven".to_string()]),
            mission_phase: "deepdive".into(),
            verified_signed_outcome: Some("verified".into()),
            recorded_at_ms: 2_500,
            ..Default::default()
        })
        .unwrap();

    let sum = telem.summarize_experience_telemetry().unwrap();
    let hits = palace
        .search_for_case_with_telemetry(
            "case-live",
            &MindPalaceSearchQuery {
                text: Some("API".into()),
                tag: None,
                class: None,
                limit: 10,
            },
            Some(&sum),
        )
        .unwrap();
    let hit_ids: Vec<&str> = hits.hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(hit_ids[0], "card-proven");
    assert_eq!(
        *hit_ids.last().unwrap(),
        "card-stale-noise",
        "zero-citation card exposed across >=5 Cases must decay to tail"
    );
}

#[tokio::test]
async fn test_ws4_code_graph_query_slicer_zero_blackbox_overhead_and_async_fuzz_crashtrace() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Pure blackbox Web Case MUST NOT mount `code_graph_query` or `manage_fuzz_campaign` (0-byte overhead).
    let web_dir = tmp.path().join("case-blackbox-only");
    let (web_store, web_broker) = make_broker(&web_dir);
    let web_targets = vec![TargetSpec::WebOrigin {
        origin: "http://127.0.0.1:18080".into(),
        notes: None,
    }];
    web_store
        .open_case(
            "case-blackbox-only",
            "Blackbox Web",
            web_targets,
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let web_exec = ToolExecutor::new(web_broker, McpRegistry::new());
    let wctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-1".into()));
    let web_defs: Vec<String> = web_exec
        .definitions_for_context(
            &wctx,
            &web_store.read_arc().unwrap(),
            AblationSwitches::all_on(),
        )
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(!web_defs.contains(&"code_graph_query".to_string()));
    assert!(!web_defs.contains(&"manage_fuzz_campaign".to_string()));

    // 2. Whitebox Repo + Binary Case: create sample repo with 3 sibling handlers enforcing
    //    `requireAuth` + `orgId` and 1 outlier `PATCH /v1/projects/:id` missing `orgId` + raw SQL sink!
    let repo_dir = tmp.path().join("sample-repo");
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(
        repo_dir.join("src/db.ts"),
        r#"
export async function runUnsafeProjectUpdate(sqlFilter: string) {
    return await db.query(`UPDATE projects SET name = 'x' WHERE ${sqlFilter}`);
}
"#,
    )
    .unwrap();
    fs::write(
        repo_dir.join("src/projects.ts"),
        r#"
router.get('/v1/projects', async function listProjects(req, res) {
    requireAuth(req);
    return db.find({ orgId: req.user.orgId });
});

router.post('/v1/projects', async function createProject(req, res) {
    requireAuth(req);
    return db.insert({ orgId: req.user.orgId, name: req.body.name });
});

router.delete('/v1/projects/:id', async function deleteProject(req, res) {
    requireAuth(req);
    return db.remove({ id: req.params.id, orgId: req.user.orgId });
});

router.patch('/v1/projects/:id', async function patchProjectOutlier(req, res) {
    requireAuth(req);
    return await runUnsafeProjectUpdate(req.body.rawWhere);
});
"#,
    )
    .unwrap();

    // Build a tiny executable harness script/binary that triggers an ASan/SIGABRT crash on `"MAGIC_CRASH"`.
    let bin_path = tmp.path().join("vuln_parser.sh");
    fs::write(
        &bin_path,
        "#!/bin/sh\nif grep -q 'MAGIC_CRASH' \"$1\" 2>/dev/null; then\n  echo 'ERROR: AddressSanitizer: heap-buffer-overflow' >&2\n  echo '    #0 0x100045 in parse_packet parser.c:42' >&2\n  exit 134\nfi\nexit 0\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let wb_dir = tmp.path().join("case-whitebox");
    let (wb_store, wb_broker) = make_broker(&wb_dir);
    let wb_targets = vec![
        TargetSpec::RepoPath {
            id: "repo-main".into(),
            path: repo_dir.display().to_string(),
            commit: None,
            bound_web_origin: None,
        },
        TargetSpec::BinaryFile {
            id: "bin-parser".into(),
            path: bin_path.display().to_string(),
            sha256: None,
            format: None,
        },
    ];
    wb_store
        .open_case(
            "case-whitebox",
            "Whitebox & Binary",
            wb_targets,
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let wb_exec = ToolExecutor::new(wb_broker.clone(), McpRegistry::new());
    let wb_defs: Vec<String> = wb_exec
        .definitions_for_context(
            &wctx,
            &wb_store.read_arc().unwrap(),
            AblationSwitches::all_on(),
        )
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(wb_defs.contains(&"code_graph_query".to_string()));
    assert!(wb_defs.contains(&"manage_fuzz_campaign".to_string()));

    // Query 1: `sibling_guard_anomaly` pinpoints `PATCH /v1/projects/:id` missing `tenant_org_scope`!
    let anom = wb_broker
        .query_code_graph(
            ActorRole::Worker,
            "worker-1",
            None,
            CodeGraphQueryRequest {
                action: "sibling_guard_anomaly".into(),
                repo_target_id: None,
                symbol: None,
                direction: None,
                max_depth: None,
                entry_pattern: None,
                sink_class: None,
                router_or_module: Some("projects".into()),
            },
        )
        .unwrap();
    let anom_bytes = serde_json::to_string(&anom).unwrap();
    assert!(anom_bytes.len() <= MAX_CODE_GRAPH_OUTPUT_BYTES);
    assert!(
        anom_bytes.contains("PATCH /v1/projects/:id")
            && anom_bytes.contains("tenant_org_scope")
            && anom_bytes.contains("<untrusted_repo_slice"),
        "expected sibling_guard_anomaly to pinpoint PATCH /v1/projects/:id missing tenant_org_scope, got: {anom_bytes}"
    );

    // Query 2: `source_to_sink_paths` traces cross-file `projects.ts` -> `db.ts` SQL sink!
    let taint = wb_broker
        .query_code_graph(
            ActorRole::Worker,
            "worker-1",
            None,
            CodeGraphQueryRequest {
                action: "source_to_sink_paths".into(),
                repo_target_id: None,
                symbol: None,
                direction: None,
                max_depth: None,
                entry_pattern: Some("patch".into()),
                sink_class: Some("sql".into()),
                router_or_module: None,
            },
        )
        .unwrap();
    let taint_str = serde_json::to_string(&taint).unwrap();
    assert!(
        taint_str.contains("src/db.ts") && taint_str.contains("sql"),
        "expected cross-file taint path into src/db.ts SQL sink, got: {taint_str}"
    );

    // Query 3: `call_chain_slice` resolves callers of `runUnsafeProjectUpdate` across files!
    let chain = wb_broker
        .query_code_graph(
            ActorRole::Worker,
            "worker-1",
            None,
            CodeGraphQueryRequest {
                action: "call_chain_slice".into(),
                repo_target_id: None,
                symbol: Some("runUnsafeProjectUpdate".into()),
                direction: Some("callers".into()),
                max_depth: Some(2),
                entry_pattern: None,
                sink_class: None,
                router_or_module: None,
            },
        )
        .unwrap();
    assert!(
        serde_json::to_string(&chain)
            .unwrap()
            .contains("src/projects.ts")
    );

    // 3. WS4.2: Launch async fuzz campaign with dictionary token `"MAGIC_CRASH"` -> non-blocking
    //    auto-distillation into a verified `VerificationSpec::CrashTrace` finding!
    let start_fuzz = wb_broker
        .manage_fuzz_campaign(
            ActorRole::Worker,
            "worker-1",
            None,
            FuzzCampaignRequest {
                action: "start".into(),
                campaign_id: Some("camp-asan-1".into()),
                binary_target_id: Some("bin-parser".into()),
                engine: Some("standalone_file".into()),
                extra_args: Vec::new(),
                seeds: vec!["HEADER_".into()],
                dictionary: vec!["MAGIC_CRASH".into()],
                max_duration_secs: Some(10),
                max_iterations: Some(32),
            },
        )
        .await
        .unwrap();
    assert_eq!(start_fuzz["campaign_id"], "camp-asan-1");

    // Wait briefly for async supervisor to hit `"MAGIC_CRASH"` and auto-propose CrashTrace finding.
    let mut crash_fid: Option<String> = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(75)).await;
        let st = wb_store.read_arc().unwrap();
        if let Some(f) = st
            .findings
            .values()
            .find(|f| matches!(f.verification, VerificationSpec::CrashTrace { .. }))
        {
            crash_fid = Some(f.id.clone());
            break;
        }
    }
    let fid =
        crash_fid.expect("async fuzz campaign must auto-propose deduplicated CrashTrace finding");

    // Independent Verifier physically reproduces the `CrashTrace` finding!
    let crash_receipt = wb_broker
        .run_verification("verifier-crash-1", Some("deterministic".into()), &fid)
        .await
        .unwrap();
    assert_eq!(
        crash_receipt.outcome,
        VerificationOutcome::Verified,
        "CrashTrace auto-synthesized by fuzz supervisor must pass Verifier replay: {}",
        crash_receipt.summary
    );
}
