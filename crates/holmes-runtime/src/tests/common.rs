//! Shared loopback test servers, Case factories, and Web-Intel stand-ins for `holmes-runtime` unit tests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use holmes_kernel::{ActorRole, BoundaryPolicy, CaseStore, RiskActionClass, TargetSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::web_fetch::WebFetchRequest;
use crate::{
    ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeError, RuntimeEvent, ShellExecRequest,
};

pub(super) async fn spawn_mock_http_server() -> (String, tokio::task::JoinHandle<()>) {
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

pub(super) fn setup_broker(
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

// ---------------------------------------------------------------------------
// Slice P4-S0-ENFORCE: operator bans bind where the packets leave
// ---------------------------------------------------------------------------

/// Loopback echo that records each request's start-line and answers `200 ok`.
pub(super) async fn spawn_ban_echo() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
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

pub(super) fn ban_get(url: String) -> HttpProbeRequest {
    HttpProbeRequest {
        method: "GET".into(),
        url,
        ..Default::default()
    }
}

pub(super) fn ban_rule(id: &str, path: &str) -> holmes_kernel::DenyRule {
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

pub(super) fn open_ban_case(dir: &std::path::Path, case_id: &str, port: u16) -> CaseStore {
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

// ---------------------------------------------------------------------------
// P4-ENDPOINT-LEDGER / P4-HTTP-BATCH: on-wire observations, batches, script receipts
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct LedgerTargetState {
    pub(super) seen: std::sync::Mutex<Vec<String>>,
    pub(super) in_flight: std::sync::atomic::AtomicUsize,
    pub(super) max_in_flight: std::sync::atomic::AtomicUsize,
}

/// Loopback target: a WAF block page on `/waf`, a slow reply on `/slow`, JSON elsewhere.
/// Tracks how many requests were in flight at once so batch concurrency is observable.
pub(super) async fn spawn_ledger_target() -> (u16, Arc<LedgerTargetState>) {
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

pub(super) fn open_ledger_case(dir: &std::path::Path, case_id: &str, port: u16) -> CaseStore {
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

pub(super) fn role_request(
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

// ---------------------------------------------------------------------------
// #90: native web vulnerability-intel retrieval
// ---------------------------------------------------------------------------

/// One canned answer of the loopback stand-in that plays the public intel sources.
pub(super) struct StandinRoute {
    pub(super) path: &'static str,
    pub(super) status: u16,
    pub(super) content_type: &'static str,
    pub(super) body: &'static str,
    pub(super) location: Option<&'static str>,
}

/// Everything the stand-in was asked: `(request line, Host header, body)` and the full heads.
#[derive(Clone, Default)]
pub(super) struct StandinLog {
    pub(super) requests: Arc<std::sync::Mutex<Vec<(String, String, String)>>>,
    pub(super) heads: Arc<std::sync::Mutex<Vec<String>>>,
}

impl StandinLog {
    pub(super) fn len(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    pub(super) fn request_lines(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|(line, _, _)| line.clone())
            .collect()
    }

    pub(super) fn clear(&self) {
        self.requests.lock().unwrap().clear();
        self.heads.lock().unwrap().clear();
    }
}

pub(super) async fn spawn_intel_standin(routes: Vec<StandinRoute>) -> (u16, StandinLog) {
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
pub(super) async fn spawn_counting_proxy() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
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

pub(super) fn intel_policy() -> BoundaryPolicy {
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.web_intel.enabled = true;
    policy
}

pub(super) fn intel_fetch(url: &str, focus: Option<&str>) -> WebFetchRequest {
    WebFetchRequest {
        url: url.into(),
        focus_topic: focus.map(str::to_string),
        intent_id: Some("intent-90".into()),
    }
}

pub(super) async fn expect_denied(broker: &RuntimeBroker, req: WebFetchRequest) -> String {
    match broker.web_fetch(ActorRole::Worker, "worker-1", req).await {
        Err(RuntimeError::Denied(reason)) => reason,
        Err(other) => panic!("expected Denied, got {other:?}"),
        Ok(res) => panic!("expected Denied, got {res:?}"),
    }
}

pub(super) fn gate_echo() -> ShellExecRequest {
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

pub(super) fn mutating_post(origin: &str, query: &str) -> HttpProbeRequest {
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
        suppress_ambient_headers: std::collections::BTreeSet::new(),
    }
}

pub(super) fn set_policy(
    broker: &RuntimeBroker,
    edit: impl FnOnce(&mut BoundaryPolicy),
    reason: &str,
) {
    let state = broker.store().read_arc().unwrap();
    let mut policy = state.policy.clone();
    edit(&mut policy);
    broker
        .store()
        .update_policy(state.revision, policy, reason)
        .unwrap();
}

pub(super) fn rev_after_retry_expected(r: u64) -> u64 {
    r
}
