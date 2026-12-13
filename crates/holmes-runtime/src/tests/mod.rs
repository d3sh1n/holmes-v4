//! `holmes-runtime` unit and loopback integration test suite.

mod common;
mod http_and_proxy;
mod sandbox_operators;
mod v4_2_2_zero_trust_and_stage1;
mod vault_browser;
mod verifier_gates;
mod wave2_runtime_capabilities;
mod wire_telemetry;

use std::time::Duration;

use holmes_kernel::{ActorRole, TargetSpec};

use common::{
    StandinRoute, intel_fetch, intel_policy, setup_broker, spawn_counting_proxy,
    spawn_intel_standin,
};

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
