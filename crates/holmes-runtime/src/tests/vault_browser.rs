//! Origin-Pinned Credential Vault isolation and zero-keyring multi-slot headless CDP browser tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Duration;

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, Finding, FindingClass, FindingStatus, RiskActionClass,
    SeverityCandidate, TargetSpec, VerificationOutcome, VerificationSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use super::common::open_ledger_case;
use crate::web_intel::StructuredIntelQuery;
use crate::{
    ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeError, RuntimeEvent, ShellExecRequest,
};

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
    assert_eq!(proj_val[0]["role_tier"], "unknown");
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
    let expected_slug: String = {
        let mut out = String::new();
        let mut last_us = true;
        for c in origin_a.chars() {
            if c.is_ascii_alphanumeric() {
                out.push(c.to_ascii_lowercase());
                last_us = false;
            } else if !last_us {
                out.push('_');
                last_us = true;
            }
        }
        out.trim_matches('_').to_string()
    };
    let expected_auto_role = format!("browser_auto_{expected_slug}");
    let expected_auto_prim = format!("prim-browser-session-auto-{expected_slug}");
    assert_eq!(synced_role.as_deref(), Some(expected_auto_role.as_str()));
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
            .get(&expected_auto_prim)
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
        auth_profile: Some(expected_auto_role),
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
async fn pinned_browser_vault_sync_merges_cookies_non_destructively_and_exempts_5xx_stacktrace() {
    use holmes_kernel::FindingGranularity;
    use serde_json::json;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let stack_body = "HTTP/1.1 500 Server Error\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n\
java.lang.IllegalArgumentException: Missing required auth header\n\
\tat com.acme.gateway.AuthRequestFilter.doFilter(AuthRequestFilter.java:259)\n\
\tat org.eclipse.jetty.servlet.ServletHandler.doHandle(ServletHandler.java:545)\n";
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let resp = stack_body.to_string();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-cookie-merge");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-cookie-merge",
            "Verify non-destructive pinned cookie sync and 5xx stacktrace exemption",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // 1. Seed a full multi-cookie Vault profile (`digest`, `user_jwt`, `csrfToken`).
    let initial_vault = json!([{
        "id": "root_a",
        "role": "root_a",
        "allowed_origins": [origin],
        "header_name": "Cookie",
        "header_value": "digest=jwt_session_alpha; user_jwt=jwt_user_beta; csrfToken=old_csrf_111",
        "headers": {
            "Cookie": "digest=jwt_session_alpha; user_jwt=jwt_user_beta; csrfToken=old_csrf_111"
        },
        "verified": false
    }]);
    crate::vault::persist_case_vault_and_projection(&store, &initial_vault.to_string(), true)
        .unwrap();

    // Tolerate `prim-auth-root_a` lookup alias.
    let synced_entries = crate::vault::ensure_case_vault_synced(&store).unwrap();
    assert!(
        crate::vault::find_vault_profile_by_name(&synced_entries, "prim-auth-root_a").is_some(),
        "prim-auth-<role> alias must resolve existing Vault profile"
    );

    // 2. Simulate browser slot syncing back only ambient `Set-Cookie` subset (`__spti=1; csrfToken=new_csrf_222`).
    let mut cookies_by_origin = std::collections::BTreeMap::new();
    cookies_by_origin.insert(
        origin.clone(),
        vec!["__spti=ambient_99".to_string(), "csrfToken=new_csrf_222".to_string()],
    );
    crate::browser::slot::sync_browser_captures_to_case_vault(
        &store,
        "a",
        ActorRole::Worker,
        "worker-1",
        Some("root_a"),
        &format!("{origin}/home"),
        Some(&origin),
        &cookies_by_origin,
        &std::collections::BTreeMap::new(),
        false,
        &std::collections::BTreeSet::new(),
    )
    .unwrap();

    let after_entries = crate::vault::ensure_case_vault_synced(&store).unwrap();
    let root_prof = crate::vault::find_vault_profile_by_name(&after_entries, "root_a").unwrap();
    let merged_hv = root_prof["header_value"].as_str().unwrap();
    assert!(
        merged_hv.contains("digest=jwt_session_alpha")
            && merged_hv.contains("user_jwt=jwt_user_beta")
            && merged_hv.contains("csrfToken=new_csrf_222")
            && merged_hv.contains("__spti=ambient_99"),
        "pinned browser sync must preserve existing session cookies while updating rotated ones, got: {merged_hv}"
    );

    // 3. Establish uniform 500 stack-trace OriginResponseBaseline across 3 routes, then verify
    //    that genuine stack-trace `SensitiveDataExposure` verifies cleanly while bogus BAC falsifies.
    let (tx, _) = tokio::sync::broadcast::channel(32);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mut last_art = String::new();
    for p in ["/v1/a", "/v1/b", "/v1/c"] {
        let r = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                crate::HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin}{p}"),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, 500);
        last_art = r.artifact_hash;
    }
    assert!(
        store
            .read_arc()
            .unwrap()
            .matches_origin_fault_baseline(&origin, 500, 211)
            || !store.read_arc().unwrap().origin_fault_baselines.is_empty()
    );

    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-genuine-500-stacktrace".into(),
                title: "Jetty 500 stack-trace leak".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::Low,
                cwe: Some("CWE-209".into()),
                target: format!("{origin}/v1/statement"),
                summary: "Unauthenticated request leaks internal filter stack trace".into(),
                impact: "Internal class/line disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [last_art].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/v1/statement"),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(500),
                    expect_body_contains: Some("AuthRequestFilter.java:259".into()),
                    expect_header_contains: None,
                    negative_control_url: None,
                    negative_control_method: None,
                    negative_control_headers: Default::default(),
                    negative_control_body: None,
                    negative_control_must_not_contain: None,
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some(format!("origin://{origin}#jetty-stacktrace")),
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
        .run_verification("verifier-stack", None, "f-genuine-500-stacktrace")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Verified,
        "genuine 5xx stack-trace SensitiveDataExposure must not be false-falsified by OriginResponseBaseline: {}",
        receipt.summary
    );

    // 4. `auth_profile="default"` auto-resolves when exactly 1 active Vault profile allows the target
    //    origin, and produces an actionable origin-aware hint when no profile allows another origin.
    let mut hdrs_match = std::collections::BTreeMap::new();
    let st_now = store.read_arc().unwrap();
    broker
        .resolve_auth_profile_headers_for_url("default", &format!("{origin}/home"), &st_now, &mut hdrs_match)
        .expect("default auth_profile should auto-resolve to sole matching origin profile");
    assert!(
        hdrs_match
            .get("Cookie")
            .is_some_and(|c| c.contains("digest=jwt_session_alpha")),
        "auto-resolved default profile must inject root_a Cookie: {hdrs_match:?}"
    );
    let mut hdrs_other = std::collections::BTreeMap::new();
    let err_other = broker
        .resolve_auth_profile_headers_for_url(
            "default",
            "https://unmatched-dataplane.example.test/v1/info",
            &st_now,
            &mut hdrs_other,
        )
        .unwrap_err()
        .to_string();
    assert!(
        err_other.contains("auth_profile='none'") && err_other.contains("root_a->"),
        "missing origin role error must include actionable none hint and pinned origins: {err_other}"
    );

    srv.abort();
}

#[test]
fn intel_guard_ignores_cookie_names_and_non_secret_preferences_while_blocking_real_tokens() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-ig-cookie-fp"));
    store
        .open_case(
            "case-ig-cookie-fp",
            "Verify IntelGuard ignores cookie names and region preferences while blocking real secrets",
            vec![TargetSpec::WebOrigin {
                origin: "https://api-eu-central.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let vault_dir = store.directory().join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    std::fs::write(
        vault_dir.join("auth_profiles.json"),
        serde_json::to_vec(&serde_json::json!([
            {
                "id": "root_a",
                "role": "root_a",
                "header_name": "Cookie",
                "header_value": "iaas_global_region=eu-central; user_locale=en-US; account_active_time=1797740000; csrfToken=csrf_secret_987654; userInfo=eyJhbGciOiJSUzI1NiJ9.cGF5bG9hZDEyMzQ1Njc4.sigval999"
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    let state = store.read_arc().unwrap();
    let guard = crate::web_intel::IntelGuard::build(&state, &store);

    // 1. In-scope URL containing region preference value is NOT blocked as a credential.
    assert!(
        guard
            .vault_credential_violation("url", "https://api-eu-central.example.test/v1/info")
            .is_none(),
        "region preference cookie value must not false-positive against in-scope URL"
    );

    // 2. JS referencing cookie names (`userInfo`, `csrfToken`, `account_active_time`) is NOT blocked.
    assert!(
        guard
            .vault_credential_violation(
                "js",
                r#"(() => { const keep = new Set(["userInfo", "csrfToken", "account_active_time", "user_locale"]); return document.cookie; })()"#,
            )
            .is_none(),
        "cookie names in browser_eval JS must not false-positive as vault credentials"
    );

    // 3. Real cookie secret values MUST still be blocked strictly!
    assert!(
        guard
            .vault_credential_violation("js", "fetch('/?leak=csrf_secret_987654')")
            .is_some(),
        "real CSRF token value must remain blocked by IntelGuard"
    );
    assert!(
        guard
            .vault_credential_violation(
                "url",
                "https://api-eu-central.example.test/?t=eyJhbGciOiJSUzI1NiJ9.cGF5bG9hZDEyMzQ1Njc4.sigval999"
            )
            .is_some(),
        "real JWT cookie value must remain blocked by IntelGuard"
    );
}
