use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use super::common::{intel_finding, intel_record, open_default_case, open_intel_case};
use crate::events::Event;
use crate::model::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, BoundaryPolicy, ExecutionRecord,
    ExecutionStatus, Finding, FindingClass, FindingCurationPatch, FindingGranularity,
    FindingInstance, FindingStatus, InstanceVerificationStatus, RiskActionClass, RiskTier,
    SandboxMode, SeverityCandidate, TargetSpec, VerificationSpec, WebIntelPolicy, WebIntelUsage,
};
use crate::program::AssetProgramStore;
use crate::projection::EventQuery;
use crate::store::CaseStore;
use crate::{Error, unix_millis};

#[test]
fn multi_domain_targets_and_boundary_policy_evaluation() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));
    let state = store.read_arc().unwrap();

    assert_eq!(state.targets.len(), 4);
    assert!(state.is_network_in_scope("app.example.test", Some(8443)));
    assert!(!state.is_network_in_scope("app.example.test", Some(443)));
    assert!(state.is_network_in_scope("10.20.5.9", Some(8080)));
    assert!(!state.is_network_in_scope("10.21.0.1", Some(8080)));
    assert!(!state.is_network_in_scope("evil.external.test", Some(443)));

    // Risk policy defaults & wildcard pattern approval.
    let mut policy = state.policy.clone();
    assert_eq!(
        policy.evaluate_risk(RiskActionClass::LocalAnalysis, None),
        RiskTier::Auto
    );
    assert_eq!(
        policy.evaluate_risk(RiskActionClass::NetworkRead, None),
        RiskTier::Auto
    );
    assert_eq!(
        policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://app.example.test:8443/api/refund")
        ),
        RiskTier::Approve
    );
    assert_eq!(
        policy.evaluate_risk(RiskActionClass::OutOfScopeEgress, None),
        RiskTier::Deny
    );
    policy
        .approved_patterns
        .insert("POST https://app.example.test:8443/api/*".into());
    assert_eq!(
        policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://app.example.test:8443/api/refund")
        ),
        RiskTier::Auto
    );
    assert_eq!(
        policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("DELETE https://app.example.test:8443/admin/users")
        ),
        RiskTier::Approve
    );

    // Invalid targets rejected fail-closed.
    assert!(
        TargetSpec::WebOrigin {
            origin: "https://user:pass@app.test".into(),
            notes: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        TargetSpec::Cidr {
            cidr: "10.0.0.1/33".into(),
            notes: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        BoundaryPolicy {
            sandbox: SandboxMode::Docker {
                image: "   ".into(),
                network_enabled: false,
            },
            ..BoundaryPolicy::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn risk_gate_enforces_operator_only_approval_and_pattern_grant() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));

    let req = ApprovalRequest {
        id: "appr-1".into(),
        execution_id: "exec-1".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("https://app.example.test:8443".into()),
        pattern_key: String::new(),
        summary: "POST /api/refund with concurrent replay".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    let state = store.request_approval(req).unwrap();
    assert_eq!(state.pending_approvals_count(), 1);

    // Lead or Worker CANNOT self-approve a risk gate.
    for role in [ActorRole::Lead, ActorRole::Worker, ActorRole::Strategist] {
        let err = store
            .append_event(
                state.revision,
                role,
                "agent-1",
                Event::ApprovalResolved {
                    request_id: "appr-1".into(),
                    decision: ApprovalDecision::ApprovedOnce,
                    operator_note: None,
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::Denied(_)),
            "expected Denied for {role:?}"
        );
    }

    // Operator grants a pattern -> automatically activates in BoundaryPolicy.
    let state = store
        .resolve_approval(
            state.revision,
            "appr-1",
            ApprovalDecision::ApprovedPattern {
                pattern: "POST https://app.example.test:8443/api/refund*".into(),
            },
            Some("approved against test order only".into()),
        )
        .unwrap();
    assert_eq!(state.pending_approvals_count(), 0);
    assert_eq!(
        state.policy.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://app.example.test:8443/api/refund?id=42")
        ),
        RiskTier::Auto
    );

    // Resolving a second time is rejected.
    assert!(
        store
            .resolve_approval(
                state.revision,
                "appr-1",
                ApprovalDecision::ApprovedOnce,
                None
            )
            .is_err()
    );
}

#[test]
fn runtime_expire_approval_stays_fail_closed_and_direct_cache_append_stays_consistent() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case-exp"));
    let req = ApprovalRequest {
        id: "appr-timeout-1".into(),
        execution_id: "exec-t1".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("https://app.example.test:8443".into()),
        pattern_key: String::new(),
        summary: "POST /api/transfer".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    let st = store.request_approval(req).unwrap();
    assert_eq!(st.pending_approvals_count(), 1);

    // Runtime MUST NOT be allowed to approve!
    assert!(
        store
            .append_latest(
                ActorRole::Runtime,
                "approval-hub",
                Event::ApprovalResolved {
                    request_id: "appr-timeout-1".into(),
                    decision: ApprovalDecision::ApprovedOnce,
                    operator_note: None,
                },
            )
            .is_err()
    );

    // Runtime fail-closed auto-denial cleanly clears zombie pending count.
    let expired = store
        .expire_approval("appr-timeout-1", "approval request timed out")
        .unwrap();
    assert_eq!(expired.pending_approvals_count(), 0);

    // Direct post-append cache update keeps event queries and full replay 100% consistent.
    let page = store.query_events(&EventQuery::default()).unwrap();
    assert_eq!(page.total_matching, expired.revision as usize);
}

#[test]
fn organization_wildcard_exclusions_osint_hosts_and_auto_promotion_guard() {
    use crate::{AssetConfidence, AssetPromotionStatus, DiscoveredAsset};

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-src-kernel"));
    let policy = BoundaryPolicy::default();
    assert!(!policy.auto_promote_high_confidence_assets);
    assert!(policy.is_osint_host("crt.sh"));
    assert!(policy.is_osint_host("dns.google"));
    assert!(!policy.is_osint_host("evil.attacker.invalid"));

    let st = store
        .open_case(
            "case-src-kernel",
            "SRC wildcard & org policy test",
            vec![
                TargetSpec::Organization {
                    id: "demo-src".into(),
                    name: "示例科技有限公司".into(),
                    aliases: vec!["DemoCloud".into()],
                    icp_or_asn: Some("AS65001".into()),
                    notes: None,
                },
                TargetSpec::DomainWildcard {
                    pattern: "*.demo.test".into(),
                    exclude_hosts: vec!["pay.demo.test".into(), "*.thirdparty.demo.test".into()],
                    notes: None,
                },
            ],
            policy,
        )
        .unwrap();

    // Wildcard matches apex and normal subdomains, but strictly rejects exclusions.
    assert!(st.is_network_in_scope("demo.test", Some(443)));
    assert!(st.is_network_in_scope("api.demo.test", Some(443)));
    assert!(!st.is_network_in_scope("pay.demo.test", Some(443)));
    assert!(!st.is_network_in_scope("cdn.thirdparty.demo.test", Some(443)));
    assert!(!st.is_network_in_scope("otherdemo.test", Some(443)));

    // Local filesystem targets MUST NEVER auto-promote via OSINT even with High confidence.
    let after_local = store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-1",
            DiscoveredAsset {
                id: "asset-local-1".into(),
                source_target_key: "org:demo-src".into(),
                target: TargetSpec::RepoPath {
                    id: "leaked".into(),
                    path: "/etc".into(),
                    commit: None,
                    bound_web_origin: None,
                },
                confidence: AssetConfidence::High,
                attribution_evidence: "Should never auto-mount local paths".into(),
                source: "osint".into(),
                artifact_hashes: BTreeSet::new(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-1".into(),
                discovered_at_revision: 0,
                decision_reason: None,
            },
        )
        .unwrap();
    assert_eq!(
        after_local.discovered_assets["asset-local-1"].status,
        AssetPromotionStatus::Pending
    );
    assert!(!after_local.targets.contains_key("repo:leaked"));
}

#[test]
fn target_auto_normalization_and_default_web_port_sibling_scope() {
    // 1. Misclassified Organization targets auto-normalize to DomainWildcard / WebOrigin / Cidr / HostPort.
    let wc = TargetSpec::Organization {
        id: "org-1".into(),
        name: "*.ExampleCorp.test".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: Some("wildcard typed in default org field".into()),
    }
    .normalize_user_input();
    assert!(matches!(
        &wc,
        TargetSpec::DomainWildcard { pattern, .. } if pattern == "*.examplecorp.test"
    ));
    assert!(wc.matches_network("www.examplecorp.test", Some(443)));

    let url_org = TargetSpec::Organization {
        id: "org-2".into(),
        name: "https://posuat.examplecorp.test/portal/login?redirect=/".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: None,
    }
    .normalize_user_input();
    assert!(matches!(
        &url_org,
        TargetSpec::WebOrigin { origin, .. } if origin == "https://posuat.examplecorp.test"
    ));
    // Default HTTPS WebOrigin permits both :443 and :80 sibling connectivity probes on the exact host,
    // while blocking arbitrary non-standard ports like :8443.
    assert!(url_org.matches_network("posuat.examplecorp.test", Some(443)));
    assert!(url_org.matches_network("posuat.examplecorp.test", Some(80)));
    assert!(!url_org.matches_network("posuat.examplecorp.test", Some(8443)));

    // Explicit custom port WebOrigin stays strictly locked to that port.
    let custom_port_origin = TargetSpec::WebOrigin {
        origin: "https://posuat.examplecorp.test:8443".into(),
        notes: None,
    };
    assert!(custom_port_origin.matches_network("posuat.examplecorp.test", Some(8443)));
    assert!(!custom_port_origin.matches_network("posuat.examplecorp.test", Some(443)));
    assert!(!custom_port_origin.matches_network("posuat.examplecorp.test", Some(80)));

    // Legacy Organization entry on disk whose name is `*.domain` still matches network scope,
    // whereas real company names remain OSINT-only (`false`).
    let legacy_org_wc = TargetSpec::Organization {
        id: "legacy".into(),
        name: "*.legacycorp.test".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: None,
    };
    assert!(legacy_org_wc.matches_network("shop.legacycorp.test", Some(443)));
    let real_org = TargetSpec::Organization {
        id: "acme".into(),
        name: "Acme Holdings Ltd.".into(),
        aliases: Vec::new(),
        icp_or_asn: None,
        notes: None,
    };
    assert!(!real_org.matches_network("acme.com", Some(443)));
}

// ---------------------------------------------------------------------------
// Slice P4-S0-ENFORCE: operator deny rules
// ---------------------------------------------------------------------------

#[test]
fn deny_rules_match_validate_and_stay_compatible_with_old_ledgers() {
    use crate::model::{DenyRule, normalize_deny_rule, path_pattern_matches};

    // Ledgers written before the field existed replay unchanged: absent on disk => empty.
    let default = BoundaryPolicy::default();
    assert!(default.deny_rules.is_empty());
    let as_json = serde_json::to_value(&default).unwrap();
    assert!(
        as_json.get("deny_rules").is_none(),
        "empty rules are not written, so new ledgers keep the old shape"
    );
    let replayed: BoundaryPolicy = serde_json::from_value(as_json).unwrap();
    assert!(replayed.deny_rules.is_empty());
    // A rule stored before `source` / `active` existed defaults to active.
    let legacy_rule: DenyRule = serde_json::from_value(serde_json::json!({
        "id": "ban-legacy",
        "label": "/legacy",
        "path_pattern": "/legacy",
        "reason": "r",
        "created_at_ms": 1
    }))
    .unwrap();
    assert!(legacy_rule.active);
    assert_eq!(legacy_rule.source, "");

    // Segment-aware matching: a rule never bleeds into a longer sibling.
    assert!(path_pattern_matches("/sso/sendsms", "/sso/sendsms"));
    assert!(path_pattern_matches("/sso/sendsms", "/sso/sendsms/"));
    assert!(path_pattern_matches("/sso/sendsms", "/sso/sendsms/repeat"));
    assert!(!path_pattern_matches("/sso/sendsms", "/sso/sendsmsv2"));
    assert!(path_pattern_matches("/admin*", "/admin/users"));
    assert!(path_pattern_matches("/*", "/anything"));
    assert!(!path_pattern_matches("", "/anything"));

    let rule = |host: Option<&str>, path: &str| DenyRule {
        id: format!("ban-{}", path.trim_start_matches('/').replace('/', "-")),
        label: path.into(),
        host: host.map(ToOwned::to_owned),
        path_pattern: path.into(),
        reason: "operator ban".into(),
        source: "chat".into(),
        created_at_ms: 1,
        active: true,
    };
    let mut policy = BoundaryPolicy {
        deny_rules: vec![
            rule(None, "/sso/sendSms"),
            rule(Some("admin.example.com"), "/console"),
            DenyRule {
                id: "ban-blocked-host".into(),
                ..rule(Some("blocked.example.com"), "/*")
            },
        ],
        ..BoundaryPolicy::default()
    };
    policy.validate().unwrap();
    // Matching normalizes case, trailing slashes and bracketed hosts.
    assert_eq!(
        policy.denied_by("127.0.0.1", "/SSO/SendSms/").unwrap().id,
        "ban-sso-sendSms"
    );
    assert_eq!(
        policy
            .denied_by("admin.example.com.", "/console/deep")
            .unwrap()
            .id,
        "ban-console"
    );
    assert!(
        policy.denied_by("other.example.com", "/console").is_none(),
        "a host-scoped rule stays on its host"
    );
    assert!(
        policy.denied_by("127.0.0.1", "/sso/sendSmsV2").is_none(),
        "a longer sibling path is allowed"
    );
    // Host-wide rules are the only ones a CONNECT tunnel can see.
    assert!(policy.denies_host("blocked.example.com").is_some());
    assert!(policy.denies_host("127.0.0.1").is_none());
    // Free-form command text: any-host rules only.
    assert_eq!(
        policy
            .deny_rule_mentioned_in("curl https://x.test/SSO/SENDSMS")
            .unwrap()
            .id,
        "ban-sso-sendSms"
    );
    assert!(
        policy
            .deny_rule_mentioned_in("curl https://x.test/console")
            .is_none()
    );
    // A lifted rule stops matching.
    policy.deny_rules[0].active = false;
    policy.validate().unwrap();
    assert!(policy.denied_by("127.0.0.1", "/sso/sendSms").is_none());
    assert!(policy.deny_rule_mentioned_in("curl /sso/sendSms").is_none());

    // Rules are normalized before they are stored ...
    let normalized = normalize_deny_rule(rule(Some("Admin.EXAMPLE.com."), "/Console/"));
    assert_eq!(normalized.host.as_deref(), Some("admin.example.com"));
    assert_eq!(normalized.path_pattern, "/console");
    // ... and malformed rules are rejected.
    for bad in ["sso/sendSms", "/a**b", "/a?x=1", "/a b"] {
        let p = BoundaryPolicy {
            deny_rules: vec![rule(None, bad)],
            ..BoundaryPolicy::default()
        };
        assert!(p.validate().is_err(), "{bad} must be rejected");
    }
    let dup = BoundaryPolicy {
        deny_rules: vec![
            DenyRule {
                id: "ban-x".into(),
                ..rule(None, "/a")
            },
            DenyRule {
                id: "ban-x".into(),
                ..rule(None, "/b")
            },
        ],
        ..BoundaryPolicy::default()
    };
    assert!(dup.validate().is_err(), "rule ids must be unique");
}

#[test]
fn deny_rule_lifecycle_never_resurrects_a_lifted_ban_from_old_chat() {
    use crate::model::DenyRule;
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case-deny-lifecycle"));
    let chat_rule = |ts: u64| DenyRule {
        id: "ban-sms".into(),
        label: "/sso/sendSms".into(),
        host: None,
        path_pattern: "/SSO/SendSms/".into(),
        reason: "Operator: stop".into(),
        source: "chat".into(),
        created_at_ms: ts,
        active: true,
    };

    // A ban message at t=100 registers the rule, normalized.
    let rev = store.read_arc().unwrap().revision;
    let st = store
        .add_deny_rule_from_chat(rev, chat_rule(100))
        .unwrap()
        .expect("first ban message registers a rule");
    let rule = &st.policy.deny_rules[0];
    assert_eq!(rule.path_pattern, "/sso/sendsms");
    assert!(rule.active);
    assert!(
        st.policy
            .denied_by("10.0.0.1", "/sso/sendSms/repeat")
            .is_some(),
        "every actor and every host"
    );
    // Only an operator may change the policy.
    let rev = st.revision;
    let operator_only = store
        .append_event(
            rev,
            ActorRole::Lead,
            "lead-1",
            Event::PolicyUpdated {
                policy: BoundaryPolicy::default(),
                reason: "model tries to clear its bans".into(),
            },
        )
        .map(|_| ());
    assert!(matches!(operator_only, Err(Error::Denied(_))));

    // The operator lifts it; the rule stays as inactive history.
    let rev = store.read_arc().unwrap().revision;
    let st = store.lift_deny_rule(rev, "ban-sms").unwrap();
    assert_eq!(st.policy.deny_rules.len(), 1);
    assert!(!st.policy.deny_rules[0].active);
    assert!(st.policy.denied_by("10.0.0.1", "/sso/sendSms").is_none());

    // Re-scanning the OLD message must not bring the ban back ...
    let rev = st.revision;
    assert!(
        store
            .add_deny_rule_from_chat(rev, chat_rule(100))
            .unwrap()
            .is_none()
    );
    assert!(!store.read_arc().unwrap().policy.deny_rules[0].active);
    // ... but a NEW ban message re-activates it in place.
    let st = store
        .add_deny_rule_from_chat(rev, chat_rule(200))
        .unwrap()
        .expect("a fresh ban message re-activates the rule");
    let rule = &st.policy.deny_rules[0];
    assert_eq!(st.policy.deny_rules.len(), 1);
    assert!(rule.active);
    assert_eq!(rule.created_at_ms, 200);

    // An explicit operator ban (console/API) re-activates it as well and is stamped `api`.
    let rev = st.revision;
    let st = store.lift_deny_rule(rev, "ban-sms").unwrap();
    let st = store
        .add_deny_rule(
            st.revision,
            DenyRule {
                source: "api".into(),
                ..chat_rule(300)
            },
        )
        .unwrap();
    let rule = &st.policy.deny_rules[0];
    assert!(rule.active);
    assert_eq!(rule.source, "api");

    // Lifting is idempotent-safe: unknown ids and double lifts are errors, not silent no-ops.
    let rev = st.revision;
    let st = store.lift_deny_rule(rev, "ban-sms").unwrap();
    assert!(store.lift_deny_rule(st.revision, "ban-sms").is_err());
    assert!(store.lift_deny_rule(st.revision, "nope").is_err());
}

#[test]
fn issue_90_web_intel_policy_fold_provenance_and_risk_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_intel_case(&temp.path().join("case"));

    // 1. Defaults are the closed position; malformed domain lists are rejected; a ledger
    //    written before the field existed deserializes to the same closed defaults.
    {
        let state = store.read_arc().unwrap();
        assert!(!state.policy.web_intel.enabled);
        assert!(!state.policy.web_intel.allow_local_exec_after_intel);
        assert!(!state.policy.web_intel.allow_auto_write_after_intel);
        assert!(!state.has_ingested_external_intel);
        assert_eq!((state.web_searches_used, state.web_fetches_used), (0, 0));
        assert!(
            state
                .policy
                .web_intel
                .fetch_host_allowed("github.com", false)
        );
        assert!(
            !state
                .policy
                .web_intel
                .fetch_host_allowed("webhook.site", false)
        );
    }
    // Citations: a domain entry covers its subdomains; the fetch allowlist stays exact.
    let citing = WebIntelPolicy {
        allowed_domains: vec!["github.com".into()],
        excluded_domains: vec!["reddit.com".into()],
        fetch_allowed_hosts: vec!["github.com".into()],
        ..Default::default()
    };
    for (host, allowed) in [
        ("github.com", true),
        ("gist.github.com", true),
        ("raw.githubusercontent.com", false),
        ("reddit.com", false),
        ("www.reddit.com", false),
    ] {
        assert_eq!(citing.citation_domain_allowed(host), allowed, "{host}");
    }
    // A block is a domain boundary, not a string suffix.
    let blocking = WebIntelPolicy {
        excluded_domains: vec!["reddit.com".into()],
        ..Default::default()
    };
    assert!(blocking.citation_domain_allowed("notreddit.com"));
    assert!(!blocking.citation_domain_allowed("old.reddit.com"));
    assert!(citing.fetch_host_allowed("github.com", false));
    assert!(!citing.fetch_host_allowed("gist.github.com", false));
    assert!(!citing.fetch_host_allowed("github.com", true));
    assert!(WebIntelPolicy::valid_domain_entry("nvd.nist.gov"));
    for bad in [
        "*.x.ai",
        "https://nvd.nist.gov",
        "nvd.nist.gov/x",
        "localhost",
    ] {
        assert!(!WebIntelPolicy::valid_domain_entry(bad), "{bad}");
    }
    assert!(
        WebIntelPolicy {
            allowed_domains: vec!["not a domain".into()],
            ..WebIntelPolicy::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        WebIntelPolicy {
            fetch_allowed_hosts: (0..101).map(|i| format!("h{i}.test")).collect(),
            ..WebIntelPolicy::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        WebIntelPolicy {
            max_searches_per_case: 0,
            ..WebIntelPolicy::default()
        }
        .validate()
        .is_err()
    );
    // A ledger written before the field existed (no `web_intel` key) keeps the closed defaults.
    let mut legacy_json =
        serde_json::to_value(BoundaryPolicy::authorized_assessment_default()).unwrap();
    legacy_json.as_object_mut().unwrap().remove("web_intel");
    let legacy: BoundaryPolicy = serde_json::from_value(legacy_json).unwrap();
    assert!(!legacy.web_intel.enabled);
    assert_eq!(legacy.web_intel.max_searches_per_case, 32);

    let intel_art = store
        .store_artifact(
            ActorRole::Runtime,
            "web_search",
            crate::WEB_INTEL_SEARCH_MEDIA_TYPE,
            "web_search CVE-2021-41773",
            br#"{"citations":["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"]}"#,
        )
        .unwrap();
    let fetch_art = store
        .store_artifact(
            ActorRole::Runtime,
            "web_fetch",
            crate::WEB_INTEL_FETCH_MEDIA_TYPE,
            "web_fetch https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            b"# CVE-2021-41773",
        )
        .unwrap();
    let probe_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            format!(
                "{}https://app.example.test",
                crate::WEB_SURFACE_PROBE_LABEL_PREFIX
            ),
            b"{\"soft_404\":true}",
        )
        .unwrap();
    let oob_art = store
        .store_artifact(
            ActorRole::Runtime,
            crate::OOB_LISTENER_ACTOR_ID,
            "application/json",
            "OOB hit abc123",
            b"{\"oob\":\"dns\"}",
        )
        .unwrap();
    let note_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/octet-stream",
            "workspace:notes/advisory.md",
            b"pasted advisory text",
        )
        .unwrap();
    let mcp_art = store
        .store_artifact(
            ActorRole::Runtime,
            "mcp-bridge",
            "application/json",
            "mcp:fetch:web",
            b"{\"mcp\":true}",
        )
        .unwrap();
    let shell_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.shell+json",
            "shell_exec",
            b"{\"exit_code\":0}",
        )
        .unwrap();
    let script_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/plain",
            "script",
            b"n/a",
        )
        .unwrap();
    let mk = |hashes: &[&crate::ArtifactMeta], id: &str| {
        let owned: Vec<String> = hashes.iter().map(|a| a.hash.clone()).collect();
        (id.to_string(), intel_finding(id, &owned, &script_art.hash))
    };

    // 2. Before any intel is ingested the provenance guard is inert.
    let (_, finding) = mk(&[&note_art], "f-pre-intel");
    store
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap();
    // ...but citing an intel artifact switches it on immediately.
    let (id, finding) = mk(&[&intel_art], "f-intel-without-ingestion");
    assert!(
        store
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .is_err(),
        "{id}: an intel artifact alone is never evidence"
    );

    // 3. A successful `web_search` folds the budget counter, the ingestion flag and citations.
    store
        .record_execution(intel_record(
            "exec-s1",
            ActorRole::Worker,
            crate::WEB_SEARCH_TOOL,
            Some("api.x.ai"),
            ExecutionStatus::Succeeded,
            &[&intel_art],
            Some(WebIntelUsage {
                prompt_tokens: 120,
                completion_tokens: 40,
                search_calls: 1,
                derived_allowed_urls: vec![
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-41773".into(),
                ],
            }),
        ))
        .unwrap();
    // Denied / failed intel calls never count and never flip the flag off again.
    store
        .record_execution(intel_record(
            "exec-s2",
            ActorRole::Worker,
            crate::WEB_SEARCH_TOOL,
            None,
            ExecutionStatus::Denied,
            &[],
            None,
        ))
        .unwrap();
    {
        let state = store.read_arc().unwrap();
        assert_eq!(state.web_searches_used, 1);
        assert!(state.has_ingested_external_intel);
        assert!(
            state
                .allowed_intel_fetch_urls
                .contains("https://nvd.nist.gov/vuln/detail/CVE-2021-41773")
        );
        assert!(
            !state.is_derived_intel_url("https://nvd.nist.gov/vuln/detail/CVE-2021-41773"),
            "a citation is not a redirect-derived URL"
        );
    }

    // 4. Provenance guard in force: intel, MCP output, workspace notes and target-less shell
    //    output are rejected on their own; every legitimate target-measured source passes.
    for (label, art) in [
        ("intel", &intel_art),
        ("workspace note", &note_art),
        ("mcp output", &mcp_art),
        ("target-less shell output", &shell_art),
    ] {
        let slug = label.replace(' ', "-");
        let (id, finding) = mk(&[art], &format!("f-bad-{slug}"));
        assert!(
            store
                .propose_finding(ActorRole::Worker, "worker-1", finding)
                .is_err(),
            "{id} must be rejected: {label} is not target-measured evidence"
        );
    }
    let http_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET https://app.example.test/api/me",
            b"{\"status\":200,\"case\":\"http\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-h1",
            ActorRole::Worker,
            "http_request",
            Some("app.example.test"),
            ExecutionStatus::Succeeded,
            &[&http_art],
            None,
        ))
        .unwrap();
    let proxy_art = store
        .store_artifact(
            ActorRole::Runtime,
            "egress-proxy",
            "application/vnd.holmes.http+json",
            "GET http://app.example.test/admin",
            b"{\"status\":200,\"case\":\"proxy\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-p1",
            ActorRole::Worker,
            "proxy_http",
            Some("app.example.test:443"),
            ExecutionStatus::Succeeded,
            &[&proxy_art],
            None,
        ))
        .unwrap();
    let out_of_scope_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET https://other.example.net/x",
            b"{\"status\":200,\"case\":\"out-of-scope\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-o1",
            ActorRole::Worker,
            "http_request",
            Some("other.example.net"),
            ExecutionStatus::Succeeded,
            &[&out_of_scope_art],
            None,
        ))
        .unwrap();
    let denied_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET https://app.example.test/denied",
            b"{\"status\":0,\"case\":\"denied\"}",
        )
        .unwrap();
    store
        .record_execution(intel_record(
            "exec-d1",
            ActorRole::Worker,
            "http_request",
            Some("app.example.test"),
            ExecutionStatus::Denied,
            &[&denied_art],
            None,
        ))
        .unwrap();
    for (label, art) in [
        ("out-of-scope target", &out_of_scope_art),
        ("denied request", &denied_art),
    ] {
        let slug = label.replace(' ', "-");
        let (id, finding) = mk(&[art], &format!("f-bad-{slug}"));
        assert!(
            store
                .propose_finding(ActorRole::Worker, "worker-1", finding)
                .is_err(),
            "{id} must be rejected: {label}"
        );
    }
    for (label, arts) in [
        ("http", vec![&http_art]),
        ("proxy", vec![&proxy_art]),
        ("probe", vec![&probe_art]),
        ("oob", vec![&oob_art]),
        ("mixed", vec![&intel_art, &http_art]),
    ] {
        let (id, finding) = mk(&arts, &format!("f-ok-{label}"));
        store
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .unwrap_or_else(|e| panic!("{id} must be accepted: {e}"));
    }

    // 5. Instances and curation follow the same rule.
    let instance = |id: &str, art: &crate::ArtifactMeta| FindingInstance {
        id: id.into(),
        location: "https://app.example.test/api/me".into(),
        symptom: "same root cause".into(),
        artifact_hashes: [art.hash.clone()].into(),
        verification: None,
        status: InstanceVerificationStatus::Unverified,
        severity_candidate: Some(SeverityCandidate::High),
        proposed_by: "worker-2".into(),
        proposed_at_revision: 0,
        proposed_at_ms: 0,
        verifications: Vec::new(),
    };
    assert!(
        store
            .append_finding_instance(
                ActorRole::Worker,
                "worker-2",
                "f-ok-http",
                instance("inst-intel", &intel_art),
            )
            .is_err()
    );
    store
        .append_finding_instance(
            ActorRole::Worker,
            "worker-2",
            "f-ok-http",
            instance("inst-http", &proxy_art),
        )
        .unwrap();
    // Curator attaching the advisory to a finding that never had target evidence: rejected.
    // Attaching it to a finding that does: accepted (intel stays supplementary).
    let patch = |finding_id: &str| FindingCurationPatch {
        finding_id: finding_id.into(),
        add_artifact_hashes: [fetch_art.hash.clone()].into(),
        ..Default::default()
    };
    assert!(
        store
            .curate_finding(ActorRole::Curator, "curator-1", patch("f-pre-intel"))
            .is_err()
    );
    store
        .curate_finding(ActorRole::Curator, "curator-1", patch("f-ok-http"))
        .unwrap();

    // 6. Risk Gate #1 fallback and the host-side execution gate.
    let mut policy = store.read_arc().unwrap().policy.clone();
    {
        let state = store.read_arc().unwrap();
        assert_eq!(
            state.evaluate_risk(RiskActionClass::NetworkRead, None),
            RiskTier::Auto
        );
        assert_eq!(
            state.evaluate_risk(RiskActionClass::NetworkWrite, None),
            RiskTier::Approve
        );
        assert_eq!(
            state.evaluate_risk(RiskActionClass::CredentialUse, None),
            RiskTier::Approve
        );
        assert!(state.web_intel_exec_gate_active());
    }
    policy.web_intel.allow_auto_write_after_intel = true;
    policy.web_intel.allow_local_exec_after_intel = true;
    let state = store
        .update_policy(
            store.read_arc().unwrap().revision,
            policy.clone(),
            "risk accepted",
        )
        .unwrap();
    assert_eq!(
        state.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Auto
    );
    assert!(!state.web_intel_exec_gate_active());
    policy.web_intel.allow_local_exec_after_intel = false;
    policy.sandbox = SandboxMode::Docker {
        image: "holmes-sandbox:latest".into(),
        network_enabled: false,
    };
    let state = store
        .update_policy(state.revision, policy.clone(), "offline docker")
        .unwrap();
    assert!(
        !state.web_intel_exec_gate_active(),
        "an offline Docker sandbox cannot exfiltrate or pivot, so PoC analysis is allowed"
    );
    policy.sandbox = SandboxMode::Docker {
        image: "holmes-sandbox:latest".into(),
        network_enabled: true,
    };
    let state = store
        .update_policy(state.revision, policy, "networked docker")
        .unwrap();
    assert!(
        state.web_intel_exec_gate_active(),
        "a networked Docker sandbox reaches the LAN from raw sockets"
    );

    // 7. Replaying the ledger restores every folded value; a `web_fetch` redirect target is
    //    granted as a derived URL.
    store
        .record_execution(intel_record(
            "exec-f1",
            ActorRole::Worker,
            crate::WEB_FETCH_TOOL,
            Some("nvd.nist.gov"),
            ExecutionStatus::Succeeded,
            &[&fetch_art],
            Some(WebIntelUsage {
                derived_allowed_urls: vec!["https://vendor.example.org/patch".into()],
                ..Default::default()
            }),
        ))
        .unwrap();
    let reopened = CaseStore::new(temp.path().join("case"));
    let state = reopened.read_arc().unwrap();
    assert_eq!(state.web_searches_used, 1);
    assert_eq!(state.web_fetches_used, 1);
    assert!(state.has_ingested_external_intel);
    assert!(
        state
            .allowed_intel_fetch_urls
            .contains("https://vendor.example.org/patch")
    );
    assert!(state.is_derived_intel_url("https://vendor.example.org/patch"));
    assert!(state.target_measured_artifacts.contains(&http_art.hash));
    assert!(state.target_measured_artifacts.contains(&proxy_art.hash));
    assert!(
        !state
            .target_measured_artifacts
            .contains(&out_of_scope_art.hash)
    );
    // The guard still bites on the replayed state.
    let (_, finding) = mk(&[&intel_art], "f-after-replay");
    assert!(
        reopened
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .is_err()
    );

    // 6. A white-box Case keeps its local analysis as evidence once intel is in play; the
    //    intel itself still is not.
    let whitebox = CaseStore::new(temp.path().join("whitebox"));
    whitebox
        .open_case(
            "case-wb",
            "White-box assessment with external intel",
            vec![
                TargetSpec::RepoPath {
                    id: "order-svc".into(),
                    path: "/srv/repos/order-svc".into(),
                    commit: None,
                    bound_web_origin: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://app.example.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let wb_intel = whitebox
        .store_artifact(
            ActorRole::Runtime,
            "web_search",
            crate::WEB_INTEL_SEARCH_MEDIA_TYPE,
            "web_search CVE-2021-41773",
            br#"{"citations":[]}"#,
        )
        .unwrap();
    let wb_script = whitebox
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/plain",
            "script",
            b"n/a",
        )
        .unwrap();
    let analysis = whitebox
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.shell+json",
            "shell_exec",
            br#"{"tool":"semgrep","findings":1}"#,
        )
        .unwrap();
    whitebox
        .record_execution(intel_record(
            "exec-wb-1",
            ActorRole::Worker,
            crate::WEB_SEARCH_TOOL,
            Some("api.x.ai"),
            ExecutionStatus::Succeeded,
            &[&wb_intel],
            None,
        ))
        .unwrap();
    let finding = intel_finding("f-wb-intel", &[wb_intel.hash], &wb_script.hash);
    assert!(
        whitebox
            .propose_finding(ActorRole::Worker, "worker-1", finding)
            .is_err(),
        "intel is not evidence on a white-box Case either"
    );
    let finding = intel_finding(
        "f-wb-analysis",
        std::slice::from_ref(&analysis.hash),
        &wb_script.hash,
    );
    whitebox
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap_or_else(|e| panic!("local analysis is evidence on a white-box Case: {e}"));
}

#[test]
fn ignore_risk_approvals_auto_passes_destructive_and_intel_gates_while_preserving_scope_deny() {
    let mut pol = BoundaryPolicy::default();
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::ExploitDelivery, None),
        RiskTier::Approve
    );
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::DestructiveOp, None),
        RiskTier::Deny
    );

    pol.ignore_risk_approvals = true;
    for cls in [
        RiskActionClass::LocalAnalysis,
        RiskActionClass::OsintQuery,
        RiskActionClass::NetworkRead,
        RiskActionClass::NetworkWrite,
        RiskActionClass::ExploitDelivery,
        RiskActionClass::CredentialUse,
        RiskActionClass::DestructiveOp,
    ] {
        assert_eq!(
            pol.evaluate_risk(cls, None),
            RiskTier::Auto,
            "{cls:?} must auto-pass when ignore_risk_approvals is enabled"
        );
    }
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::OutOfScopeEgress, None),
        RiskTier::Deny,
        "OutOfScopeEgress must STILL be strictly denied"
    );

    let mut st = crate::CaseState {
        case_id: "case-ignore-risk".into(),
        has_ingested_external_intel: true,
        policy: BoundaryPolicy::authorized_assessment_default(),
        ..crate::CaseState::default()
    };
    assert_eq!(
        st.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Approve
    );
    assert!(st.web_intel_exec_gate_active());

    st.policy.ignore_risk_approvals = true;
    assert_eq!(
        st.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Auto
    );
    assert_eq!(
        st.evaluate_risk(RiskActionClass::CredentialUse, None),
        RiskTier::Auto
    );
    assert_eq!(
        st.evaluate_risk(RiskActionClass::DestructiveOp, None),
        RiskTier::Auto
    );
    assert_eq!(
        st.evaluate_risk(RiskActionClass::OutOfScopeEgress, None),
        RiskTier::Deny
    );
    assert!(
        !st.web_intel_exec_gate_active(),
        "post-intel local exec gate must yield when ignore_risk_approvals is enabled"
    );
}

#[test]
fn slice_a1_kernel_redactor_closes_all_6_credential_gaps_and_preserves_false_positive_exclusions() {
    use crate::redact::{
        extract_auth_profiles_secret_literals, harvest_case_vault_secret_literals,
        is_sensitive_header_name, is_sensitive_json_key_name, redact_inline_credentials_in_text,
        redact_with_extra_secrets,
    };

    // 1. False-positive exclusions must remain untouched.
    assert!(!is_sensitive_json_key_name("author"));
    assert!(!is_sensitive_json_key_name("token_type"));
    assert!(!is_sensitive_json_key_name("login_url"));
    assert!(!is_sensitive_json_key_name("password_policy"));
    assert!(!is_sensitive_json_key_name("secret_doc"));
    assert!(!is_sensitive_json_key_name("key_owner"));
    assert!(!is_sensitive_header_name("X-Keyboard-Layout"));
    assert!(!is_sensitive_header_name("X-Assigned-To"));

    // Arbitrary X-*-Token / X-*-Key / X-*-Secret headers ARE sensitive.
    assert!(is_sensitive_header_name("AUTHORIZATION"));
    assert!(is_sensitive_header_name("X-Access-Token"));
    assert!(is_sensitive_header_name("X-Quiz-Token"));
    assert!(is_sensitive_header_name("X-Internal-Key"));
    assert!(is_sensitive_header_name("X-Webhook-Secret"));

    let raw = "\
Prose check: Uses Basic auth and Bearer token with {\"author\":\"alice\",\"token_type\":\"Bearer\",\"login_url\":\"https://sso.example/login\",\"password_policy\":\"min12\",\"secret_doc\":\"readme\",\"key_owner\":\"secops\"}.
Gap 1 URLs: http://admin:S3cretUrlPass@10.0.0.5/x https://u:p@host.test/a postgres://dbuser:PgSuperPass99@10.0.0.5/db redis://:RedisPass77@10.0.0.5:6379/0
Gap 2 parens/brackets: (password=hunter2) and [api_key=secret123]
Gap 3 headers:
AUTHORIZATION: Token sk_live_AbCdEfGhIj123456
X-Access-Token: tok_9876543210abcdef
X-Quiz-Token: quizSecretValue888
X-Service-Key: svcKeyMaterial999
X-Signing-Secret: sigSecretMaterial111
X-Keyboard-Layout: qwerty
X-Assigned-To: sec-team
Gap 4 bare cloud/API keys: AKIAIOSFODNN7EXAMPLE ASIAIOSFODNN7EXAMPLE sk_live_4eC39HqLyjWDarjtT1zdp7dc ghp_1234567890abcdefghijklmnopqrstuv
Gap 5 spaced/quoted/env assignments: secret = \"value123456\", password = 'hunter222', DB_PASSWORD=supersecret";

    let redacted = redact_inline_credentials_in_text(raw);
    for leaked in [
        "S3cretUrlPass",
        ":p@host.test",
        "PgSuperPass99",
        "RedisPass77",
        "hunter2",
        "secret123",
        "sk_live_AbCdEfGhIj123456",
        "tok_9876543210abcdef",
        "quizSecretValue888",
        "svcKeyMaterial999",
        "sigSecretMaterial111",
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        "ghp_1234567890abcdefghijklmnopqrstuv",
        "value123456",
        "hunter222",
        "supersecret",
    ] {
        assert!(
            !redacted.contains(leaked),
            "credential literal `{leaked}` leaked in redacted text:\n{redacted}"
        );
    }

    // False-positive prose and safe metadata must survive intact!
    for safe in [
        "Uses Basic auth and Bearer token",
        "\"author\":\"alice\"",
        "\"token_type\":\"Bearer\"",
        "\"login_url\":\"https://sso.example/login\"",
        "\"password_policy\":\"min12\"",
        "\"secret_doc\":\"readme\"",
        "\"key_owner\":\"secops\"",
        "X-Keyboard-Layout: qwerty",
        "X-Assigned-To: sec-team",
        "http://admin:",
        "@10.0.0.5/x",
    ] {
        assert!(
            redacted.contains(safe),
            "false-positive redaction stripped safe text `{safe}`:\n{redacted}"
        );
    }

    // Gap 6: dynamic vault dictionary scrubbing (`redact_with_extra_secrets` + vault harvesting).
    let temp = tempfile::tempdir().unwrap();
    let vault_dir = temp.path().join("vault");
    fs::create_dir_all(&vault_dir).unwrap();
    let vault_json = r#"[{"id":"admin_1","role":"admin_1","header_name":"Cookie","header_value":"oa_sid=VaultDynamicCookie998877","secret":"VaultLoginPass_ZZZ111"}]"#;
    fs::write(vault_dir.join("auth_profiles.json"), vault_json).unwrap();
    let vault_val: serde_json::Value = serde_json::from_str(vault_json).unwrap();
    let extracted = extract_auth_profiles_secret_literals(&vault_val, 4);
    assert!(
        extracted
            .iter()
            .any(|s| s.contains("VaultDynamicCookie998877"))
    );
    assert!(
        extracted
            .iter()
            .any(|s| s.contains("VaultLoginPass_ZZZ111"))
    );
    let harvested = harvest_case_vault_secret_literals(temp.path(), 4);
    let scrubbed = redact_with_extra_secrets(
        "Observed session VaultDynamicCookie998877 and password VaultLoginPass_ZZZ111 in notes",
        &harvested,
    );
    assert!(!scrubbed.contains("VaultDynamicCookie998877"), "{scrubbed}");
    assert!(!scrubbed.contains("VaultLoginPass_ZZZ111"), "{scrubbed}");
}

#[test]
fn slice_a1_issue94_and_95_scoped_taint_proxy_measurement_origin_dedup_soft500_risk_coverage_and_traffic_import()
 {
    use crate::WEB_SEARCH_TOOL;
    use crate::model::{
        EndpointObservation, EndpointSignal, ImportedTrafficSummary, RiskCoverageEntry,
        RiskCoverageOutcome, canonical_origin_dedup_key,
    };

    // 1. #94 Item 6: Equivalent WebOrigin / HostPort deduplication across CaseState & AssetProgramStore.
    assert_eq!(
        canonical_origin_dedup_key(&TargetSpec::WebOrigin {
            origin: "https://10.0.0.8".into(),
            notes: None
        }),
        canonical_origin_dedup_key(&TargetSpec::HostPort {
            host: "10.0.0.8".into(),
            port: Some(443),
            protocol: Some("tcp".into()),
        })
    );
    assert_eq!(
        canonical_origin_dedup_key(&TargetSpec::WebOrigin {
            origin: "http://10.0.0.8".into(),
            notes: None
        }),
        canonical_origin_dedup_key(&TargetSpec::HostPort {
            host: "10.0.0.8".into(),
            port: Some(80),
            protocol: Some("tcp".into()),
        })
    );

    let temp = tempfile::tempdir().unwrap();
    let pstore = AssetProgramStore::new(temp.path().join("programs"));
    let prog = pstore
        .create_or_update(
            "prog-dedup",
            "Dedup Program",
            "",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://10.0.0.8".into(),
                    notes: Some("tls web".into()),
                },
                TargetSpec::HostPort {
                    host: "10.0.0.8".into(),
                    port: Some(443),
                    protocol: Some("tcp".into()),
                },
            ],
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        prog.targets.len(),
        1,
        "https://10.0.0.8 and 10.0.0.8:443 must deduplicate to 1 canonical WebOrigin target: {:?}",
        prog.targets
    );

    let case_dir = temp.path().join("case-94-95");
    let store = CaseStore::new(&case_dir);
    let pol = BoundaryPolicy {
        web_intel: WebIntelPolicy {
            enabled: true,
            ..WebIntelPolicy::default()
        },
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            "case-94-95",
            "Verify #94 & #95 Kernel invariants",
            vec![
                TargetSpec::HostPort {
                    host: "10.0.0.8".into(),
                    port: Some(443),
                    protocol: Some("tcp".into()),
                },
                TargetSpec::WebOrigin {
                    origin: "https://10.0.0.8".into(),
                    notes: Some("merged note".into()),
                },
            ],
            pol,
        )
        .unwrap();
    assert_eq!(store.read_arc().unwrap().targets.len(), 1);

    // 2. #94 Item 1: Scoped intel taint (`worker-1` on `intent-a` tainted; `worker-2` on `intent-b` unblocked!)
    let intel_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "intel",
            b"{}",
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-intel-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: WEB_SEARCH_TOOL.into(),
            target: None,
            args_preview: "CVE-2025-9999".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_art.hash].into(),
            started_at_ms: 1_000,
            finished_at_ms: Some(1_100),
            intent_id: Some("intent-a".into()),
            error: None,
            endpoint: None,
            intel_usage: Some(WebIntelUsage {
                prompt_tokens: 10,
                completion_tokens: 20,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    let st_taint = store.read_arc().unwrap();
    assert!(st_taint.has_ingested_external_intel);
    assert!(st_taint.intel_tainted_actors.contains("worker-1"));
    assert!(st_taint.intel_tainted_intents.contains("intent-a"));
    assert!(st_taint.web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-1",
        Some("intent-a")
    ));
    assert!(!st_taint.web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-2",
        Some("intent-b")
    ));
    drop(st_taint);

    store
        .propagate_intel_taint(
            ActorRole::Runtime,
            "runtime-1",
            Some("worker-3".into()),
            Some("intent-child".into()),
            "lineage handoff from intent-a",
        )
        .unwrap();
    assert!(store.read_arc().unwrap().web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-3",
        Some("intent-child")
    ));

    // 3. #94 Item 1: Proxy-correlated target measurement for `shell_exec`!
    // 3a. Target-less `shell_exec` without proxy traffic is NOT target-measured.
    let uncorr_shell_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-2",
            "application/json",
            "sh0",
            b"{\"uncorr\":1}",
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-sh-uncorr".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-2".into(),
            tool: "shell_exec".into(),
            target: None,
            args_preview: "echo local-only".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [uncorr_shell_art.hash.clone()].into(),
            started_at_ms: 5_000,
            finished_at_ms: Some(5_050),
            intent_id: Some("intent-b".into()),
            error: None,
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    assert!(
        !store
            .read_arc()
            .unwrap()
            .target_measured_artifacts
            .contains(&uncorr_shell_art.hash)
    );

    // 3b. Target-less `shell_exec` overlapping within ±500ms with an in-scope `proxy_http` exchange IS target-measured!
    let corr_shell_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-2",
            "application/json",
            "sh1",
            b"{\"corr\":1}",
        )
        .unwrap();
    let proxy_art = store
        .store_artifact(
            ActorRole::Runtime,
            "egress-proxy",
            "application/vnd.holmes.http+json",
            "px1",
            b"{\"proxy\":1}",
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-sh-corr".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-2".into(),
            tool: "shell_exec".into(),
            target: None,
            args_preview: "curl -sk https://10.0.0.8/api/v1/health".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [corr_shell_art.hash.clone()].into(),
            started_at_ms: 10_000,
            finished_at_ms: Some(10_200),
            intent_id: Some("intent-b".into()),
            error: None,
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-px-corr".into(),
            actor: ActorRole::Runtime,
            actor_id: "egress-proxy".into(),
            tool: "proxy_http".into(),
            target: Some("10.0.0.8".into()),
            args_preview: "GET https://10.0.0.8/api/v1/health".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: [proxy_art.hash.clone()].into(),
            started_at_ms: 10_050,
            finished_at_ms: Some(10_120),
            intent_id: None,
            error: None,
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    let st_corr = store.read_arc().unwrap();
    assert!(st_corr.target_measured_artifacts.contains(&proxy_art.hash));
    assert!(
        st_corr
            .target_measured_artifacts
            .contains(&corr_shell_art.hash),
        "shell_exec overlapping ±500ms with in-scope proxy_http must enter target_measured_artifacts"
    );
    drop(st_corr);

    // 4. #94 Item 9: Uniform 500 + 6835B across >= 3 distinct paths auto-clusters into `Soft500`!
    for path in ["/p1", "/p2", "/p3", "/p4"] {
        store
            .append_latest(
                ActorRole::Runtime,
                "runtime-1",
                Event::EndpointsObserved {
                    observations: vec![EndpointObservation {
                        method: "GET".into(),
                        origin: "https://10.0.0.8".into(),
                        path: path.into(),
                        path_template: path.into(),
                        operation: EndpointObservation::default_operation(),
                        role: "anon".into(),
                        vector: String::new(),
                        status: Some(500),
                        signal: EndpointSignal::ServerError,
                        content_type: Some("text/html".into()),
                        body_len: 6835,
                        actor: ActorRole::Worker,
                        execution_id: None,
                        artifact_hash: None,
                        intent_id: None,
                        on_wire: true,
                        observed_at_ms: 20_000,
                        req_header_names: BTreeSet::new(),
                        req_body_keys: BTreeSet::new(),
                        response_envelope_deny_hint: false,
                        envelope_verdict: None,
                        business_code: None,
                        attempt_id: None,
                        explicit_ban_signature: false,
                    }],
                    source: "http_request".into(),
                },
            )
            .unwrap();
    }
    let st_soft = store.read_arc().unwrap();
    assert!(
        !st_soft.origin_fault_baselines["https://10.0.0.8"].is_empty(),
        "3+ identical (500, 6835B) paths must auto-register an OriginFaultSignature"
    );
    let node_p4 = &st_soft.endpoints["https://10.0.0.8/p4"];
    assert_eq!(
        node_p4.methods["GET"].vectors[""].roles["anon"].signal,
        EndpointSignal::Soft500,
        "matching uniform 500 response must downgrade from ServerError to Soft500"
    );
    drop(st_soft);

    // 5. #95 Step 2 & Step 3: `RiskCoverageRecorded` provenance guard + `FindingProposed` auto-Reported + `TrafficImported` (`on_wire = false`).
    let bad_cov = store
        .record_risk_coverage(
            ActorRole::Worker,
            "worker-2",
            RiskCoverageEntry {
                surface_key: "https://10.0.0.8|GET|/api/v1/health".into(),
                risk_area: "idor".into(),
                outcome: RiskCoverageOutcome::RuledOut,
                reason: "tested without target evidence".into(),
                artifact_hashes: [uncorr_shell_art.hash.clone()].into(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "worker-2".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap_err();
    assert!(matches!(bad_cov, Error::Denied(_)), "{bad_cov:?}");

    store
        .record_risk_coverage(
            ActorRole::Worker,
            "worker-2",
            RiskCoverageEntry {
                surface_key: "https://10.0.0.8|GET|/api/v1/health".into(),
                risk_area: "idor".into(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: "Health endpoint returns static version JSON with no object IDs".into(),
                artifact_hashes: [corr_shell_art.hash.clone()].into(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "worker-2".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // Proposing a Finding automatically records `RiskCoverageOutcome::Reported`!
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-2",
            Finding {
                id: "f-cov-auto".into(),
                title: "Broken Access Control on /api/v1/orders/7".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: "https://10.0.0.8/api/v1/orders/7".into(),
                summary: "Cross-tenant order read".into(),
                impact: "Order disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [corr_shell_art.hash].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: "https://10.0.0.8/api/v1/orders/7".into(),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("order".into()),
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
                proposed_by: "worker-2".into(),
                proposed_at_revision: 0,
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

    store
        .import_traffic(
            ActorRole::Operator,
            "operator",
            vec![ImportedTrafficSummary {
                method: "POST".into(),
                origin: "https://10.0.0.8".into(),
                path: "/api/v2/checkout".into(),
                path_template: String::new(),
                role: "vip".into(),
                vector: "body:coupon".into(),
                status: Some(200),
                content_type: Some("application/json".into()),
                body_len: 128,
                source_label: Some("burp-export.har".into()),
                artifact_hash: None,
            }],
        )
        .unwrap();

    let st_final = store.read_arc().unwrap();
    assert!(
        st_final
            .risk_coverage
            .values()
            .any(|e| e.outcome == RiskCoverageOutcome::Reported
                && e.finding_id.as_deref() == Some("f-cov-auto"))
    );
    let imported_node = &st_final.endpoints["https://10.0.0.8/api/v2/checkout"];
    assert!(
        !imported_node.methods["POST"].vectors["body:coupon"].roles["vip"].on_wire,
        "imported traffic must fold with on_wire = false"
    );
    let rev_before_reopen = st_final.revision;
    drop(st_final);

    // Cold replay from `events.jsonl` must match live state!
    let reopened = CaseStore::new(&case_dir).read_arc().unwrap();
    assert_eq!(reopened.revision, rev_before_reopen);
    assert!(reopened.intel_tainted_actors.contains("worker-3"));
    assert_eq!(reopened.risk_coverage.len(), 2);
    assert!(
        !reopened.endpoints["https://10.0.0.8/api/v2/checkout"].methods["POST"].vectors
            ["body:coupon"]
            .roles["vip"]
            .on_wire
    );
}

#[test]
fn issue_97_bare_ip_unaligned_range_and_mixed_list_cidr_decomposition_and_replay_compat() {
    use crate::model::{expand_cidr_or_ip_range_spec, expand_target_specs};
    use crate::program::AssetProgramStore;

    // 1. Bare IPv4 & IPv6 automatically normalize to /32 and /128.
    assert_eq!(
        expand_cidr_or_ip_range_spec("192.168.1.10").unwrap(),
        vec!["192.168.1.10/32"]
    );
    assert_eq!(
        expand_cidr_or_ip_range_spec("2001:db8::1").unwrap(),
        vec!["2001:db8::1/128"]
    );
    assert_eq!(
        expand_cidr_or_ip_range_spec("[2001:db8::1]").unwrap(),
        vec!["2001:db8::1/128"]
    );

    // 2. Unaligned start-end / start~end / shorthand IPv4 & IPv6 ranges decompose into exact minimal CIDR cover.
    let expected_10_20 = vec![
        "192.168.1.10/31",
        "192.168.1.12/30",
        "192.168.1.16/30",
        "192.168.1.20/32",
    ];
    for raw in [
        "192.168.1.10-192.168.1.20",
        "192.168.1.10 ~ 192.168.1.20",
        "192.168.1.10-20",
        "192.168.1.10, 192.168.1.11\n192.168.1.12 ~ 192.168.1.20",
    ] {
        assert_eq!(
            expand_cidr_or_ip_range_spec(raw).unwrap(),
            expected_10_20,
            "failed on '{raw}'"
        );
    }
    assert_eq!(
        expand_cidr_or_ip_range_spec("2001:db8::1-2001:db8::5").unwrap(),
        vec!["2001:db8::1/128", "2001:db8::2/127", "2001:db8::4/127",]
    );
    // Reversed range start > end is strictly rejected.
    assert!(expand_cidr_or_ip_range_spec("192.168.1.20-192.168.1.10").is_err());

    // 3. Mixed multiline / comma list across CaseStore and AssetProgramStore.
    let temp = tempfile::tempdir().unwrap();
    let pstore = AssetProgramStore::new(temp.path());
    let prog = pstore
        .create_or_update_with_risk(
            "prog-97",
            "Scope #97",
            "Mixed IP/range/CIDR scope",
            vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.acme.test".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
                TargetSpec::Cidr {
                    cidr: "10.0.0.1, 192.168.1.10 ~ 192.168.1.20\n172.16.0.0/24".into(),
                    notes: None,
                },
            ],
            None,
            None,
            None,
            None,
        )
        .unwrap();
    for expected_key in [
        "*.acme.test",
        "10.0.0.1/32",
        "172.16.0.0/24",
        "192.168.1.10/31",
        "192.168.1.12/30",
        "192.168.1.16/30",
        "192.168.1.20/32",
    ] {
        assert!(
            prog.targets.contains_key(expected_key),
            "missing '{expected_key}' in {:?}",
            prog.targets.keys().collect::<Vec<_>>()
        );
    }

    let cstore = CaseStore::new(temp.path().join("case-97"));
    let st = cstore
        .open_case(
            "case-97",
            "Scope #97 loopback",
            vec![TargetSpec::Cidr {
                cidr: "192.168.1.10-192.168.1.20".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    assert_eq!(st.targets.len(), 4);
    assert!(st.is_network_in_scope("192.168.1.10", Some(443)));
    assert!(st.is_network_in_scope("192.168.1.15", Some(443)));
    assert!(st.is_network_in_scope("192.168.1.20", Some(443)));
    assert!(!st.is_network_in_scope("192.168.1.9", Some(443)));
    assert!(!st.is_network_in_scope("192.168.1.21", Some(443)));

    let st2 = cstore
        .update_targets_latest(
            expand_target_specs(vec![TargetSpec::Cidr {
                cidr: "2001:db8::1".into(),
                notes: None,
            }])
            .unwrap(),
            Vec::new(),
            "add bare ipv6",
        )
        .unwrap();
    assert!(st2.targets.contains_key("2001:db8::1/128"));

    // Cold replay from disk succeeds losslessly.
    let reloaded = CaseStore::new(temp.path().join("case-97"))
        .read_arc()
        .unwrap();
    assert_eq!(reloaded.targets.len(), 5);
}

#[test]
fn issue_100_post_intel_approved_pattern_scoped_taint_program_sync_and_focus_targets() {
    use crate::program::AssetProgramStore;
    use std::collections::{BTreeMap, BTreeSet};

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-100");
    let store = CaseStore::new(&case_dir);

    let mut policy = BoundaryPolicy::default();
    policy
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Approve);
    let _st0 = store
        .open_case(
            "case-100",
            "Issue #100 kernel suite",
            vec![TargetSpec::DomainWildcard {
                pattern: "*.example.com".into(),
                exclude_hosts: Vec::new(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    // 1. Pre-intel ApprovedPattern works for untainted workers even after another worker ingests intel,
    //    while tainted workers require post-intel approval!
    let pre_req = ApprovalRequest {
        id: "appr-pre-100".into(),
        execution_id: "exec-pre-100".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-clean".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("api.example.com".into()),
        pattern_key: "POST https://api.example.com/v1/pre".into(),
        summary: "POST https://api.example.com/v1/pre".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    store.request_approval(pre_req).unwrap();
    let st_pre = store
        .resolve_approval_latest(
            "appr-pre-100",
            ApprovalDecision::ApprovedPattern {
                pattern: "POST https://api.example.com/v1/*".into(),
            },
            Some("pre-intel pattern".into()),
        )
        .unwrap();
    assert!(
        st_pre
            .policy
            .matches_approved_pattern("POST https://api.example.com/v1/x")
    );
    assert!(st_pre.post_intel_approved_patterns.is_empty());

    // Worker-tainted ingests `web_search` external intel.
    let intel_meta = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.web-intel+json",
            "web_search: example cve",
            br#"{"query":"cve"}"#,
        )
        .unwrap();
    let st_after_intel = store
        .record_execution(ExecutionRecord {
            id: "exec-intel-100".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-tainted".into(),
            tool: "web_search".into(),
            target: None,
            args_preview: "cve".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_meta.hash].into(),
            started_at_ms: 10,
            finished_at_ms: Some(20),
            intent_id: Some("int-tainted".into()),
            error: None,
            endpoint: None,
            intel_usage: Some(crate::WebIntelUsage {
                prompt_tokens: 10,
                completion_tokens: 10,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    assert!(st_after_intel.has_ingested_external_intel);

    // Untainted sibling worker (`worker-clean`, `int-clean`) is NOT collateral-damaged!
    assert_eq!(
        st_after_intel.evaluate_risk_for(
            ActorRole::Worker,
            "worker-clean",
            Some("int-clean"),
            RiskActionClass::NetworkWrite,
            Some("POST https://api.example.com/v1/items"),
        ),
        RiskTier::Auto
    );
    // Tainted worker (`worker-tainted`) CANNOT reuse pre-intel pattern without post-intel approval!
    assert_eq!(
        st_after_intel.evaluate_risk_for(
            ActorRole::Worker,
            "worker-tainted",
            Some("int-tainted"),
            RiskActionClass::NetworkWrite,
            Some("POST https://api.example.com/v1/items"),
        ),
        RiskTier::Approve
    );

    // Blanket `NetworkWrite = Auto` with `pattern_key == None` STILL falls back to `Approve` (#90)!
    let mut blanket_pol = st_after_intel.policy.clone();
    blanket_pol
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Auto);
    let st_blanket = store
        .update_policy(st_after_intel.revision, blanket_pol, "set auto write")
        .unwrap();
    assert_eq!(
        st_blanket.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Approve
    );

    // Post-intel `ApprovedPattern` is recorded in `post_intel_approved_patterns` and unlocks matching writes!
    let post_req = ApprovalRequest {
        id: "appr-post-100".into(),
        execution_id: "exec-post-100".into(),
        actor: ActorRole::Worker,
        actor_id: "worker-tainted".into(),
        action_class: RiskActionClass::NetworkWrite,
        target: Some("target.example.com".into()),
        pattern_key: "POST https://target.example.com/api/a".into(),
        summary: "POST https://target.example.com/api/a".into(),
        details_artifact_hash: None,
        requested_at_ms: unix_millis(),
        status: ApprovalStatus::Pending,
        resolved_at_ms: None,
        operator_note: None,
    };
    store.request_approval(post_req).unwrap();
    let st_post = store
        .resolve_approval_latest(
            "appr-post-100",
            ApprovalDecision::ApprovedPattern {
                pattern: "POST https://target.example.com/*".into(),
            },
            Some("approved post-intel pattern".into()),
        )
        .unwrap();
    assert!(BoundaryPolicy::matches_pattern_set(
        &st_post.post_intel_approved_patterns,
        "POST https://target.example.com/api/c"
    ));
    assert_eq!(
        st_post.evaluate_risk(
            RiskActionClass::NetworkWrite,
            Some("POST https://target.example.com/api/c")
        ),
        RiskTier::Auto
    );
    assert_eq!(
        st_post.evaluate_risk_for(
            ActorRole::Worker,
            "worker-tainted",
            Some("int-tainted"),
            RiskActionClass::NetworkWrite,
            Some("POST https://target.example.com/api/c"),
        ),
        RiskTier::Auto
    );
    // Unmatched method (`DELETE`) still requires approval when NetworkWrite/ExploitDelivery is Approve!
    let mut strict_pol = st_post.policy.clone();
    strict_pol
        .risk_rules
        .insert(RiskActionClass::NetworkWrite, RiskTier::Approve);
    strict_pol
        .approved_patterns
        .insert("PUT https://target.example.com/api/*".into());
    let st_pol_upd = store
        .update_policy(
            st_post.revision,
            strict_pol,
            "add PUT pattern post-intel via PolicyUpdated",
        )
        .unwrap();
    assert!(
        st_pol_upd
            .post_intel_approved_patterns
            .contains("PUT https://target.example.com/api/*")
    );
    assert_eq!(
        st_pol_upd.evaluate_risk_for(
            ActorRole::Worker,
            "worker-tainted",
            Some("int-tainted"),
            RiskActionClass::NetworkWrite,
            Some("DELETE https://target.example.com/api/c"),
        ),
        RiskTier::Approve
    );

    // 2. AssetProgram legacy `Organization { name: "*.example.com" }` normalizes cleanly +
    //    `update_targets` / `update_targets_latest` short-circuit idempotent syncs!
    let pstore = AssetProgramStore::new(temp.path().join("programs"));
    let prog_dir = temp.path().join("programs/prog-100");
    std::fs::create_dir_all(&prog_dir).unwrap();
    let legacy_json = serde_json::json!({
        "id": "prog-100",
        "name": "Example Program",
        "description": "",
        "created_at_ms": 1,
        "updated_at_ms": 1,
        "targets": {
            "org:.example.com": {
                "kind": "organization",
                "id": "org-example",
                "name": "*.example.com",
                "aliases": []
            }
        }
    });
    std::fs::write(
        prog_dir.join("program.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let loaded_prog = pstore.load("prog-100").unwrap();
    assert!(loaded_prog.targets.contains_key("*.example.com"));
    assert!(!loaded_prog.targets.contains_key("org:.example.com"));

    let rev_before_sync = store.read_arc().unwrap().revision;
    let st_noop1 = store
        .update_targets(
            rev_before_sync,
            loaded_prog.targets.values().cloned().collect(),
            Vec::new(),
            "[ProgramSync] idempotent sync 1",
        )
        .unwrap();
    assert_eq!(
        st_noop1.revision, rev_before_sync,
        "idempotent update_targets must NOT append redundant TargetsUpdated!"
    );
    let st_noop2 = store
        .update_targets_latest(
            vec![TargetSpec::Organization {
                id: "org-example".into(),
                name: "*.example.com".into(),
                aliases: Vec::new(),
                icp_or_asn: None,
                notes: None,
            }],
            Vec::new(),
            "[ProgramSync] idempotent sync 2",
        )
        .unwrap();
    assert_eq!(st_noop2.revision, rev_before_sync);

    // 3. `FocusTargetsUpdated` enforces authorized Scope & replays cleanly from disk!
    assert!(
        store
            .update_focus_targets(
                ActorRole::Lead,
                "lead-1",
                vec!["evil-out-of-scope.org".into()],
                "attempt scope escape",
            )
            .is_err()
    );
    let st_focused = store
        .update_focus_targets(
            ActorRole::Lead,
            "lead-1",
            vec!["prod.example.com".into()],
            "operator requested prod focus",
        )
        .unwrap();
    assert_eq!(st_focused.focus_targets, vec!["prod.example.com"]);
    assert!(st_focused.matches_focus_targets("https://prod.example.com/api/v1"));
    assert!(!st_focused.matches_focus_targets("https://uat.example.com/api/v1"));

    let cold_replayed = CaseStore::new(&case_dir).read_arc().unwrap();
    assert_eq!(
        cold_replayed.post_intel_approved_patterns,
        st_focused.post_intel_approved_patterns
    );
    assert_eq!(cold_replayed.focus_targets, vec!["prod.example.com"]);
    let _ = BTreeMap::<String, String>::new();
    let _ = BTreeSet::<String>::new();
}

#[test]
fn issue_102_worker_per_intent_taint_scoping_and_elite_bypass_playbooks() {
    use crate::{
        DEFAULT_MAX_MOUNTED_PLAYBOOKS, MAX_PLAYBOOK_BYTES, WEB_SEARCH_TOOL, builtin_seed_playbooks,
        select_playbooks_for_haystack,
    };

    // 1. Worker per-intent taint scoping vs Lead persistent-session taint!
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-102");
    let store = CaseStore::new(&case_dir);
    let pol = BoundaryPolicy {
        web_intel: WebIntelPolicy {
            enabled: true,
            ..WebIntelPolicy::default()
        },
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            "case-102",
            "Issue #102 per-intent worker taint scoping",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.issue102.test".into(),
                notes: None,
            }],
            pol,
        )
        .unwrap();

    let intel_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.web-intel+json",
            "web_search: issue 102",
            br#"{"query":"cve"}"#,
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-102-w1-intel".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: WEB_SEARCH_TOOL.into(),
            target: None,
            args_preview: "cve".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_art.hash.clone()].into(),
            started_at_ms: 1_000,
            finished_at_ms: Some(1_050),
            intent_id: Some("intent-a".into()),
            error: None,
            endpoint: None,
            intel_usage: Some(WebIntelUsage {
                prompt_tokens: 10,
                completion_tokens: 15,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let st_w1 = store.read_arc().unwrap();
    assert!(st_w1.intel_tainted_actors.contains("worker-1"));
    assert!(st_w1.intel_tainted_intents.contains("intent-a"));
    assert!(st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", Some("intent-a")));
    // When `worker-1` later claims untainted `intent-b` with a fresh blank LLM context window,
    // it MUST NOT be blocked by `intent-a`'s earlier `web_search`!
    assert!(!st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", Some("intent-b")));
    assert!(!st_w1.is_actor_intent_context_tainted(
        ActorRole::Worker,
        "worker-1",
        Some("intent-b")
    ));
    // Without an `intent_id` (`None` / empty), `worker-1` conservatively falls back to actor taint.
    assert!(st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", None));
    assert!(st_w1.web_intel_exec_gate_active_for(ActorRole::Worker, "worker-1", Some("   ")));
    drop(st_w1);

    // Persistent-session `ActorRole::Lead` stays gated across turns once tainted!
    store
        .record_execution(ExecutionRecord {
            id: "exec-102-lead-intel".into(),
            actor: ActorRole::Lead,
            actor_id: "lead-1".into(),
            tool: WEB_SEARCH_TOOL.into(),
            target: None,
            args_preview: "lead research".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [intel_art.hash].into(),
            started_at_ms: 2_000,
            finished_at_ms: Some(2_050),
            intent_id: None,
            error: None,
            endpoint: None,
            intel_usage: Some(WebIntelUsage {
                prompt_tokens: 8,
                completion_tokens: 12,
                search_calls: 1,
                derived_allowed_urls: Vec::new(),
            }),
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    let st_lead = store.read_arc().unwrap();
    assert!(st_lead.intel_tainted_actors.contains("lead-1"));
    assert!(st_lead.web_intel_exec_gate_active_for(ActorRole::Lead, "lead-1", None));
    assert!(st_lead.web_intel_exec_gate_active_for(ActorRole::Lead, "lead-1", Some("intent-b")));
    assert!(!st_lead.web_intel_exec_gate_active_for(ActorRole::Operator, "operator-1", None));
    drop(st_lead);

    // 2. Elite bypass & unorthodox chaining seed playbooks validate (`<= 1400B`) and mount cleanly!
    let seeds = builtin_seed_playbooks();
    for card in &seeds {
        card.validate()
            .unwrap_or_else(|e| panic!("seed playbook '{}' failed validate(): {e}", card.id));
        assert!(
            card.content.len() <= MAX_PLAYBOOK_BYTES,
            "seed playbook '{}' exceeded {MAX_PLAYBOOK_BYTES}B (got {}B)",
            card.id,
            card.content.len()
        );
    }
    let pb08 = seeds
        .iter()
        .find(|p| p.id == "08-architectural-waf-auth-bypass")
        .expect("missing 08-architectural-waf-auth-bypass");
    assert!(pb08.enabled && pb08.priority == 0);
    let pb09 = seeds
        .iter()
        .find(|p| p.id == "09-unorthodox-seams-and-chaining")
        .expect("missing 09-unorthodox-seams-and-chaining");
    assert!(pb09.enabled && pb09.priority == 0);

    let mounted_bypass =
        select_playbooks_for_haystack(&seeds, "403 waf bypass", DEFAULT_MAX_MOUNTED_PLAYBOOKS);
    assert!(
        mounted_bypass
            .iter()
            .any(|c| c.contains("[TACTICAL PLAYBOOK — 5-LAYER ARCHITECTURAL & PARSER BYPASS]")),
        "expected 08-architectural-waf-auth-bypass to mount on '403 waf bypass', got: {mounted_bypass:?}"
    );

    let mounted_chain = select_playbooks_for_haystack(
        &seeds,
        "chain escalate pdf export",
        DEFAULT_MAX_MOUNTED_PLAYBOOKS,
    );
    assert!(
        mounted_chain.iter().any(|c| {
            c.contains("[TACTICAL PLAYBOOK — UNORTHODOX SEAMS & CHAIN-TO-IMPACT ESCALATION]")
        }),
        "expected 09-unorthodox-seams-and-chaining to mount on 'chain escalate pdf export', got: {mounted_chain:?}"
    );
}
