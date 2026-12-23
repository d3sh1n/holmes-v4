//! `v4.6.8` Regression Suite: Greybox Dual-Plane Whitebox Convergence, RBAC↔Schema Parity,
//! `upsert_operator_action` Alias Tolerance, `StaticCodeProof` Auto-Materialization under
//! External Intel Provenance Guard, Framework v2 Indexing + Micro-Peek Hold + Goal/Sizing Gates,
//! and Orphan `ver=0:none` / `Tier1ReplayedPendingReview` Recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, Finding, FindingClass, FindingGranularity,
    FindingStatus, Intent, IntentKind, IntentStatus, SeverityCandidate, TargetSpec,
    VerificationOutcome, VerificationReceipt, VerificationSpec,
};
use holmes_runtime::{ApprovalHub, FsReadOptions, RuntimeBroker, RuntimeEvent, SinkClass};
use serde_json::json;
use tokio::sync::broadcast;

use crate::engine::AblationSwitches;
use crate::graph::cursors::GraphCursors;
use crate::graph::reactor::prune_unfulfilled_dispatched_verifiers;
use crate::graph::triggers::{TopologyInflight, evaluate_e3_pending_verification};
use crate::mcp::McpRegistry;
use crate::tools::{ToolContext, ToolExecutor};

fn make_broker(dir: &std::path::Path) -> (Arc<CaseStore>, RuntimeBroker) {
    let store = Arc::new(CaseStore::new(dir));
    let (tx, _rx) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new((*store).clone(), ApprovalHub::new(), tx).unwrap();
    (store, broker)
}

#[test]
fn v4_6_8_role_schema_rbac_parity_and_zone_a_invariance() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("demo-laravel");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("index.php"), "<?php echo 1; ?>\n").unwrap();

    // 1. Blackbox Web Case: Strategist must NOT mount `code_graph_query`; Zone A stays invariant.
    let (bb_store, bb_broker) = make_broker(&tmp.path().join("case-bb"));
    let bb_state = bb_store
        .open_case(
            "case-bb",
            "blackbox",
            vec![TargetSpec::WebOrigin {
                origin: "https://qa.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let bb_exec = ToolExecutor::new(bb_broker, McpRegistry::new());
    for role in [
        ActorRole::Lead,
        ActorRole::Strategist,
        ActorRole::Worker,
        ActorRole::Curator,
    ] {
        let ctx = ToolContext {
            actor: role,
            actor_id: format!("{role:?}-1"),
            ..ToolContext::default()
        };
        let defs = bb_exec.definitions_for_context(&ctx, &bb_state, AblationSwitches::all_on());
        for def in &defs {
            assert!(
                bb_exec.is_tool_permitted_for_role(role, &def.name),
                "Blackbox role {role:?} exposed tool `{}` not permitted by RBAC!",
                def.name
            );
        }
        if role == ActorRole::Strategist {
            assert!(
                !defs.iter().any(|d| d.name == "code_graph_query"),
                "Blackbox Strategist must NOT mount code_graph_query"
            );
        }
    }

    // 2. Greybox Case (WebOrigin + RepoPath): Strategist mounts `code_graph_query` and every
    //    exposed tool across all roles passes RBAC; Worker Zone A matches Blackbox Worker Zone A.
    let (gb_store, gb_broker) = make_broker(&tmp.path().join("case-gb"));
    let gb_state = gb_store
        .open_case(
            "case-gb",
            "greybox",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://qa.example.test".into(),
                    notes: None,
                },
                TargetSpec::RepoPath {
                    id: "demo-laravel".into(),
                    path: repo.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: Some("https://qa.example.test".into()),
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let gb_exec = ToolExecutor::new(gb_broker, McpRegistry::new());
    for role in [
        ActorRole::Lead,
        ActorRole::Strategist,
        ActorRole::Worker,
        ActorRole::Curator,
    ] {
        let ctx = ToolContext {
            actor: role,
            actor_id: format!("{role:?}-1"),
            ..ToolContext::default()
        };
        let defs = gb_exec.definitions_for_context(&ctx, &gb_state, AblationSwitches::all_on());
        for def in &defs {
            assert!(
                gb_exec.is_tool_permitted_for_role(role, &def.name),
                "Greybox role {role:?} exposed tool `{}` not permitted by RBAC!",
                def.name
            );
        }
        if role == ActorRole::Strategist {
            let cg = defs
                .iter()
                .find(|d| d.name == "code_graph_query")
                .expect("Greybox Strategist must mount code_graph_query");
            let sink_enum = cg.parameters["properties"]["sink_class"]["enum"]
                .as_array()
                .expect("sink_class enum");
            assert!(sink_enum.iter().any(|v| v == "file_upload"));
            assert!(sink_enum.iter().any(|v| v == "xss_dom"));
        }
    }
    // Worker Zone A (first 18 tools) invariance check between Blackbox and Greybox Workers
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-1".into(),
        ..ToolContext::default()
    };
    let bb_w = bb_exec.definitions_for_context(&w_ctx, &bb_state, AblationSwitches::all_on());
    let gb_w = gb_exec.definitions_for_context(&w_ctx, &gb_state, AblationSwitches::all_on());
    let bb_zone_a: Vec<&str> = bb_w.iter().take(18).map(|d| d.name.as_str()).collect();
    let gb_zone_a: Vec<&str> = gb_w.iter().take(18).map(|d| d.name.as_str()).collect();
    assert_eq!(
        bb_zone_a, gb_zone_a,
        "Greybox Worker Zone A 18-tool prefix must remain identical to Blackbox Worker"
    );
    assert!(gb_exec.is_tool_permitted_for_role(
        ActorRole::Worker,
        "manage_fuzz_campaign"
    ));
    assert!(gb_exec.is_tool_permitted_for_role(
        ActorRole::Verifier,
        "code_graph_query"
    ));
}

#[tokio::test]
async fn v4_6_8_upsert_operator_action_alias_normalization_and_bypass_proof_wire_ops() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(&tmp.path().join("case-opact"));
    store
        .open_case(
            "case-opact",
            "opact alias test",
            vec![TargetSpec::WebOrigin {
                origin: "https://qa.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let exec = ToolExecutor::new(broker, McpRegistry::new());
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        ..ToolContext::default()
    };

    // Call `upsert_operator_action` with intuitive LLM aliases (`provide_credential`, `role`, `origin`, `vault_role_probe`)
    let res = exec
        .execute(
            &lead_ctx,
            "upsert_operator_action",
            json!({
                "id": "opact-alias-cred",
                "title": "Provide secondary QA account",
                "why_blocked": "Need user_b credential to test cross-tenant access control.",
                "expected_unlock_value": "Enables differential BOLA/IDOR verification on /api/orders.",
                "instructions": ["Sign in as user_b on QA and submit the session header into Vault."],
                "blocking_scope": "https://qa.example.test/api/orders",
                "kind": {
                    "type": "provide_credential",
                    "role": "user_b",
                    "origin": "https://qa.example.test"
                },
                "verify_spec": {
                    "kind": "vault_role_probe",
                    "probe_url": "https://qa.example.test/api/me"
                }
            }),
        )
        .await;
    assert!(
        !res.is_error,
        "upsert_operator_action alias normalization failed: {}",
        res.content
    );
    let st = store.read_arc().unwrap();
    assert!(
        !st.operator_actions.is_empty(),
        "Operator action card must be persisted on ledger"
    );

    // Also verify `context_or_artifact_request` -> `context_or_file_delivery` with `question` + `manual_confirm` + `blocking_scope` backfill
    let res2 = exec
        .execute(
            &lead_ctx,
            "upsert_operator_action",
            json!({
                "id": "opact-alias-ctx",
                "title": "Confirm deployment topology",
                "why_blocked": "Need confirmation of reverse proxy header stripping.",
                "expected_unlock_value": "Determines whether X-Forwarded-For spoofing applies in production.",
                "instructions": ["Reply confirming whether nginx strips X-Forwarded-For."],
                "blocking_scope": "https://qa.example.test",
                "kind": {
                    "type": "context_or_artifact_request",
                    "question": "Does nginx strip X-Forwarded-For before forwarding to Laravel?"
                },
                "verify_spec": {
                    "kind": "manual_confirm"
                }
            }),
        )
        .await;
    assert!(
        !res2.is_error,
        "upsert_operator_action context_or_file_delivery alias failed: {}",
        res2.content
    );
}

#[tokio::test]
async fn v4_6_8_static_code_proof_auto_materialization_under_external_intel_and_greybox_compat() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("app-api");
    std::fs::create_dir_all(repo.join("app/Http/Controllers")).unwrap();
    let mut php_lines = String::from("<?php\nclass OrderController {\n");
    for idx in 1..=140 {
        php_lines.push_str(&format!(
            "    // line {idx}: DB::select(\"SELECT * FROM orders WHERE id=\" . $id);\n"
        ));
    }
    php_lines.push_str("}\n");
    std::fs::write(repo.join("app/Http/Controllers/OrderController.php"), &php_lines).unwrap();

    let (store, broker) = make_broker(&tmp.path().join("case-greybox-proof"));
    store
        .open_case(
            "case-greybox-proof",
            "greybox static proof test",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://qa.example.test".into(),
                    notes: None,
                },
                TargetSpec::RepoPath {
                    id: "app-api".into(),
                    path: repo.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: Some("https://qa.example.test".into()),
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Simulate external intel ingestion so `has_ingested_external_intel = true` flips provenance guard ON!
    store
        .append_latest(
            ActorRole::Strategist,
            "strat-1",
            holmes_kernel::Event::IntelTaintPropagated {
                actor_id: Some("strat-1".into()),
                intent_id: None,
                reason: "simulated web_search intel ingestion".into(),
            },
        )
        .unwrap();
    assert!(store.read_arc().unwrap().has_ingested_external_intel);

    // Seed an active whitebox intent for worker-1
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-wb-1".into(),
                title: "Audit OrderController".into(),
                description: "Inspect app/Http/Controllers/OrderController.php".into(),
                kind: IntentKind::ModuleMap,
                target: Some("repo:app-api/app/Http/Controllers/OrderController.php".into()),
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-1".into()),
                priority: 120,
                ..Intent::default()
            },
        )
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-wb-1".into()),
        ..ToolContext::default()
    };

    // Worker reads the repo file first (records `recent_repo_reads`)
    let _ = broker
        .fs_read_with_options(
            "repo:app-api/app/Http/Controllers/OrderController.php",
            FsReadOptions {
                start_line: Some(1),
                end_line: Some(80),
                actor_id: Some("worker-1".into()),
                ..FsReadOptions::default()
            },
        )
        .unwrap();

    // 1. Propose finding with `artifact_hashes: []`, Greybox `https://` target, >120-line span,
    //    and >160-byte precondition -> must auto-clamp, auto-materialize `code-slice+json`, and succeed!
    let long_precond = "P".repeat(220);
    let prop_res = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-gb-sqli-1",
                "title": "Raw SQL concatenation in OrderController",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://qa.example.test/api/orders",
                "summary": "Unsanitized $id concatenated into DB::select raw query.",
                "impact": "Full database disclosure.",
                "artifact_hashes": [],
                "root_cause_key": "repo://app-api/app/Http/Controllers/OrderController.php#raw-sql",
                "verification": {
                    "repo_target_id": "app-api",
                    "file_path": "app/Http/Controllers/OrderController.php",
                    "start_line": 1,
                    "end_line": 142,
                    "dataflow_summary": "Request $id flows directly into DB::select raw SQL.",
                    "preconditions": [long_precond]
                }
            }),
        )
        .await;
    assert!(
        !prop_res.is_error,
        "Greybox StaticCodeProof with empty artifact_hashes under external_intel failed: {}",
        prop_res.content
    );
    let st = store.read_arc().unwrap();
    let f = st.findings.get("finding-gb-sqli-1").unwrap();
    assert!(
        !f.artifact_hashes.is_empty(),
        "Auto-materialized code-slice+json hash must be attached to finding"
    );
    if let VerificationSpec::StaticCodeProof {
        start_line,
        end_line,
        preconditions,
        ..
    } = &f.verification
    {
        assert!(*end_line - *start_line < 120, "Span must be clamped to <= 120 lines");
        assert!(preconditions[0].len() <= 160, "Precondition must be clipped to <= 160 bytes");
    } else {
        panic!("Expected StaticCodeProof");
    }

    // 2. Append a second instance via `append_to_finding_id` with `artifact_hashes: []` -> must succeed!
    let append_res = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-gb-sqli-2",
                "append_to_finding_id": "finding-gb-sqli-1",
                "title": "Second raw SQL sink in OrderController",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "repo:app-api/app/Http/Controllers/OrderController.php",
                "summary": "Second raw SQL concatenation.",
                "impact": "Full database disclosure.",
                "artifact_hashes": [],
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "app-api",
                    "file_path": "app/Http/Controllers/OrderController.php",
                    "start_line": 10,
                    "end_line": 30,
                    "dataflow_summary": "Second $id concatenated into raw query."
                }
            }),
        )
        .await;
    assert!(
        !append_res.is_error,
        "Appended StaticCodeProof instance with empty artifact_hashes failed: {}",
        append_res.content
    );

    // 3. Absent host binary in `harness_command` must be rejected early with actionable message.
    let bad_harness = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-bad-bin",
                "title": "Harness with missing binary",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": "repo:app-api/app/Http/Controllers/OrderController.php",
                "summary": "Test missing binary check.",
                "impact": "Test.",
                "artifact_hashes": [],
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "app-api",
                    "file_path": "app/Http/Controllers/OrderController.php",
                    "start_line": 1,
                    "end_line": 10,
                    "dataflow_summary": "test",
                    "harness_command": "definitely_nonexistent_runtime_xyz_999 -e '1'",
                    "expect_harness_stdout_contains": "1"
                }
            }),
        )
        .await;
    assert!(
        bad_harness.is_error && bad_harness.content.contains("definitely_nonexistent_runtime_xyz_999"),
        "Missing host runtime binary in harness_command must be rejected: {}",
        bad_harness.content
    );

    // 4. `complete_intent(disposition="business_rule_verified")` on a `repo:*` intent without
    //    on-wire HTTP artifacts must settle cleanly via auto-materialized code-slice artifact.
    let settle_res = exec
        .execute(
            &w_ctx,
            "complete_intent",
            json!({
                "intent_id": "int-wb-1",
                "disposition": "business_rule_verified",
                "summary": "Verified controller guard logic in source.",
                "takeaway": "OrderController inspected."
            }),
        )
        .await;
    assert!(
        !settle_res.is_error,
        "repo:* intent settlement with business_rule_verified failed: {}",
        settle_res.content
    );
}

#[tokio::test]
async fn v4_6_8_framework_v2_indexing_micro_peek_and_goal_sizing_gates() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_php = tmp.path().join("laravel-be");
    let repo_vue = tmp.path().join("vue-fe");
    std::fs::create_dir_all(repo_php.join("app/Http/Controllers/Backend")).unwrap();
    std::fs::create_dir_all(repo_vue.join("src/views")).unwrap();

    std::fs::write(
        repo_php.join("composer.json"),
        r#"{"require":{"laravel/framework":"^10.0"}}"#,
    )
    .unwrap();

    // 3 sibling Backend controllers: 2 guarded with `use-controller`, 1 missing guard + SQL/upload sinks!
    let pad = "    // padding line for >2400 bytes file size verification\n".repeat(45);
    std::fs::write(
        repo_php.join("app/Http/Controllers/Backend/UsersController.php"),
        format!(
            "<?php\nclass UsersController {{\n    public function __construct() {{ $this->middleware('use-controller'); }}\n    public function index() {{ return []; }}\n{pad}}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        repo_php.join("app/Http/Controllers/Backend/RolesController.php"),
        format!(
            "<?php\nclass RolesController {{\n    public function __construct() {{ $this->middleware('use-controller'); }}\n    public function index() {{ return []; }}\n{pad}}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        repo_php.join("app/Http/Controllers/Backend/ImportController.php"),
        format!(
            "<?php\nclass ImportController {{\n    public function import($request) {{\n        $file = $request->file('sheet');\n        $rows = DB::select(\"SELECT * FROM items WHERE name = '\" . $request->input('q') . \"'\");\n        return $rows;\n    }}\n{pad}}}\n"
        ),
    )
    .unwrap();

    // Vue frontend repo with `v-html` sink
    std::fs::write(
        repo_vue.join("package.json"),
        r#"{"dependencies":{"vue":"^3.4.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        repo_vue.join("src/views/NoticeView.vue"),
        "<template>\n  <div v-html=\"noticeHtml\"></div>\n</template>\n<script>\nexport default { name: 'NoticeView' };\n</script>\n",
    )
    .unwrap();

    let (store, broker) = make_broker(&tmp.path().join("case-v2-idx"));
    let st = store
        .open_case(
            "case-v2-idx",
            "v2 indexing test",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://qa.example.test".into(),
                    notes: None,
                },
                TargetSpec::RepoPath {
                    id: "laravel-be".into(),
                    path: repo_php.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                },
                TargetSpec::RepoPath {
                    id: "vue-fe".into(),
                    path: repo_vue.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let prof_php = broker
        .build_or_load_whitebox_profile(&st, "laravel-be")
        .unwrap();
    assert_eq!(prof_php.schema_version, 2);
    assert_eq!(prof_php.controllers_total, 3);
    assert!(
        prof_php.sink_files_by_class.contains_key("file_upload"),
        "Laravel `->file(` must be indexed under `file_upload`: {:?}",
        prof_php.sink_files_by_class
    );
    assert!(
        prof_php.sink_files_by_class.contains_key("sql"),
        "Laravel `DB::select` concat must be indexed under `sql`: {:?}",
        prof_php.sink_files_by_class
    );
    assert!(
        prof_php.guard_anomalies.iter().any(|a| {
            a.outlier_location.contains("ImportController.php")
                && a.missing_guard == "rbac_role_guard"
        }),
        "Missing sibling `use-controller` guard on ImportController must be flagged: {:?}",
        prof_php.guard_anomalies
    );

    let prof_vue = broker
        .build_or_load_whitebox_profile(&st, "vue-fe")
        .unwrap();
    assert!(prof_vue.frameworks.contains(&"Vue".to_string()));
    assert!(prof_vue.entry_points_total >= 1);
    assert!(
        prof_vue.sink_files_by_class.contains_key("xss_dom"),
        "Vue `v-html` must be indexed under `xss_dom`: {:?}",
        prof_vue.sink_files_by_class
    );
    assert_eq!(SinkClass::parse_opt(Some("xss_dom")), Some(SinkClass::XssDom));
    assert_eq!(
        SinkClass::parse_opt(Some("file_upload")),
        Some(SinkClass::FileUpload)
    );

    // Micro-peek test: reading only lines 1..10 (<40 lines && <1200 bytes) of >2400B controller
    // must NOT count it as inspected yet!
    let _ = broker
        .fs_read(
            "repo:laravel-be/app/Http/Controllers/Backend/ImportController.php",
            Some(1),
            Some(10),
        )
        .unwrap();
    let cov_after_peek = broker.compute_whitebox_coverage(&st);
    assert_eq!(
        cov_after_peek.controllers_inspected, 0,
        "10-line header micro-peek on >2400B file must NOT inflate controller coverage"
    );

    // Goal completion gate must reject premature closure of XSS / injection / authz goals!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strat-1".into(),
        ..ToolContext::default()
    };
    let xss_close = exec
        .execute(
            &strat_ctx,
            "upsert_goal",
            json!({
                "id": "goal-xss-render-sinks",
                "title": "Audit Vue XSS render sinks",
                "status": "completed"
            }),
        )
        .await;
    assert!(
        xss_close.is_error && xss_close.content.contains("NoticeView.vue"),
        "XSS goal completion must be rejected while NoticeView.vue is unread: {}",
        xss_close.content
    );

    // Pure live HTTP goal MUST NOT be blocked by whitebox coverage gate.
    let live_close = exec
        .execute(
            &strat_ctx,
            "upsert_goal",
            json!({
                "id": "goal-live-tls-check",
                "title": "Verify staging TLS headers",
                "target": "https://qa.example.test",
                "status": "completed"
            }),
        )
        .await;
    assert!(
        !live_close.is_error,
        "Pure live HTTP goal should not be blocked by whitebox gate: {}",
        live_close.content
    );

    // Reading >= 40 lines of ImportController promotes it into `inspected`!
    let _ = broker
        .fs_read(
            "repo:laravel-be/app/Http/Controllers/Backend/ImportController.php",
            Some(1),
            Some(45),
        )
        .unwrap();
    let cov_after_deep = broker.compute_whitebox_coverage(&st);
    assert_eq!(cov_after_deep.controllers_inspected, 1);

    // Whitebox slice sizing guard: packing >= 5 controllers into one `repo:*` intent is rejected!
    let oversized = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-oversized-wb",
                "title": "Audit 5 controllers at once",
                "description": "Audit AController.php, BController.php, CController.php, DController.php, EController.php",
                "kind": "module_map",
                "target": "repo:laravel-be/app/Http/Controllers/Backend"
            }),
        )
        .await;
    assert!(
        oversized.is_error && oversized.content.contains("Whitebox Slice Sizing Guard"),
        "Packing >= 5 controllers into one repo:* intent must be rejected: {}",
        oversized.content
    );
}

#[test]
fn v4_6_8_orphan_zero_ver_and_tier1_pending_review_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("r1");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("a.php"), "<?php echo $_GET['x']; ?>\n").unwrap();

    let (store, _broker) = make_broker(&tmp.path().join("case-orphan-ver"));
    store
        .open_case(
            "case-orphan-ver",
            "orphan verifier recovery",
            vec![TargetSpec::RepoPath {
                id: "r1".into(),
                path: repo.to_string_lossy().into_owned(),
                commit: None,
                bound_web_origin: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let mk_finding = |id: &str| Finding {
        id: id.into(),
        title: id.into(),
        class: FindingClass::CrossSiteScripting,
        severity_candidate: SeverityCandidate::High,
        cwe: None,
        target: "repo:r1/a.php".into(),
        summary: "s".into(),
        impact: "i".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::new(),
        verification: VerificationSpec::StaticCodeProof {
            repo_target_id: "r1".into(),
            commit: None,
            file_path: "a.php".into(),
            start_line: 1,
            end_line: 1,
            dataflow_summary: "GET x -> echo".into(),
            harness_command: None,
            expect_harness_stdout_contains: None,
            trace_spans: Vec::new(),
            preconditions: Vec::new(),
        },
        status: FindingStatus::Candidate,
        proposed_by: "w-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: Some(SeverityCandidate::High),
        claim_kind: Some(holmes_kernel::FindingClaimKind::Read),
        attempt_id: None,
        claim: None,
    };

    // 1. Orphan Candidate (`ver=0:none`) proposed BEFORE `mission_started_rev` with a stale
    //    crash-persisted `dispatched_verifier_specs` token!
    store
        .propose_finding(ActorRole::Worker, "w-1", mk_finding("f-orphan-zero"))
        .unwrap();
    // 2. Candidate stuck in `Tier1ReplayedPendingReview` due to `tier2_blind_judge error`.
    store
        .propose_finding(ActorRole::Worker, "w-1", mk_finding("f-pending-judge"))
        .unwrap();
    let spec_hash = store
        .read_arc()
        .unwrap()
        .findings
        .get("f-pending-judge")
        .unwrap()
        .verification
        .canonical_hash();
    let ver_art = store
        .store_artifact(
            ActorRole::Verifier,
            "ver-1",
            "application/json",
            "verify:f-pending-judge",
            br#"{"tier1_passed_before_judge":true}"#,
        )
        .unwrap();
    store
        .verify_finding(
            ActorRole::Verifier,
            "ver-1",
            VerificationReceipt {
                id: "ver-rec-1".into(),
                finding_id: "f-pending-judge".into(),
                verifier_id: "ver-1".into(),
                verifier_model: None,
                outcome: VerificationOutcome::Tier1ReplayedPendingReview,
                summary: "Stage-1 passed [tier1_replayed_pending_review: tier2_blind_judge error on 2nd attempt: timeout]".into(),
                artifact_hashes: BTreeSet::from([ver_art.hash]),
                verification_hash: Some(spec_hash.clone()),
                claim_hash: None,
                repair_hint: None,
                max_severity: None,
                assurance_level: None,
                verified_at_ms: holmes_kernel::unix_millis(),
                expired: false,
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    let orphan_hash = st
        .findings
        .get("f-orphan-zero")
        .unwrap()
        .verification
        .canonical_hash();

    let mut cursors = GraphCursors {
        mission_started_rev: st.revision + 10, // older than restart watermark!
        dispatched_verifier_specs: BTreeMap::from([("f-orphan-zero".into(), orphan_hash)]),
        ..GraphCursors::default()
    };

    // Startup reconciliation prunes the unfulfilled `f-orphan-zero` token!
    assert!(prune_unfulfilled_dispatched_verifiers(&mut cursors, &st));
    assert!(!cursors.dispatched_verifier_specs.contains_key("f-orphan-zero"));

    // E3 immediately picks up BOTH `f-orphan-zero` AND `f-pending-judge`!
    let targets =
        evaluate_e3_pending_verification(&st, true, &TopologyInflight::default(), &cursors);
    let keys: BTreeSet<String> = targets.into_iter().map(|t| t.key).collect();
    assert!(
        keys.contains("f-orphan-zero"),
        "Crash-orphaned ver=0:none Candidate must re-enter E3: {keys:?}"
    );
    assert!(
        keys.contains("f-pending-judge"),
        "Tier1ReplayedPendingReview judge-error Candidate must re-enter E3 for bounded recovery: {keys:?}"
    );
}
