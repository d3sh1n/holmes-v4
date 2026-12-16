//! Multi-format report generator: SRC-grade Markdown (with inline redacted HTTP/Shell packets),
//! consolidated AssetProgram reports, JSON, and SARIF 2.1.0.

pub use holmes_kernel::redact::{is_sensitive_header_name, mask_header_value, mask_token_atom};
use holmes_kernel::{
    AssetProgram, CaseState, CaseStore, Finding, FindingGranularity, FindingStatus,
    InstanceVerificationStatus, SeverityCandidate, VerificationAssurance, VerificationOutcome,
    VerificationSpec, harvest_case_vault_secret_literals,
    redact::{
        redact_inline_credentials_in_text as kernel_redact_inline, redact_with_extra_secrets,
        scrub_extra_secrets, scrub_extra_secrets_in_value,
    },
};
use holmes_runtime::redaction::harvest_artifact_secret_literals as harvest_from_store;
use serde_json::{Value, json};

fn harvest_artifact_secret_literals(
    store: Option<&CaseStore>,
    hashes: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let Some(st) = store else {
        return Vec::new();
    };
    let mut literals = harvest_from_store(st, hashes);
    for v_lit in harvest_case_vault_secret_literals(st.directory(), 6) {
        if !literals.contains(&v_lit) {
            literals.push(v_lit);
        }
    }
    literals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    literals
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ReportExportOptions {
    /// When false (default), sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API keys)
    /// and inline bearer/cookie tokens are masked before export (`#6`).
    pub include_secrets: bool,
    /// When false (default), `FindingStatus::Rejected` entries are excluded across Markdown, JSON,
    /// and SARIF reports (`#6`).
    pub include_rejected: bool,
    /// When true (default false), strictly filter exported findings across every report format to
    /// `FindingStatus::Verified | FindingStatus::Signed` (`#15`).
    pub verified_only: bool,
}

impl ReportExportOptions {
    #[inline]
    pub fn includes_finding(self, f: &Finding) -> bool {
        if self.verified_only {
            matches!(f.status, FindingStatus::Verified | FindingStatus::Signed)
        } else {
            self.include_rejected || f.status != FindingStatus::Rejected
        }
    }
}

/// Returns `Some(expired)` when `f` is a `Candidate` finding awaiting or expired on an
/// asynchronous out-of-band callback (`VerificationOutcome::PendingAsyncOob`, `14.4`).
pub fn pending_or_expired_async_oob_state(f: &Finding) -> Option<bool> {
    if f.status != FindingStatus::Candidate {
        return None;
    }
    let last = f.verifications.last()?;
    (last.outcome == VerificationOutcome::PendingAsyncOob).then_some(last.expired)
}

fn is_falsified_candidate(f: &Finding) -> bool {
    f.status == FindingStatus::Rejected
        || (f.status == FindingStatus::Candidate
            && pending_or_expired_async_oob_state(f).is_none()
            && f.verifications
                .last()
                .is_some_and(|r| r.outcome == VerificationOutcome::Falsified))
}

fn scrub_harvested_literals(text: String, literals: &[String]) -> String {
    scrub_extra_secrets(text, literals)
}

fn scrub_harvested_literals_in_value(val: &mut Value, literals: &[String]) {
    scrub_extra_secrets_in_value(val, literals);
}

pub fn redact_inline_credentials_in_text(raw: &str) -> String {
    kernel_redact_inline(raw)
}

pub fn redact_report_text_with_secrets(raw: &str, extra_secrets: &[String]) -> String {
    redact_with_extra_secrets(raw, extra_secrets)
}

fn redact_for_case_report(
    raw: &str,
    store: Option<&CaseStore>,
    artifact_hashes: &std::collections::BTreeSet<String>,
    include_secrets: bool,
) -> String {
    if include_secrets {
        return raw.to_string();
    }
    let harvested = harvest_artifact_secret_literals(store, artifact_hashes);
    scrub_harvested_literals(
        redact_report_text_with_secrets(&redact_inline_credentials_in_text(raw), &harvested),
        &harvested,
    )
}

pub fn serialize_verification_for_export(spec: &VerificationSpec, include_secrets: bool) -> Value {
    let mut val = serde_json::to_value(spec).unwrap_or(Value::Null);
    if include_secrets {
        return val;
    }
    if let Some(obj) = val.as_object_mut() {
        for hdr_field in ["headers", "negative_control_headers"] {
            if let Some(hmap) = obj.get_mut(hdr_field).and_then(Value::as_object_mut) {
                let keys: Vec<String> = hmap.keys().cloned().collect();
                for k in keys {
                    if let Some(raw_v) = hmap.get(&k).and_then(Value::as_str).map(ToOwned::to_owned)
                    {
                        let next_v = if is_sensitive_header_name(&k) {
                            mask_header_value(&k, &raw_v)
                        } else {
                            redact_inline_credentials_in_text(&raw_v)
                        };
                        hmap.insert(k.clone(), Value::String(next_v));
                    }
                }
            }
        }
        for txt_field in [
            "url",
            "start_url",
            "negative_control_url",
            "body",
            "negative_control_body",
            "expect_body_contains",
            "expect_header_contains",
            "negative_control_must_not_contain",
            "negative_control_must_not_contain_header",
            "expect_dom_or_cookie",
            "expect_stdout_contains",
            "expect_stderr_contains",
            "command",
            "harness_command",
            "runner_command",
            "dataflow_summary",
        ] {
            if let Some(raw_s) = obj
                .get(txt_field)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            {
                obj.insert(
                    txt_field.into(),
                    Value::String(redact_inline_credentials_in_text(&raw_s)),
                );
            }
        }
        for arr_field in [
            "args",
            "steps",
            "setup_steps",
            "race_requests",
            "verify_steps",
            "trigger_steps",
            "witness_steps",
        ] {
            if let Some(arr) = obj.get_mut(arr_field).and_then(Value::as_array_mut) {
                for elem in arr.iter_mut() {
                    if let Some(raw_s) = elem.as_str().map(ToOwned::to_owned) {
                        *elem = Value::String(redact_inline_credentials_in_text(&raw_s));
                    } else if let Some(step_obj) = elem.as_object_mut() {
                        if let Some(hmap) =
                            step_obj.get_mut("headers").and_then(Value::as_object_mut)
                        {
                            let keys: Vec<String> = hmap.keys().cloned().collect();
                            for k in keys {
                                if let Some(raw_v) =
                                    hmap.get(&k).and_then(Value::as_str).map(ToOwned::to_owned)
                                {
                                    let next_v = if is_sensitive_header_name(&k) {
                                        mask_header_value(&k, &raw_v)
                                    } else {
                                        redact_inline_credentials_in_text(&raw_v)
                                    };
                                    hmap.insert(k.clone(), Value::String(next_v));
                                }
                            }
                        }
                        for step_txt in [
                            "url",
                            "body",
                            "expect_body_contains",
                            "expect_body_not_contains",
                            "expect_header_contains",
                        ] {
                            if let Some(raw_s) = step_obj
                                .get(step_txt)
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                            {
                                step_obj.insert(
                                    step_txt.into(),
                                    Value::String(redact_inline_credentials_in_text(&raw_s)),
                                );
                            }
                        }
                    }
                }
            }
        }
        if let VerificationSpec::AsyncOob { trigger_spec, .. } = spec {
            obj.insert(
                "trigger_spec".into(),
                serialize_verification_for_export(trigger_spec, false),
            );
        }
        if let Some(step_obj) = obj
            .get_mut("negative_control_step")
            .and_then(Value::as_object_mut)
        {
            if let Some(hmap) = step_obj.get_mut("headers").and_then(Value::as_object_mut) {
                let keys: Vec<String> = hmap.keys().cloned().collect();
                for k in keys {
                    if let Some(raw_v) = hmap.get(&k).and_then(Value::as_str).map(ToOwned::to_owned)
                    {
                        let next_v = if is_sensitive_header_name(&k) {
                            mask_header_value(&k, &raw_v)
                        } else {
                            redact_inline_credentials_in_text(&raw_v)
                        };
                        hmap.insert(k, Value::String(next_v));
                    }
                }
            }
            for step_txt in [
                "url",
                "body",
                "expect_body_contains",
                "expect_body_not_contains",
                "expect_header_contains",
            ] {
                if let Some(raw_s) = step_obj
                    .get(step_txt)
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                {
                    step_obj.insert(
                        step_txt.into(),
                        Value::String(redact_inline_credentials_in_text(&raw_s)),
                    );
                }
            }
        }
    }
    val
}

fn collect_all_finding_artifact_hashes(f: &Finding) -> std::collections::BTreeSet<String> {
    let mut all = f.artifact_hashes.clone();
    for inst in &f.instances {
        all.extend(inst.artifact_hashes.iter().cloned());
    }
    all
}

fn instance_status_label(s: InstanceVerificationStatus) -> &'static str {
    match s {
        InstanceVerificationStatus::Verified => "VERIFIED",
        InstanceVerificationStatus::Unverified => "UNVERIFIED",
        InstanceVerificationStatus::NeedsRepair => "NEEDS_REPAIR",
        InstanceVerificationStatus::Falsified => "FALSIFIED",
    }
}

pub fn finding_for_json_export(f: &Finding, include_secrets: bool) -> Value {
    finding_for_json_export_with_store(f, None, include_secrets)
}

pub fn finding_for_json_export_with_store(
    f: &Finding,
    store: Option<&CaseStore>,
    include_secrets: bool,
) -> Value {
    let mut val = serde_json::to_value(f).unwrap_or(Value::Null);
    if !include_secrets && let Some(obj) = val.as_object_mut() {
        let all_hashes = collect_all_finding_artifact_hashes(f);
        let harvested = harvest_artifact_secret_literals(store, &all_hashes);
        for str_field in ["title", "target", "summary", "impact", "remediation"] {
            if let Some(raw_s) = obj
                .get(str_field)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            {
                let redacted =
                    scrub_harvested_literals(redact_inline_credentials_in_text(&raw_s), &harvested);
                obj.insert(str_field.into(), Value::String(redacted));
            }
        }
        if let Some(verifs) = obj.get_mut("verifications").and_then(Value::as_array_mut) {
            for v in verifs.iter_mut() {
                if let Some(vobj) = v.as_object_mut() {
                    for vfield in ["summary", "repair_hint"] {
                        if let Some(raw_v) = vobj
                            .get(vfield)
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                        {
                            let redacted = scrub_harvested_literals(
                                redact_inline_credentials_in_text(&raw_v),
                                &harvested,
                            );
                            vobj.insert(vfield.into(), Value::String(redacted));
                        }
                    }
                }
            }
        }
        if let Some(sobj) = obj.get_mut("signoff").and_then(Value::as_object_mut)
            && let Some(r) = sobj
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        {
            let redacted =
                scrub_harvested_literals(redact_inline_credentials_in_text(&r), &harvested);
            sobj.insert("reason".into(), Value::String(redacted));
        }
        let mut spec_val = serialize_verification_for_export(&f.verification, false);
        scrub_harvested_literals_in_value(&mut spec_val, &harvested);
        obj.insert("verification".into(), spec_val);

        if let Some(inst_arr) = obj.get_mut("instances").and_then(Value::as_array_mut) {
            for (idx, inst_val) in inst_arr.iter_mut().enumerate() {
                let Some(iobj) = inst_val.as_object_mut() else {
                    continue;
                };
                for inst_field in ["location", "symptom"] {
                    if let Some(raw_s) = iobj
                        .get(inst_field)
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                    {
                        let redacted = scrub_harvested_literals(
                            redact_inline_credentials_in_text(&raw_s),
                            &harvested,
                        );
                        iobj.insert(inst_field.into(), Value::String(redacted));
                    }
                }
                if let Some(iverifs) = iobj.get_mut("verifications").and_then(Value::as_array_mut) {
                    for iv in iverifs.iter_mut() {
                        if let Some(ivobj) = iv.as_object_mut() {
                            for ivfield in ["summary", "repair_hint"] {
                                if let Some(raw_v) = ivobj
                                    .get(ivfield)
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned)
                                {
                                    let redacted = scrub_harvested_literals(
                                        redact_inline_credentials_in_text(&raw_v),
                                        &harvested,
                                    );
                                    ivobj.insert(ivfield.into(), Value::String(redacted));
                                }
                            }
                        }
                    }
                }
                if let Some(orig_inst) = f.instances.get(idx)
                    && let Some(ref ispec) = orig_inst.verification
                {
                    let mut ispec_val = serialize_verification_for_export(ispec, false);
                    scrub_harvested_literals_in_value(&mut ispec_val, &harvested);
                    iobj.insert("verification".into(), ispec_val);
                }
            }
        }
    }
    if let Some(obj) = val.as_object_mut()
        && let Some(assurance) = finding_verification_assurance(f)
    {
        obj.insert(
            "assurance_level".into(),
            serde_json::to_value(assurance).unwrap_or(Value::Null),
        );
        obj.insert(
            "verification_level".into(),
            Value::String(assurance_report_label(assurance).to_string()),
        );
    }
    val
}

pub fn markdown_report(state: &CaseState) -> String {
    markdown_report_with_options(state, None, ReportExportOptions::default())
}

pub fn render_markdown_report(state: &CaseState) -> String {
    markdown_report(state)
}

pub fn markdown_report_with_store(state: &CaseState, store: Option<&CaseStore>) -> String {
    markdown_report_with_options(state, store, ReportExportOptions::default())
}

pub fn markdown_report_with_options(
    state: &CaseState,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Holmes v4 Security Research Report — `{}`\n\n",
        state.case_id
    ));
    if let Some(pid) = &state.program_id {
        out.push_str(&format!("- **Asset Program**: `{pid}`\n"));
    }
    out.push_str(&format!("- **Objective**: {}\n", state.objective));
    out.push_str(&format!(
        "- **Ledger Revision**: r{} (`{}`)\n",
        state.revision,
        &state.head_hash[..16.min(state.head_hash.len())]
    ));
    out.push_str(&format!("- **State**: `{:?}`\n", state.operational_state));
    out.push_str(&format!(
        "- **Targets**: {}\n",
        state.targets.keys().cloned().collect::<Vec<_>>().join(", ")
    ));
    out.push_str(&format!(
        "- **Credential Redaction**: {}\n",
        if opts.include_secrets {
            "DISABLED (`include_secrets=true` — contains live session material)"
        } else {
            "ENABLED (sensitive headers & tokens masked)"
        }
    ));
    if opts.verified_only {
        out.push_str("- **Finding Filter**: VERIFIED / SIGNED ONLY (`verified_only=true`)\n");
    }
    let audit = state.completion_audit();
    let pending_oob_all: Vec<(&Finding, bool)> = state
        .findings
        .values()
        .filter_map(|f| pending_or_expired_async_oob_state(f).map(|exp| (f, exp)))
        .collect();
    let pending_oob_active_count = pending_oob_all.iter().filter(|(_, exp)| !*exp).count();
    let expired_oob_count = pending_oob_all.iter().filter(|(_, exp)| *exp).count();
    let active_findings: Vec<&Finding> = state
        .findings
        .values()
        .filter(|f| opts.includes_finding(f) && pending_or_expired_async_oob_state(f).is_none())
        .collect();
    out.push_str(&format!(
        "- **Stats**: {} executions · {} immutable artifacts · {} primitives · {} findings\n",
        state.executions.len(),
        state.artifacts.len(),
        state.primitives.len(),
        active_findings.len()
    ));
    out.push_str(&format!(
        "- **Static / Grey-Box Candidate Audit**: `raw_static_candidates_count`: {} · `verified_static_candidates_count`: {} · `unexamined_static_candidates_count`: {}\n",
        audit.raw_static_candidates_count,
        audit.verified_static_candidates_count,
        audit.unexamined_static_candidates_count
    ));
    if !pending_oob_all.is_empty() {
        out.push_str(&format!(
            "- **Async OOB Verification Status**: {} pending callback · {} expired without callback (strictly excluded from Verified/Signed and Falsified tables)\n",
            pending_oob_active_count, expired_oob_count
        ));
    }
    out.push('\n');

    out.push_str("## Findings\n\n");
    if active_findings.is_empty() {
        out.push_str("_No findings recorded._\n");
    } else {
        let mut findings = active_findings;
        findings.sort_by_key(|f| (f.severity_candidate, f.id.clone()));

        for f in findings {
            render_finding_markdown(&mut out, f, store, opts);
        }
    }

    if !opts.verified_only && !pending_oob_all.is_empty() {
        out.push_str("\n## Pending / Expired Async OOB\n\n");
        out.push_str("| ID | Status | Target | Severity | Class | Summary |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
        let mut sorted_oob = pending_oob_all;
        sorted_oob.sort_by_key(|(f, _)| (f.severity_candidate, f.id.clone()));
        for (f, is_expired) in &sorted_oob {
            let all_hashes = collect_all_finding_artifact_hashes(f);
            let target_red =
                redact_for_case_report(&f.target, store, &all_hashes, opts.include_secrets)
                    .replace('|', "\\|")
                    .replace('\n', " ");
            let title_red =
                redact_for_case_report(&f.title, store, &all_hashes, opts.include_secrets)
                    .replace('|', "\\|")
                    .replace('\n', " ");
            let oob_state_lbl = if *is_expired {
                "EXPIRED_ASYNC_OOB"
            } else {
                "PENDING_ASYNC_OOB"
            };
            out.push_str(&format!(
                "| `{}` | `{oob_state_lbl}` | `{target_red}` | `{:?}` | `{:?}` | {title_red} |\n",
                f.id, f.severity_candidate, f.class
            ));
        }
        out.push('\n');
        for (f, _) in sorted_oob {
            render_finding_markdown(&mut out, f, store, opts);
        }
    }

    if !state.risk_coverage.is_empty() {
        render_risk_coverage_markdown(&mut out, state, store, opts);
    }
    if !state.deferred_directions.is_empty() {
        out.push_str("\n## 被搁置方向 (Deferred & Stalled Directions)\n\n");
        let empty_hashes = std::collections::BTreeSet::new();
        for d in state.deferred_directions.values() {
            let status_tag = if d.resolved {
                "resolved"
            } else {
                d.kind.as_str()
            };
            let ws =
                redact_for_case_report(&d.workstream, store, &empty_hashes, opts.include_secrets);
            let rsn = redact_for_case_report(&d.reason, store, &empty_hashes, opts.include_secrets);
            let scp = redact_for_case_report(
                &d.affected_scope,
                store,
                &empty_hashes,
                opts.include_secrets,
            );
            out.push_str(&format!(
                "- **[{} / {}]** {} — 原因：{}；影响范围：{}\n",
                d.kind.zh_label(),
                status_tag,
                ws,
                rsn,
                scp
            ));
        }
    }
    out
}

fn render_risk_coverage_markdown(
    out: &mut String,
    state: &CaseState,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) {
    out.push_str("\n## Risk Coverage Matrix & Unexamined Boundaries\n\n");
    out.push_str("| Surface | Risk Area | Outcome | Evidence | Notes |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for entry in state.risk_coverage.values() {
        let surface = redact_for_case_report(
            &entry.surface_key,
            store,
            &entry.artifact_hashes,
            opts.include_secrets,
        )
        .replace('|', "\\|")
        .replace('\n', " ");
        let reason = redact_for_case_report(
            &entry.reason,
            store,
            &entry.artifact_hashes,
            opts.include_secrets,
        )
        .replace('|', "\\|")
        .replace('\n', " ");
        let outcome_str = serde_json::to_value(entry.outcome)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| format!("{:?}", entry.outcome));
        let ev_str = if entry.artifact_hashes.is_empty() {
            "-".to_string()
        } else {
            entry
                .artifact_hashes
                .iter()
                .take(3)
                .map(|h| format!("`{}`", &h[..12.min(h.len())]))
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "| `{surface}` | `{}` | `{outcome_str}` | {ev_str} | {reason} |\n",
            entry.risk_area
        ));
    }

    let summary = holmes_agent::build_risk_coverage_summary_json(state, None);
    if let Some(unexamined) = summary
        .get("high_value_unexamined")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        out.push_str("\n### Unexamined High-Value Surfaces\n\n");
        let empty_hashes = std::collections::BTreeSet::new();
        for item in unexamined {
            let sk = item
                .get("surface_key")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let redacted_sk =
                redact_for_case_report(sk, store, &empty_hashes, opts.include_secrets);
            let areas: Vec<&str> = item
                .get("unexamined_risk_areas")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            out.push_str(&format!(
                "- `{redacted_sk}` — unexamined risk areas: {}\n",
                areas.join(", ")
            ));
        }
    }
}

pub fn program_markdown_report(
    program: &AssetProgram,
    child_cases: &[(CaseState, CaseStore)],
) -> String {
    program_markdown_report_with_options(program, child_cases, ReportExportOptions::default())
}

pub fn program_markdown_report_with_options(
    program: &AssetProgram,
    child_cases: &[(CaseState, CaseStore)],
    opts: ReportExportOptions,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Asset Security Assessment Report — 🏢 {} (`{}`)\n\n",
        program.name, program.id
    ));
    if !program.description.is_empty() {
        out.push_str(&format!("- **Description**: {}\n", program.description));
    }
    out.push_str(&format!(
        "- **Authorized Asset Scope ({})**: {}\n",
        program.targets.len(),
        program
            .targets
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "- **Mounted Specialist Cases ({})**: {}\n",
        child_cases.len(),
        child_cases
            .iter()
            .map(|(s, _)| format!("`{}`", s.case_id))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "- **Shared Knowledge**: {} ProductModels · {} Invariants · {} Primitives · {} DeadEnds\n",
        program.product_models.len(),
        program.invariants.len(),
        program.primitives.len(),
        program.dead_ends.len()
    ));
    if opts.verified_only {
        out.push_str("- **Finding Filter**: VERIFIED / SIGNED ONLY (`verified_only=true`)\n");
    }
    let (mut prog_raw_static, mut prog_ver_static, mut prog_unex_static) = (0usize, 0usize, 0usize);
    let (mut prog_pending_oob, mut prog_expired_oob) = (0usize, 0usize);
    for (s, _) in child_cases {
        let ca = s.completion_audit();
        prog_raw_static += ca.raw_static_candidates_count;
        prog_ver_static += ca.verified_static_candidates_count;
        prog_unex_static += ca.unexamined_static_candidates_count;
        for f in s.findings.values() {
            if let Some(exp) = pending_or_expired_async_oob_state(f) {
                if exp {
                    prog_expired_oob += 1;
                } else {
                    prog_pending_oob += 1;
                }
            }
        }
    }
    out.push_str(&format!(
        "- **Static / Grey-Box Candidate Audit**: `raw_static_candidates_count`: {prog_raw_static} · `verified_static_candidates_count`: {prog_ver_static} · `unexamined_static_candidates_count`: {prog_unex_static}\n"
    ));
    if prog_pending_oob > 0 || prog_expired_oob > 0 {
        out.push_str(&format!(
            "- **Async OOB Verification Status**: {prog_pending_oob} pending callback · {prog_expired_oob} expired without callback (excluded from Consolidated Findings)\n"
        ));
    }
    out.push('\n');

    let total_findings: usize = child_cases
        .iter()
        .map(|(s, _)| {
            s.findings
                .values()
                .filter(|f| {
                    opts.includes_finding(f) && pending_or_expired_async_oob_state(f).is_none()
                })
                .count()
        })
        .sum();
    out.push_str(&format!("## Consolidated Findings ({total_findings})\n\n"));
    if total_findings == 0 {
        out.push_str("_No findings recorded across mounted Cases yet._\n");
    }

    for (state, store) in child_cases {
        let mut findings: Vec<&Finding> = state
            .findings
            .values()
            .filter(|f| opts.includes_finding(f) && pending_or_expired_async_oob_state(f).is_none())
            .collect();
        if findings.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "### Case: `{}` — {}\n\n",
            state.case_id, state.objective
        ));
        findings.sort_by_key(|f| (f.severity_candidate, f.id.clone()));
        for f in findings {
            render_finding_markdown(&mut out, f, Some(store), opts);
        }
    }

    if !opts.verified_only && (prog_pending_oob > 0 || prog_expired_oob > 0) {
        out.push_str("\n## Pending / Expired Async OOB\n\n");
        for (state, store) in child_cases {
            let mut oob_items: Vec<&Finding> = state
                .findings
                .values()
                .filter(|f| pending_or_expired_async_oob_state(f).is_some())
                .collect();
            if oob_items.is_empty() {
                continue;
            }
            oob_items.sort_by_key(|f| (f.severity_candidate, f.id.clone()));
            for f in oob_items {
                render_finding_markdown(&mut out, f, Some(store), opts);
            }
        }
    }
    out
}

fn render_finding_markdown(
    out: &mut String,
    f: &Finding,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) {
    let all_hashes = collect_all_finding_artifact_hashes(f);
    let harvested = if opts.include_secrets {
        Vec::new()
    } else {
        harvest_artifact_secret_literals(store, &all_hashes)
    };
    let maybe_redact = |s: &str| -> String {
        if opts.include_secrets {
            s.to_string()
        } else {
            scrub_harvested_literals(redact_inline_credentials_in_text(s), &harvested)
        }
    };
    out.push_str(&format!(
        "### [{}] {} (`{:?}` / `{:?}`)\n\n",
        status_label(f.status),
        maybe_redact(&f.title),
        f.severity_candidate,
        f.class
    ));
    out.push_str(&format!("- **ID**: `{}`\n", f.id));
    if let Some(assurance) = finding_verification_assurance(f) {
        out.push_str(&format!(
            "- **Verification Level**: `{}`\n",
            assurance_report_label(assurance)
        ));
    }
    out.push_str(&format!("- **Target**: `{}`\n", maybe_redact(&f.target)));
    if let Some(parents) = store
        .and_then(|s| s.read_arc().ok())
        .and_then(|st| st.finding_chained_from.get(&f.id).cloned())
        .filter(|set| !set.is_empty())
    {
        let joined = parents
            .iter()
            .map(|pid| format!("`{pid}`"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("- **Chained From Findings**: {joined}\n"));
    }
    if f.granularity != FindingGranularity::EndpointLogic || f.root_cause_key.is_some() {
        out.push_str(&format!(
            "- **Root-Cause Granularity**: `{:?}`{}\n",
            f.granularity,
            f.root_cause_key
                .as_deref()
                .map(|k| format!(" (`{}`)", maybe_redact(k)))
                .unwrap_or_default()
        ));
    }
    if let Some(ref parent_id) = f.appends_to {
        out.push_str(&format!(
            "- **Pending Append To Signed Finding**: `{parent_id}` (awaiting Operator confirmation)\n"
        ));
    }
    if let Some(cwe) = &f.cwe {
        out.push_str(&format!("- **CWE**: `{cwe}`\n"));
    }
    out.push_str(&format!("- **Summary**: {}\n", maybe_redact(&f.summary)));
    out.push_str(&format!("- **Impact**: {}\n", maybe_redact(&f.impact)));
    if let Some(rem) = &f.remediation {
        out.push_str(&format!("- **Remediation**: {}\n", maybe_redact(rem)));
    }
    out.push_str(&format!(
        "- **Evidence Artifacts**: {}\n",
        f.artifact_hashes
            .iter()
            .map(|h| format!("`{}`", &h[..12.min(h.len())]))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if let VerificationSpec::StaticCodeProof {
        repo_target_id,
        file_path,
        start_line,
        end_line,
        dataflow_summary,
        harness_command,
        trace_spans,
        preconditions,
        ..
    } = &f.verification
    {
        out.push_str("\n#### Code Trace (`StaticCodeProof`)\n\n");
        out.push_str("| Role | Repository | Location | Note |\n");
        out.push_str("| :--- | :--- | :--- | :--- |\n");
        let primary_loc =
            maybe_redact(&format!("{file_path}:{start_line}-{end_line}")).replace('|', "\\|");
        let primary_repo = maybe_redact(repo_target_id).replace('|', "\\|");
        out.push_str(&format!(
            "| `primary` | `{primary_repo}` | `{primary_loc}` | primary anchor |\n"
        ));
        for sp in trace_spans {
            let role = serde_json::to_value(sp.role)
                .ok()
                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                .unwrap_or_else(|| "propagator".to_string());
            let rid = sp
                .repo_target_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(repo_target_id.as_str());
            let loc = maybe_redact(&format!(
                "{}:{}-{}",
                sp.file_path, sp.start_line, sp.end_line
            ))
            .replace('|', "\\|");
            let note = sp
                .note
                .as_deref()
                .map(|n| maybe_redact(n).replace('|', "\\|").replace('\n', " "))
                .unwrap_or_default();
            out.push_str(&format!(
                "| `{role}` | `{}` | `{loc}` | {note} |\n",
                maybe_redact(rid).replace('|', "\\|")
            ));
        }
        if !dataflow_summary.trim().is_empty() {
            out.push_str(&format!(
                "\n- **Dataflow Summary**: {}\n",
                maybe_redact(dataflow_summary.trim())
            ));
        }
        if !preconditions.is_empty() {
            let joined = preconditions
                .iter()
                .map(|p| format!("`{}`", maybe_redact(p)))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("- **Preconditions**: {joined}\n"));
        }
        if let Some(cmd) = harness_command.as_deref().filter(|s| !s.trim().is_empty()) {
            out.push_str(&format!("- **Offline Harness**: `{}`\n", maybe_redact(cmd)));
        }
    }
    if !f.instances.is_empty() {
        out.push_str(&format!(
            "\n#### Affected Instances ({})\n\n",
            f.instances.len()
        ));
        for inst in &f.instances {
            let inst_arts = inst
                .artifact_hashes
                .iter()
                .map(|h| format!("`{}`", &h[..12.min(h.len())]))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!(
                "- **[{}]** `{}` — `{}`: {} (artifacts: {})\n",
                instance_status_label(inst.status),
                inst.id,
                maybe_redact(&inst.location),
                maybe_redact(&inst.symptom),
                inst_arts
            ));
        }
    }

    // Inline raw HTTP Request / Response or Shell PoC packets (redacted by default unless `include_secrets=true`).
    if let Some(st) = store {
        let mut expanded = 0usize;
        for hash in &f.artifact_hashes {
            if expanded >= 3 {
                break;
            }
            let Ok(bytes) = st.read_artifact(hash) else {
                continue;
            };
            let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if let (Some(req), Some(resp)) = (val.get("request"), val.get("response")) {
                expanded += 1;
                let method = req["method"].as_str().unwrap_or("GET");
                let url_str = req["url"].as_str().unwrap_or("/");
                let (raw_path_q, host_hdr) = if let Ok(u) = url::Url::parse(url_str) {
                    let pq = match u.query() {
                        Some(q) => format!("{}?{q}", u.path()),
                        None => u.path().to_string(),
                    };
                    let hh = match u.port() {
                        Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
                        None => u.host_str().unwrap_or("").to_string(),
                    };
                    (pq, hh)
                } else {
                    (url_str.to_string(), String::new())
                };
                let path_q = maybe_redact(&raw_path_q);
                out.push_str(&format!(
                    "\n#### Raw HTTP Evidence (`{}`)\n\n**Request:**\n```http\n{method} {path_q} HTTP/1.1\n",
                    &hash[..12.min(hash.len())]
                ));
                if !host_hdr.is_empty() {
                    out.push_str(&format!("Host: {host_hdr}\n"));
                }
                if let Some(hmap) = req["headers"].as_object() {
                    for (hk, hv) in hmap {
                        if !hk.eq_ignore_ascii_case("host")
                            && let Some(s) = hv.as_str()
                        {
                            let rendered = if !opts.include_secrets && is_sensitive_header_name(hk)
                            {
                                mask_header_value(hk, s)
                            } else {
                                maybe_redact(s)
                            };
                            out.push_str(&format!("{hk}: {rendered}\n"));
                        }
                    }
                }
                if let Some(b) = req
                    .get("body")
                    .or_else(|| req.get("body_preview"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let body_txt = maybe_redact(b);
                    out.push('\n');
                    out.push_str(&body_txt.chars().take(2000).collect::<String>());
                    if !body_txt.ends_with('\n') {
                        out.push('\n');
                    }
                }
                out.push_str("```\n\n**Response:**\n```http\n");
                let status = resp["status"].as_u64().unwrap_or(200);
                out.push_str(&format!("HTTP/1.1 {status}\n"));
                if let Some(hmap) = resp["headers"].as_object() {
                    for (hk, hv) in hmap.iter().take(16) {
                        if let Some(s) = hv.as_str() {
                            let clean = s.replace('\n', "; ");
                            let rendered = if !opts.include_secrets && is_sensitive_header_name(hk)
                            {
                                mask_header_value(hk, &clean)
                            } else {
                                maybe_redact(&clean)
                            };
                            out.push_str(&format!("{hk}: {rendered}\n"));
                        }
                    }
                }
                if !opts.include_secrets
                    && let Some(sc_arr) = resp.get("set_cookies").and_then(Value::as_array)
                {
                    for sc in sc_arr.iter().take(4) {
                        if let Some(s) = sc.as_str()
                            && resp["headers"].as_object().is_none_or(|m| {
                                !m.keys().any(|k| k.eq_ignore_ascii_case("set-cookie"))
                            })
                        {
                            out.push_str(&format!(
                                "Set-Cookie: {}\n",
                                mask_header_value("set-cookie", s)
                            ));
                        }
                    }
                }
                if let Some(b) = resp
                    .get("body")
                    .or_else(|| resp.get("body_preview"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let resp_body_txt = maybe_redact(b);
                    out.push('\n');
                    out.push_str(&resp_body_txt.chars().take(2400).collect::<String>());
                    if !resp_body_txt.ends_with('\n') {
                        out.push('\n');
                    }
                }
                out.push_str("```\n");
            } else if let Some(cmd) = val.get("command").and_then(Value::as_str) {
                expanded += 1;
                let cmd_txt = maybe_redact(cmd);
                let stdout = val["stdout"].as_str().unwrap_or("");
                let stdout_txt = maybe_redact(stdout);
                out.push_str(&format!(
                    "\n#### Command PoC Evidence (`{}`)\n\n```sh\n$ {cmd_txt}\n{}\n```\n",
                    &hash[..12.min(hash.len())],
                    stdout_txt.chars().take(2000).collect::<String>()
                ));
            }
        }
    }

    let mut exported_spec =
        serialize_verification_for_export(&f.verification, opts.include_secrets);
    if !opts.include_secrets {
        scrub_harvested_literals_in_value(&mut exported_spec, &harvested);
    }
    out.push_str("\n#### Verification Specification\n\n```json\n");
    out.push_str(&serde_json::to_string_pretty(&exported_spec).unwrap_or_default());
    out.push_str("\n```\n\n");
    if !f.verifications.is_empty() {
        out.push_str("#### Independent Verification Receipts\n\n");
        for v in &f.verifications {
            out.push_str(&format!(
                "- `{:?}` by `{}` — {}\n",
                v.outcome,
                v.verifier_id,
                maybe_redact(&v.summary)
            ));
        }
        out.push('\n');
    }
    if let Some(s) = &f.signoff {
        out.push_str(&format!(
            "**Operator Sign-Off** (r{}): {} — {}\n\n",
            s.signed_at_revision,
            if s.approved { "APPROVED" } else { "REJECTED" },
            maybe_redact(&s.reason)
        ));
    }
}

pub fn program_json_report_with_options(
    program: &AssetProgram,
    child_cases: &[(CaseState, CaseStore)],
    opts: ReportExportOptions,
) -> String {
    let mut total_findings = 0usize;
    let mut raw_static_candidates_count = 0usize;
    let mut verified_static_candidates_count = 0usize;
    let mut unexamined_static_candidates_count = 0usize;
    let cases: Vec<Value> = child_cases
        .iter()
        .map(|(s, st)| {
            let ca = s.completion_audit();
            raw_static_candidates_count += ca.raw_static_candidates_count;
            verified_static_candidates_count += ca.verified_static_candidates_count;
            unexamined_static_candidates_count += ca.unexamined_static_candidates_count;
            let findings: Vec<Value> = s
                .findings
                .values()
                .filter(|f| {
                    opts.includes_finding(f) && pending_or_expired_async_oob_state(f).is_none()
                })
                .map(|f| finding_for_json_export_with_store(f, Some(st), opts.include_secrets))
                .collect();
            let pending_async_oob_findings: Vec<Value> = if opts.verified_only {
                Vec::new()
            } else {
                s.findings
                    .values()
                    .filter(|f| pending_or_expired_async_oob_state(f).is_some())
                    .map(|f| finding_for_json_export_with_store(f, Some(st), opts.include_secrets))
                    .collect()
            };
            total_findings += findings.len();
            json!({
                "case_id": s.case_id,
                "objective": s.objective,
                "raw_static_candidates_count": ca.raw_static_candidates_count,
                "verified_static_candidates_count": ca.verified_static_candidates_count,
                "unexamined_static_candidates_count": ca.unexamined_static_candidates_count,
                "findings": findings,
                "pending_async_oob_findings": pending_async_oob_findings,
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "schema": "holmes-v4-program-report",
        "secrets_redacted": !opts.include_secrets,
        "rejected_included": opts.include_rejected && !opts.verified_only,
        "verified_only": opts.verified_only,
        "total_findings": total_findings,
        "raw_static_candidates_count": raw_static_candidates_count,
        "verified_static_candidates_count": verified_static_candidates_count,
        "unexamined_static_candidates_count": unexamined_static_candidates_count,
        "program": program,
        "cases": cases,
    }))
    .unwrap_or_else(|_| "{}".into())
}

pub fn json_report(state: &CaseState) -> String {
    json_report_with_options(state, ReportExportOptions::default())
}

pub fn render_json_report(state: &CaseState) -> String {
    json_report(state)
}

pub fn json_report_with_options(state: &CaseState, opts: ReportExportOptions) -> String {
    json_report_with_store_and_options(state, None, opts)
}

pub fn json_report_with_store_and_options(
    state: &CaseState,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) -> String {
    let audit = state.completion_audit();
    let findings: Vec<Value> = state
        .findings
        .values()
        .filter(|f| opts.includes_finding(f) && pending_or_expired_async_oob_state(f).is_none())
        .map(|f| finding_for_json_export_with_store(f, store, opts.include_secrets))
        .collect();
    let verified_findings: Vec<Value> = state
        .findings
        .values()
        .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
        .map(|f| finding_for_json_export_with_store(f, store, opts.include_secrets))
        .collect();
    let falsified_findings: Vec<Value> = if opts.verified_only || !opts.include_rejected {
        Vec::new()
    } else {
        state
            .findings
            .values()
            .filter(|f| is_falsified_candidate(f))
            .map(|f| finding_for_json_export_with_store(f, store, opts.include_secrets))
            .collect()
    };
    let pending_async_oob_findings: Vec<Value> = if opts.verified_only {
        Vec::new()
    } else {
        state
            .findings
            .values()
            .filter(|f| pending_or_expired_async_oob_state(f).is_some())
            .map(|f| finding_for_json_export_with_store(f, store, opts.include_secrets))
            .collect()
    };
    let primitives: Vec<Value> = state
        .primitives
        .values()
        .map(|p| {
            let mut pv = serde_json::to_value(p).unwrap_or(Value::Null);
            if !opts.include_secrets
                && let Some(pobj) = pv.as_object_mut()
                && let Some(sum) = pobj
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            {
                let harvested = harvest_artifact_secret_literals(store, &p.artifact_hashes);
                pobj.insert(
                    "summary".into(),
                    Value::String(scrub_harvested_literals(
                        redact_inline_credentials_in_text(&sum),
                        &harvested,
                    )),
                );
            }
            pv
        })
        .collect();
    let mut report_obj = json!({
        "schema": "holmes-v4-report",
        "case_id": state.case_id,
        "program_id": state.program_id,
        "objective": state.objective,
        "revision": state.revision,
        "head_hash": state.head_hash,
        "secrets_redacted": !opts.include_secrets,
        "rejected_included": opts.include_rejected && !opts.verified_only,
        "verified_only": opts.verified_only,
        "raw_static_candidates_count": audit.raw_static_candidates_count,
        "verified_static_candidates_count": audit.verified_static_candidates_count,
        "unexamined_static_candidates_count": audit.unexamined_static_candidates_count,
        "pending_async_oob_findings_count": audit.pending_async_oob_findings_count,
        "expired_async_oob_findings_count": audit.expired_async_oob_findings_count,
        "targets": state.targets,
        "findings": findings,
        "verified_findings": verified_findings,
        "falsified_findings": falsified_findings,
        "pending_async_oob_findings": pending_async_oob_findings,
        "primitives": primitives,
        "gaps": state.gaps.values().collect::<Vec<_>>(),
    });
    if !state.risk_coverage.is_empty()
        && let Some(map) = report_obj.as_object_mut()
    {
        let risk_rows: Vec<Value> = state
            .risk_coverage
            .values()
            .map(|entry| {
                let mut ev = serde_json::to_value(entry).unwrap_or(Value::Null);
                if let Some(eobj) = ev.as_object_mut() {
                    eobj.insert(
                        "surface_key".into(),
                        Value::String(redact_for_case_report(
                            &entry.surface_key,
                            store,
                            &entry.artifact_hashes,
                            opts.include_secrets,
                        )),
                    );
                    eobj.insert(
                        "reason".into(),
                        Value::String(redact_for_case_report(
                            &entry.reason,
                            store,
                            &entry.artifact_hashes,
                            opts.include_secrets,
                        )),
                    );
                }
                ev
            })
            .collect();
        map.insert("risk_coverage".into(), Value::Array(risk_rows));
    }
    if !state.deferred_directions.is_empty()
        && let Some(map) = report_obj.as_object_mut()
    {
        map.insert(
            "deferred_directions".into(),
            serde_json::to_value(state.deferred_directions.values().collect::<Vec<_>>())
                .unwrap_or(Value::Null),
        );
    }
    serde_json::to_string_pretty(&report_obj).unwrap_or_else(|_| "{}".into())
}

/// SARIF 2.1.0 compliant export for CI/CD, GitHub Code Scanning, and enterprise GRC ingestion.
pub fn sarif_report(state: &CaseState) -> String {
    sarif_report_with_options(state, ReportExportOptions::default())
}

pub fn sarif_report_with_options(state: &CaseState, opts: ReportExportOptions) -> String {
    sarif_report_with_store_and_options(state, None, opts)
}

pub fn sarif_report_with_store_and_options(
    state: &CaseState,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) -> String {
    let results: Vec<_> = state
        .findings
        .values()
        .filter(|f| opts.includes_finding(f))
        .map(|f| {
            let all_hashes = collect_all_finding_artifact_hashes(f);
            let harvested = if opts.include_secrets {
                Vec::new()
            } else {
                harvest_artifact_secret_literals(store, &all_hashes)
            };
            let redact_if_needed = |s: &str| -> String {
                if opts.include_secrets {
                    s.to_string()
                } else {
                    scrub_harvested_literals(redact_inline_credentials_in_text(s), &harvested)
                }
            };
            let level = match f.severity_candidate {
                SeverityCandidate::Critical | SeverityCandidate::High => "error",
                SeverityCandidate::Medium => "warning",
                SeverityCandidate::Low | SeverityCandidate::Info => "note",
            };
            let mut locations = match &f.verification {
                VerificationSpec::StaticCodeProof {
                    repo_target_id,
                    file_path,
                    start_line,
                    end_line,
                    ..
                } => vec![json!({
                    "physicalLocation": {
                        "artifactLocation": { "uri": redact_if_needed(&format!("repo:{repo_target_id}/{file_path}")) },
                        "region": { "startLine": start_line, "endLine": end_line }
                    }
                })],
                _ => vec![json!({
                    "physicalLocation": {
                        "artifactLocation": { "uri": redact_if_needed(&f.target) }
                    }
                })],
            };
            let code_flows: Option<Value> = match &f.verification {
                VerificationSpec::StaticCodeProof {
                    repo_target_id,
                    file_path,
                    start_line,
                    end_line,
                    trace_spans,
                    ..
                } if !trace_spans.is_empty() => {
                    let mut thread_locs: Vec<Value> = trace_spans
                        .iter()
                        .map(|sp| {
                            let role = serde_json::to_value(sp.role)
                                .ok()
                                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                                .unwrap_or_else(|| "propagator".to_string());
                            let rid = sp
                                .repo_target_id
                                .as_deref()
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or(repo_target_id.as_str());
                            let msg = match sp.note.as_deref().map(str::trim).filter(|s| !s.is_empty())
                            {
                                Some(n) => format!("[{role}] {}", redact_if_needed(n)),
                                None => format!("[{role}]"),
                            };
                            json!({
                                "location": {
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": redact_if_needed(&format!("repo:{rid}/{}", sp.file_path)) },
                                        "region": { "startLine": sp.start_line, "endLine": sp.end_line }
                                    },
                                    "message": { "text": msg }
                                }
                            })
                        })
                        .collect();
                    let primary_already = trace_spans.iter().any(|sp| {
                        sp.file_path == *file_path
                            && sp.start_line == *start_line
                            && sp.end_line == *end_line
                    });
                    if !primary_already {
                        thread_locs.push(json!({
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": redact_if_needed(&format!("repo:{repo_target_id}/{file_path}")) },
                                    "region": { "startLine": start_line, "endLine": end_line }
                                },
                                "message": { "text": "[primary]" }
                            }
                        }));
                    }
                    Some(json!([{ "threadFlows": [{ "locations": thread_locs }] }]))
                }
                _ => None,
            };
            let assurance = finding_verification_assurance(f);
            let mut exported_instances = Vec::with_capacity(f.instances.len());
            for inst in &f.instances {
                let red_loc = redact_if_needed(&inst.location);
                let red_sym = redact_if_needed(&inst.symptom);
                locations.push(json!({
                    "physicalLocation": {
                        "artifactLocation": { "uri": red_loc }
                    },
                    "message": {
                        "text": format!(
                            "[{}] {}: {}",
                            instance_status_label(inst.status),
                            inst.id,
                            red_sym
                        )
                    }
                }));
                exported_instances.push(json!({
                    "id": inst.id,
                    "status": inst.status,
                    "location": redact_if_needed(&inst.location),
                    "symptom": red_sym,
                    "artifact_hashes": inst.artifact_hashes,
                }));
            }
            let mut result_obj = json!({
                "ruleId": format!("holmes/{:?}", f.class).to_ascii_lowercase(),
                "level": level,
                "message": {
                    "text": format!(
                        "[{}] {} — {}",
                        status_label(f.status),
                        redact_if_needed(&f.title),
                        redact_if_needed(&f.summary)
                    )
                },
                "locations": locations,
                "properties": {
                    "finding_id": f.id,
                    "status": f.status,
                    "assurance_level": assurance,
                    "verification_level": assurance.map(assurance_report_label),
                    "granularity": f.granularity,
                    "root_cause_key": f.root_cause_key.as_deref().map(redact_if_needed),
                    "appends_to": f.appends_to,
                    "severity_candidate": f.severity_candidate,
                    "cwe": f.cwe,
                    "impact": redact_if_needed(&f.impact),
                    "remediation": f.remediation.as_deref().map(redact_if_needed),
                    "artifact_hashes": f.artifact_hashes,
                    "instances": exported_instances,
                    "verification_receipts": f.verifications.len(),
                }
            });
            if let Some(cf) = code_flows
                && let Some(map) = result_obj.as_object_mut()
            {
                map.insert("codeFlows".into(), cf);
            }
            result_obj
        })
        .collect();

    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Holmes v4",
                    "version": crate::VERSION,
                    "informationUri": "https://holmes.local/v4"
                }
            },
            "results": results
        }]
    }))
    .unwrap_or_else(|_| "{}".into())
}

fn status_label(s: FindingStatus) -> &'static str {
    match s {
        FindingStatus::Signed => "SIGNED",
        FindingStatus::Verified => "VERIFIED",
        FindingStatus::Candidate => "CANDIDATE",
        FindingStatus::Rejected => "REJECTED",
    }
}

fn finding_verification_assurance(f: &Finding) -> Option<VerificationAssurance> {
    if !matches!(f.status, FindingStatus::Verified | FindingStatus::Signed) {
        return None;
    }
    let rec = f
        .verifications
        .iter()
        .rev()
        .find(|r| r.outcome == VerificationOutcome::Verified);
    Some(rec.and_then(|r| r.assurance_level).unwrap_or(
        if matches!(f.verification, VerificationSpec::StaticCodeProof { .. }) {
            VerificationAssurance::StaticVerified
        } else {
            VerificationAssurance::DynamicReproduced
        },
    ))
}

fn assurance_report_label(a: VerificationAssurance) -> &'static str {
    match a {
        VerificationAssurance::DynamicReproduced => "Verified (Dynamic)",
        VerificationAssurance::StaticVerified => "Verified (Static)",
        VerificationAssurance::StaticConditional => "Verified (Static Conditional)",
    }
}
