//! Multi-format report generator: SRC-grade Markdown (with inline raw HTTP/Shell packets),
//! consolidated AssetProgram reports, JSON, and SARIF 2.1.0.

use holmes_kernel::{
    AssetProgram, CaseState, CaseStore, Finding, FindingStatus, SeverityCandidate,
};
use serde_json::{Value, json};

pub fn markdown_report(state: &CaseState) -> String {
    markdown_report_with_store(state, None)
}

pub fn markdown_report_with_store(state: &CaseState, store: Option<&CaseStore>) -> String {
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
    let active_findings: Vec<&Finding> = state
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .collect();
    out.push_str(&format!(
        "- **Stats**: {} executions · {} immutable artifacts · {} primitives · {} findings\n\n",
        state.executions.len(),
        state.artifacts.len(),
        state.primitives.len(),
        active_findings.len()
    ));

    out.push_str("## Findings\n\n");
    if active_findings.is_empty() {
        out.push_str("_No findings recorded._\n");
        return out;
    }

    let mut findings = active_findings;
    findings.sort_by_key(|f| (f.severity_candidate, f.id.clone()));

    for f in findings {
        render_finding_markdown(&mut out, f, store);
    }
    out
}

pub fn program_markdown_report(
    program: &AssetProgram,
    child_cases: &[(CaseState, CaseStore)],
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
        "- **Shared Knowledge**: {} ProductModels · {} Invariants · {} Primitives · {} DeadEnds\n\n",
        program.product_models.len(),
        program.invariants.len(),
        program.primitives.len(),
        program.dead_ends.len()
    ));

    let total_findings: usize = child_cases
        .iter()
        .map(|(s, _)| {
            s.findings
                .values()
                .filter(|f| f.status != FindingStatus::Rejected)
                .count()
        })
        .sum();
    out.push_str(&format!("## Consolidated Findings ({total_findings})\n\n"));
    if total_findings == 0 {
        out.push_str("_No findings recorded across mounted Cases yet._\n");
        return out;
    }

    for (state, store) in child_cases {
        let mut findings: Vec<&Finding> = state
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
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
            render_finding_markdown(&mut out, f, Some(store));
        }
    }
    out
}

fn render_finding_markdown(out: &mut String, f: &Finding, store: Option<&CaseStore>) {
    out.push_str(&format!(
        "### [{}] {} (`{:?}` / `{:?}`)\n\n",
        status_label(f.status),
        f.title,
        f.severity_candidate,
        f.class
    ));
    out.push_str(&format!("- **ID**: `{}`\n", f.id));
    out.push_str(&format!("- **Target**: `{}`\n", f.target));
    if let Some(cwe) = &f.cwe {
        out.push_str(&format!("- **CWE**: `{cwe}`\n"));
    }
    out.push_str(&format!("- **Summary**: {}\n", f.summary));
    out.push_str(&format!("- **Impact**: {}\n", f.impact));
    if let Some(rem) = &f.remediation {
        out.push_str(&format!("- **Remediation**: {rem}\n"));
    }
    out.push_str(&format!(
        "- **Evidence Artifacts**: {}\n",
        f.artifact_hashes
            .iter()
            .map(|h| format!("`{}`", &h[..12.min(h.len())]))
            .collect::<Vec<_>>()
            .join(", ")
    ));

    // Inline raw HTTP Request / Response or Shell PoC packets for direct SRC submission!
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
                let (path_q, host_hdr) = if let Ok(u) = url::Url::parse(url_str) {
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
                            out.push_str(&format!("{hk}: {s}\n"));
                        }
                    }
                }
                if let Some(b) = req
                    .get("body")
                    .or_else(|| req.get("body_preview"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    out.push('\n');
                    out.push_str(&b.chars().take(2000).collect::<String>());
                    if !b.ends_with('\n') {
                        out.push('\n');
                    }
                }
                out.push_str("```\n\n**Response:**\n```http\n");
                let status = resp["status"].as_u64().unwrap_or(200);
                out.push_str(&format!("HTTP/1.1 {status}\n"));
                if let Some(hmap) = resp["headers"].as_object() {
                    for (hk, hv) in hmap.iter().take(16) {
                        if let Some(s) = hv.as_str() {
                            out.push_str(&format!("{hk}: {}\n", s.replace('\n', "; ")));
                        }
                    }
                }
                if let Some(b) = resp
                    .get("body")
                    .or_else(|| resp.get("body_preview"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    out.push('\n');
                    out.push_str(&b.chars().take(2400).collect::<String>());
                    if !b.ends_with('\n') {
                        out.push('\n');
                    }
                }
                out.push_str("```\n");
            } else if let Some(cmd) = val.get("command").and_then(Value::as_str) {
                expanded += 1;
                let stdout = val["stdout"].as_str().unwrap_or("");
                out.push_str(&format!(
                    "\n#### Command PoC Evidence (`{}`)\n\n```sh\n$ {cmd}\n{}\n```\n",
                    &hash[..12.min(hash.len())],
                    stdout.chars().take(2000).collect::<String>()
                ));
            }
        }
    }

    out.push_str("\n#### Verification Specification\n\n```json\n");
    out.push_str(&serde_json::to_string_pretty(&f.verification).unwrap_or_default());
    out.push_str("\n```\n\n");
    if !f.verifications.is_empty() {
        out.push_str("#### Independent Verification Receipts\n\n");
        for v in &f.verifications {
            out.push_str(&format!(
                "- `{:?}` by `{}` — {}\n",
                v.outcome, v.verifier_id, v.summary
            ));
        }
        out.push('\n');
    }
    if let Some(s) = &f.signoff {
        out.push_str(&format!(
            "**Operator Sign-Off** (r{}): {} — {}\n\n",
            s.signed_at_revision,
            if s.approved { "APPROVED" } else { "REJECTED" },
            s.reason
        ));
    }
}

pub fn json_report(state: &CaseState) -> String {
    serde_json::to_string_pretty(&json!({
        "schema": "holmes-v4-report",
        "case_id": state.case_id,
        "program_id": state.program_id,
        "objective": state.objective,
        "revision": state.revision,
        "head_hash": state.head_hash,
        "targets": state.targets,
        "findings": state.findings.values().collect::<Vec<_>>(),
        "primitives": state.primitives.values().collect::<Vec<_>>(),
        "gaps": state.gaps.values().collect::<Vec<_>>(),
    }))
    .unwrap_or_else(|_| "{}".into())
}

/// SARIF 2.1.0 compliant export for CI/CD, GitHub Code Scanning, and enterprise GRC ingestion.
pub fn sarif_report(state: &CaseState) -> String {
    let results: Vec<_> = state
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .map(|f| {
            let level = match f.severity_candidate {
                SeverityCandidate::Critical | SeverityCandidate::High => "error",
                SeverityCandidate::Medium => "warning",
                SeverityCandidate::Low | SeverityCandidate::Info => "note",
            };
            json!({
                "ruleId": format!("holmes/{:?}", f.class).to_ascii_lowercase(),
                "level": level,
                "message": {
                    "text": format!("[{}] {} — {}", status_label(f.status), f.title, f.summary)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.target }
                    }
                }],
                "properties": {
                    "finding_id": f.id,
                    "status": f.status,
                    "severity_candidate": f.severity_candidate,
                    "cwe": f.cwe,
                    "impact": f.impact,
                    "artifact_hashes": f.artifact_hashes,
                    "verification_receipts": f.verifications.len(),
                }
            })
        })
        .collect();

    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Holmes v4",
                    "version": "4.0.0",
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
