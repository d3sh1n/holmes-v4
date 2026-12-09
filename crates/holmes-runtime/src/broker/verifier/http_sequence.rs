//! Multi-step `HttpSequence` verification runner, control probes, variable interpolation, and origin fault baseline matching.

use std::collections::BTreeMap;

use holmes_kernel::{ActorRole, CaseState, VerificationOutcome, VerificationReceipt};
use url::Url;

use super::verification_not_executed_reason;
use crate::broker::http_client::merge_refreshed_session_headers;
use crate::broker::{HttpProbeRequest, HttpProbeResponse, RuntimeBroker};
use crate::{Result, RuntimeError};

impl RuntimeBroker {
    /// Execute a Truth Gate #2 control probe (`negative_control`, unauthenticated baseline, or
    /// Gate B sentinel) with 1 retry on transient transport errors and zero silent fail-open (`#87`).
    pub(crate) async fn execute_verification_control_probe(
        &self,
        verifier_id: &str,
        req: HttpProbeRequest,
    ) -> std::result::Result<HttpProbeResponse, String> {
        match self
            .http_request(ActorRole::Verifier, verifier_id, req.clone())
            .await
        {
            Ok(resp) => Ok(resp),
            Err(RuntimeError::Http(_)) | Err(RuntimeError::Io(_)) => {
                match self
                    .http_request(ActorRole::Verifier, verifier_id, req)
                    .await
                {
                    Ok(resp) => Ok(resp),
                    Err(err) => Err(verification_not_executed_reason(&err)
                        .unwrap_or_else(|| format!("transport error after 1 retry: {err}"))),
                }
            }
            Err(err) => {
                Err(verification_not_executed_reason(&err).unwrap_or_else(|| err.to_string()))
            }
        }
    }

    pub(crate) fn resolve_verifier_headers(
        &self,
        auth_profile: Option<&str>,
        target_url: &str,
        state: &CaseState,
        explicit_headers: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>> {
        let mut merged = explicit_headers.clone();
        if let Some(prof) = auth_profile.map(str::trim).filter(|s| !s.is_empty()) {
            if prof.eq_ignore_ascii_case("none")
                || prof.eq_ignore_ascii_case("unauth")
                || prof.eq_ignore_ascii_case("anonymous")
            {
                merged.retain(|k, _| {
                    !k.eq_ignore_ascii_case("cookie")
                        && !k.eq_ignore_ascii_case("authorization")
                        && !k.eq_ignore_ascii_case("x-token")
                        && !k.eq_ignore_ascii_case("x-access-token")
                });
                return Ok(merged);
            }
            let mut prof_hdrs = BTreeMap::new();
            self.resolve_auth_profile_headers_for_url(prof, target_url, state, &mut prof_hdrs)?;
            if merged.is_empty() {
                merged = prof_hdrs;
            } else {
                merged = merge_refreshed_session_headers(&merged, &prof_hdrs);
            }
        }
        Ok(merged)
    }

    pub(crate) async fn run_http_sequence_verification(
        &self,
        verifier_id: &str,
        verifier_model: &Option<String>,
        finding_id: (&str, Option<&str>),
        spec_hash: &str,
        finding: &holmes_kernel::Finding,
        steps: &[holmes_kernel::HttpSequenceStep],
    ) -> Result<
        std::ops::ControlFlow<
            VerificationReceipt,
            (VerificationOutcome, String, serde_json::Value),
        >,
    > {
        let mut vars: BTreeMap<String, String> = BTreeMap::new();
        let mut notes: Vec<String> = Vec::new();
        let mut step_reports: Vec<serde_json::Value> = Vec::new();
        let mut step_artifacts: Vec<String> = Vec::new();
        let mut observed_statuses: Vec<u16> = Vec::new();
        let mut has_strong_assertion = false;
        let mut ok = true;

        for (idx, step) in steps.iter().enumerate() {
            let step_url = match interpolate_sequence_vars(&step.url, &vars) {
                Ok(u) => u,
                Err(missing) => {
                    ok = false;
                    notes.push(format!(
                        "step {idx}: unresolved template variable '{{{{{missing}}}}}' in url"
                    ));
                    break;
                }
            };
            let step_body = match step.body.as_deref() {
                Some(b) => match interpolate_sequence_vars(b, &vars) {
                    Ok(s) => Some(s),
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in body"
                        ));
                        break;
                    }
                },
                None => None,
            };
            let mut interpolated_hdrs = BTreeMap::new();
            let mut hdr_err = None;
            for (hk, hv) in &step.headers {
                match interpolate_sequence_vars(hv, &vars) {
                    Ok(sv) => {
                        interpolated_hdrs.insert(hk.clone(), sv);
                    }
                    Err(missing) => {
                        hdr_err = Some(missing);
                        break;
                    }
                }
            }
            if let Some(missing) = hdr_err {
                ok = false;
                notes.push(format!(
                    "step {idx}: unresolved template variable '{{{{{missing}}}}}' in headers"
                ));
                break;
            }
            let step_state = self.store.read_arc()?;
            let merged_headers = match self.resolve_verifier_headers(
                step.auth_profile.as_deref(),
                &step_url,
                &step_state,
                &interpolated_hdrs,
            ) {
                Ok(h) => h,
                Err(err) => {
                    let why =
                        verification_not_executed_reason(&err).unwrap_or_else(|| err.to_string());
                    let receipt = self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model.clone(),
                        finding_id,
                        Some(spec_hash.to_string()),
                        format!("http_sequence step {idx} was not executed: {why}"),
                        serde_json::json!({
                            "kind": "http_sequence",
                            "status": "inconclusive_not_executed",
                            "step": idx,
                            "reason": why,
                        }),
                    )?;
                    return Ok(std::ops::ControlFlow::Break(receipt));
                }
            };

            let resp = match self
                .http_request(
                    ActorRole::Verifier,
                    verifier_id,
                    HttpProbeRequest {
                        method: step.method.clone(),
                        url: step_url.clone(),
                        headers: merged_headers,
                        body: step_body,
                        timeout_secs: Some(30),
                        intent_id: None,
                        session_slot: None,
                        follow_redirects: false,
                        auth_role: step.auth_profile.clone(),
                    },
                )
                .await
            {
                Ok(r) => r,
                Err(RuntimeError::Http(e)) => {
                    let msg =
                        format!("http_sequence step {idx} transport error for {step_url}: {e}");
                    let rec = self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model.clone(),
                        finding_id,
                        Some(spec_hash.to_string()),
                        msg.clone(),
                        serde_json::json!({
                            "kind": "http_sequence",
                            "status": "inconclusive",
                            "failed_step": idx,
                            "error": msg,
                            "step_artifacts": step_artifacts,
                        }),
                    )?;
                    return Ok(std::ops::ControlFlow::Break(rec));
                }
                Err(RuntimeError::Io(e)) => {
                    let msg =
                        format!("http_sequence step {idx} DNS/transport error for {step_url}: {e}");
                    let rec = self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model.clone(),
                        finding_id,
                        Some(spec_hash.to_string()),
                        msg.clone(),
                        serde_json::json!({
                            "kind": "http_sequence",
                            "status": "inconclusive",
                            "failed_step": idx,
                            "error": msg,
                            "step_artifacts": step_artifacts,
                        }),
                    )?;
                    return Ok(std::ops::ControlFlow::Break(rec));
                }
                Err(err) => match verification_not_executed_reason(&err) {
                    Some(why) => {
                        let rec = self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model.clone(),
                            finding_id,
                            Some(spec_hash.to_string()),
                            format!("http_sequence step {idx} was not executed: {why}"),
                            serde_json::json!({
                                "kind": "http_sequence",
                                "status": "inconclusive_not_executed",
                                "failed_step": idx,
                                "reason": why,
                                "step_artifacts": step_artifacts,
                            }),
                        )?;
                        return Ok(std::ops::ControlFlow::Break(rec));
                    }
                    None => return Err(err),
                },
            };

            let full_body = self
                .load_captured_json_str(&resp.artifact_hash, "/response/body")
                .unwrap_or_else(|| resp.body_preview.clone());
            step_artifacts.push(resp.artifact_hash.clone());
            observed_statuses.push(resp.status);
            notes.push(format!(
                "step[{idx}] {} status={} len={}",
                step.method, resp.status, resp.body_len
            ));

            if let Some(want) = step.expect_status
                && resp.status != want
            {
                ok = false;
                notes.push(format!(
                    "step {idx}: expected status {want}, got {}",
                    resp.status
                ));
            }
            if ok
                && let Some(raw_needle) = step
                    .expect_body_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            {
                has_strong_assertion = true;
                match interpolate_sequence_vars(raw_needle, &vars) {
                    Ok(needle) => {
                        if !full_body.contains(&needle) {
                            ok = false;
                            notes.push(format!("step {idx}: body missing '{needle}'"));
                        }
                    }
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in expect_body_contains"
                        ));
                    }
                }
            }
            if ok
                && let Some(raw_not) = step
                    .expect_body_not_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            {
                has_strong_assertion = true;
                match interpolate_sequence_vars(raw_not, &vars) {
                    Ok(forbidden) => {
                        if full_body.contains(&forbidden) {
                            ok = false;
                            notes.push(format!(
                                "step {idx}: body unexpectedly contained '{forbidden}'"
                            ));
                        }
                    }
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in expect_body_not_contains"
                        ));
                    }
                }
            }
            if ok
                && let Some(raw_hdr) = step
                    .expect_header_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            {
                has_strong_assertion = true;
                match interpolate_sequence_vars(raw_hdr, &vars) {
                    Ok(h_needle) => {
                        if !response_headers_contain(&resp.headers, &h_needle) {
                            ok = false;
                            notes.push(format!("step {idx}: headers missing '{h_needle}'"));
                        }
                    }
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in expect_header_contains"
                        ));
                    }
                }
            }

            // #94 Item 9: Tier-1 Deterministic OriginResponseBaseline Guard on final step.
            if idx + 1 == steps.len()
                && resp.status >= 500
                && is_origin_baseline_guarded_class(finding.class)
                && let Ok(cur_state) = self.store.read_arc()
                && let Some(sig) = match_origin_fault_baseline(
                    &cur_state,
                    &step_url,
                    resp.status,
                    resp.body_len,
                    &full_body,
                )
            {
                ok = false;
                notes.push(format!(
                    "step {idx}: falsified by OriginResponseBaseline guard: status={} len={} matches target origin '{}' uniform fault template (fingerprint='{}', sample_paths={}) across multiple routes rather than endpoint-specific data/authorization bypass",
                    resp.status,
                    resp.body_len,
                    sig.origin,
                    sig.body_fingerprint,
                    sig.sample_paths.len()
                ));
            }

            // Guard against SPA Soft-404 catch-all on 2xx final step.
            if ok
                && idx + 1 == steps.len()
                && (200..300).contains(&resp.status)
                && finding.class != holmes_kernel::FindingClass::CrossSiteScripting
                && let Ok(parsed_u) = Url::parse(&step_url)
                && let Some(s404) = crate::telemetry::detect_spa_soft_404(
                    resp.status,
                    parsed_u.path(),
                    &resp.headers,
                    &full_body,
                )
            {
                ok = false;
                notes.push(format!(
                    "step {idx}: falsified by SPA Soft-404 guard: {s404}"
                ));
            }

            if ok && !step.extract_json_pointers.is_empty() {
                match serde_json::from_str::<serde_json::Value>(&full_body) {
                    Ok(jval) => {
                        for (var_name, raw_ptr) in &step.extract_json_pointers {
                            if let Some(extracted) = extract_json_scalar_by_pointer(&jval, raw_ptr)
                            {
                                vars.insert(var_name.clone(), extracted.clone());
                                vars.insert(format!("step{idx}.{var_name}"), extracted);
                            } else {
                                ok = false;
                                notes.push(format!(
                                    "step {idx}: JSON pointer '{raw_ptr}' missing or non-scalar in response"
                                ));
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: expected JSON response for extract_json_pointers"
                        ));
                    }
                }
            }

            step_reports.push(serde_json::json!({
                "step": idx,
                "method": step.method,
                "url": step_url,
                "auth_profile": step.auth_profile,
                "status": resp.status,
                "body_len": resp.body_len,
                "artifact": resp.artifact_hash,
                "ok": ok,
            }));
            if !ok {
                break;
            }
        }

        // Anti-vacuous guard: if no content/header needle was asserted across any step, require
        // a genuine state/role status differential across steps (e.g. `200 -> 204 -> 404` or
        // `user_b 204` vs `user_a 404`), rejecting identical status-only GET repeats.
        let has_distinct_statuses = observed_statuses
            .first()
            .is_some_and(|first| observed_statuses.iter().any(|s| s != first));
        if ok && !has_strong_assertion && !has_distinct_statuses {
            ok = false;
            notes.push(
                "falsified: vacuous status-only http_sequence without body/header assertion or cross-step status differential"
                    .into(),
            );
        }

        let verdict = if ok {
            VerificationOutcome::Verified
        } else {
            VerificationOutcome::Falsified
        };
        let primary_artifact = step_artifacts.last().cloned().unwrap_or_default();
        Ok(std::ops::ControlFlow::Continue((
            verdict,
            notes.join("; "),
            serde_json::json!({
                "kind": "http_sequence",
                "ok": ok,
                "notes": notes,
                "steps": step_reports,
                "step_artifacts": step_artifacts,
                "artifact": primary_artifact,
            }),
        )))
    }
}

pub(crate) fn is_origin_baseline_guarded_class(class: holmes_kernel::FindingClass) -> bool {
    matches!(
        class,
        holmes_kernel::FindingClass::BrokenAccessControl
            | holmes_kernel::FindingClass::PrivilegeEscalation
            | holmes_kernel::FindingClass::AuthenticationBypass
            | holmes_kernel::FindingClass::SensitiveDataExposure
            | holmes_kernel::FindingClass::Injection
            | holmes_kernel::FindingClass::ServerSideRequestForgery
            | holmes_kernel::FindingClass::BusinessLogicFlaw
    )
}

pub(crate) fn match_origin_fault_baseline<'a>(
    state: &'a CaseState,
    url_str: &str,
    status: u16,
    body_len: usize,
    body_text: &str,
) -> Option<&'a holmes_kernel::OriginFaultSignature> {
    let norm_origin = holmes_kernel::normalize_web_origin_url(url_str)?;
    if !state.matches_origin_fault_baseline(&norm_origin, status, body_len as u64) {
        return None;
    }
    let sigs = state.origin_fault_baselines.get(&norm_origin)?;
    sigs.iter().find(|sig| {
        if sig.status != status || (sig.body_len != 0 && sig.body_len != body_len as u64) {
            return false;
        }
        let fp = sig.body_fingerprint.trim();
        if !fp.is_empty() && !fp.starts_with("auto:") && !fp.starts_with("calibrated:") {
            return body_text.contains(fp);
        }
        true
    })
}

pub(crate) fn response_headers_contain(headers: &BTreeMap<String, String>, needle: &str) -> bool {
    let trimmed = needle.trim();
    if trimmed.is_empty() {
        return true;
    }
    let needle_lc = trimmed.to_ascii_lowercase();
    for (k, v) in headers {
        let k_lc = k.to_ascii_lowercase();
        for line in v.lines() {
            let formatted = format!("{k_lc}: {}", line.to_ascii_lowercase());
            if formatted.contains(&needle_lc) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn interpolate_sequence_vars(
    raw: &str,
    vars: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            return Err("unclosed_placeholder".into());
        };
        let key = after[..close].trim();
        let Some(val) = vars.get(key) else {
            return Err(key.to_string());
        };
        out.push_str(val);
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn extract_json_scalar_by_pointer(val: &serde_json::Value, raw_ptr: &str) -> Option<String> {
    let trimmed = raw_ptr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ptr = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let target = val.pointer(&ptr)?;
    match target {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
