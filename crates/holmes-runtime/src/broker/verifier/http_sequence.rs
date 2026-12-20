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
        match self
            .run_http_sequence_verification_with_vars(
                verifier_id,
                verifier_model,
                finding_id,
                spec_hash,
                finding,
                steps,
                None,
                true,
            )
            .await?
        {
            std::ops::ControlFlow::Break(rec) => Ok(std::ops::ControlFlow::Break(rec)),
            std::ops::ControlFlow::Continue((out, sum, rep, _vars)) => {
                Ok(std::ops::ControlFlow::Continue((out, sum, rep)))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_http_sequence_verification_with_vars(
        &self,
        verifier_id: &str,
        verifier_model: &Option<String>,
        finding_id: (&str, Option<&str>),
        spec_hash: &str,
        finding: &holmes_kernel::Finding,
        steps: &[holmes_kernel::HttpSequenceStep],
        initial_vars: Option<BTreeMap<String, String>>,
        enforce_anti_vacuous: bool,
    ) -> Result<
        std::ops::ControlFlow<
            VerificationReceipt,
            (
                VerificationOutcome,
                String,
                serde_json::Value,
                BTreeMap<String, String>,
            ),
        >,
    > {
        let mut vars: BTreeMap<String, String> =
            initial_vars.unwrap_or_else(seed_run_scoped_random_vars);
        for (rk, rv) in seed_run_scoped_random_vars() {
            vars.entry(rk).or_insert(rv);
        }
        let mut extracted_json_vars: BTreeMap<String, serde_json::Value> = vars
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        let mut notes: Vec<String> = Vec::new();
        let mut step_reports: Vec<serde_json::Value> = Vec::new();
        let mut step_artifacts: Vec<String> = Vec::new();
        let mut observed_statuses: Vec<u16> = Vec::new();
        let mut has_strong_assertion = false;
        let mut ok = true;

        for (idx, step) in steps.iter().enumerate() {
            if idx > 0 {
                let fresh_ip1 = generate_fresh_public_test_ipv4();
                let mut fresh_ip2 = generate_fresh_public_test_ipv4();
                if fresh_ip2 == fresh_ip1 {
                    fresh_ip2 = generate_fresh_public_test_ipv4();
                }
                vars.insert("random_ipv4".to_string(), fresh_ip1);
                vars.insert("random_ipv4_2".to_string(), fresh_ip2);
            }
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
            let mut step_body = match step.body.as_deref() {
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
            if !step.multipart_parts.is_empty() {
                let mut rendered_parts = Vec::with_capacity(step.multipart_parts.len());
                let mut mp_err = None;
                for part in &step.multipart_parts {
                    let fname = match part.filename.as_deref() {
                        Some(f) => match interpolate_sequence_vars(f, &vars) {
                            Ok(sf) => Some(sf),
                            Err(m) => {
                                mp_err = Some(m);
                                break;
                            }
                        },
                        None => None,
                    };
                    let val = match interpolate_sequence_vars(&part.value, &vars) {
                        Ok(sv) => sv,
                        Err(m) => {
                            mp_err = Some(m);
                            break;
                        }
                    };
                    let val_b64 = match part.value_base64.as_deref() {
                        Some(b64) => match interpolate_sequence_vars(b64, &vars) {
                            Ok(sb) => Some(sb),
                            Err(m) => {
                                mp_err = Some(m);
                                break;
                            }
                        },
                        None => None,
                    };
                    rendered_parts.push(holmes_kernel::MultipartPartSpec {
                        name: part.name.clone(),
                        filename: fname,
                        content_type: part.content_type.clone(),
                        value: val,
                        value_base64: val_b64,
                    });
                }
                if let Some(missing) = mp_err {
                    ok = false;
                    notes.push(format!(
                        "step {idx}: unresolved template variable '{{{{{missing}}}}}' in multipart_parts"
                    ));
                    break;
                }
                match crate::broker::encode_multipart_form_data_raw(&rendered_parts) {
                    Ok((ct, encoded_body)) => {
                        interpolated_hdrs.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));
                        interpolated_hdrs.insert("Content-Type".into(), ct);
                        step_body = Some(encoded_body);
                    }
                    Err(err) => {
                        ok = false;
                        notes.push(format!("step {idx}: invalid multipart_parts: {err}"));
                        break;
                    }
                }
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

            // Suppress ambient backfill on negative-control sequence steps for any non-auth header
            // explicitly supplied by another step in the same sequence and omitted here (`v4.6.3` `BP4`).
            let is_neg_control_step = step.expect_status.is_some_and(|s| s >= 400)
                || step.step_id.as_deref().is_some_and(|sid| {
                    let sl = sid.to_ascii_lowercase();
                    sl.contains("neg") || sl.contains("control") || sl.contains("baseline")
                });
            let mut suppress_ambient_headers = std::collections::BTreeSet::new();
            if is_neg_control_step {
                for other in steps {
                    for ok_hdr in other.headers.keys() {
                        if !holmes_kernel::is_sensitive_header_name(ok_hdr)
                            && !merged_headers
                                .keys()
                                .any(|mk| mk.eq_ignore_ascii_case(ok_hdr))
                        {
                            suppress_ambient_headers.insert(ok_hdr.trim().to_ascii_lowercase());
                        }
                    }
                }
            }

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
                        suppress_ambient_headers,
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

            if let Some(want) = step.expect_status {
                if resp.status != want {
                    ok = false;
                    notes.push(format!(
                        "step {idx}: expected status {want}, got {}",
                        resp.status
                    ));
                }
            } else if step.is_chained_prerequisite() && resp.status >= 400 {
                // Fail-Fast Abort (`v4.6.2` `CS2` / Negative Gate #8): a prepended setup step
                // returning HTTP >= 400 without an explicit error `expect_status` must immediately
                // abort the sequence so partial/failed setup never produces a false Verified chain.
                ok = false;
                notes.push(format!(
                    "step {idx}: chained prerequisite step aborted fail-fast on HTTP {}",
                    resp.status
                ));
            } else if idx + 1 < steps.len() && resp.status >= 500 {
                ok = false;
                notes.push(format!(
                    "step {idx}: intermediate setup step aborted fail-fast on server error HTTP {}",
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
                && !is_5xx_verbose_disclosure_exempt(
                    finding.class,
                    step.expect_body_contains.as_deref(),
                    &full_body,
                )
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

            if ok
                && (!step.expect_json_pointer_equals.is_empty()
                    || !step.expect_json_pointer_ne_var.is_empty())
            {
                has_strong_assertion = true;
                match serde_json::from_str::<serde_json::Value>(&full_body) {
                    Ok(jval) => {
                        for (raw_ptr, raw_expected) in &step.expect_json_pointer_equals {
                            let expected_val = match raw_expected {
                                serde_json::Value::String(s) => {
                                    match interpolate_sequence_vars(s, &vars) {
                                        Ok(rendered) => serde_json::Value::String(rendered),
                                        Err(missing) => {
                                            ok = false;
                                            notes.push(format!(
                                                "step {idx}: unresolved template variable '{{{{{missing}}}}}' in expect_json_pointer_equals['{raw_ptr}']"
                                            ));
                                            break;
                                        }
                                    }
                                }
                                other => other.clone(),
                            };
                            match lookup_json_by_pointer(&jval, raw_ptr) {
                                Some(actual)
                                    if json_values_canonically_equal(actual, &expected_val) => {}
                                Some(actual) => {
                                    ok = false;
                                    notes.push(format!(
                                        "step {idx}: JSON pointer '{raw_ptr}' expected {expected_val}, got {actual}"
                                    ));
                                    break;
                                }
                                None => {
                                    ok = false;
                                    notes.push(format!(
                                        "step {idx}: JSON pointer '{raw_ptr}' missing in response"
                                    ));
                                    break;
                                }
                            }
                        }
                        if ok {
                            for (raw_ptr, var_name) in &step.expect_json_pointer_ne_var {
                                let Some(prev_val) = extracted_json_vars.get(var_name.trim())
                                else {
                                    ok = false;
                                    notes.push(format!(
                                        "step {idx}: unresolved baseline variable '{var_name}' in expect_json_pointer_ne_var['{raw_ptr}']"
                                    ));
                                    break;
                                };
                                match lookup_json_by_pointer(&jval, raw_ptr) {
                                    Some(actual)
                                        if !json_values_canonically_equal(actual, prev_val) => {}
                                    Some(actual) => {
                                        ok = false;
                                        notes.push(format!(
                                            "step {idx}: JSON pointer '{raw_ptr}' remained equal to baseline '{var_name}' ({actual})"
                                        ));
                                        break;
                                    }
                                    None => {
                                        ok = false;
                                        notes.push(format!(
                                            "step {idx}: JSON pointer '{raw_ptr}' missing in response for expect_json_pointer_ne_var"
                                        ));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: expected JSON response for expect_json_pointer assertions"
                        ));
                    }
                }
            }

            if ok && !step.extract_json_pointers.is_empty() {
                let mut json_ptrs: Vec<(&String, &String)> = Vec::new();
                for (var_name, raw_expr) in &step.extract_json_pointers {
                    let expr = raw_expr.trim();
                    if let Some(sel) = expr.strip_prefix("html_csrf:") {
                        if let Some(tok) = holmes_kernel::extract_html_csrf_token(&full_body, sel) {
                            register_extracted_step_var(
                                &mut vars,
                                &mut extracted_json_vars,
                                idx,
                                step.step_id.as_deref(),
                                var_name,
                                tok.clone(),
                                serde_json::Value::String(tok),
                            );
                        } else {
                            ok = false;
                            notes.push(format!(
                                "step {idx}: html_csrf '{sel}' missing in HTML response"
                            ));
                            break;
                        }
                    } else if let Some(hdr) = expr.strip_prefix("header:") {
                        if let Some(hval) =
                            holmes_kernel::extract_header_value_case_insensitive(&resp.headers, hdr)
                        {
                            register_extracted_step_var(
                                &mut vars,
                                &mut extracted_json_vars,
                                idx,
                                step.step_id.as_deref(),
                                var_name,
                                hval.clone(),
                                serde_json::Value::String(hval),
                            );
                        } else {
                            ok = false;
                            notes.push(format!("step {idx}: response header '{hdr}' missing"));
                            break;
                        }
                    } else if let Some(ck) = expr.strip_prefix("cookie:") {
                        if let Some(cval) =
                            holmes_kernel::extract_cookie_from_headers(&resp.headers, ck)
                        {
                            register_extracted_step_var(
                                &mut vars,
                                &mut extracted_json_vars,
                                idx,
                                step.step_id.as_deref(),
                                var_name,
                                cval.clone(),
                                serde_json::Value::String(cval),
                            );
                        } else {
                            ok = false;
                            notes.push(format!(
                                "step {idx}: Set-Cookie '{ck}' missing in response headers"
                            ));
                            break;
                        }
                    } else {
                        json_ptrs.push((var_name, raw_expr));
                    }
                }
                if ok && !json_ptrs.is_empty() {
                    match serde_json::from_str::<serde_json::Value>(&full_body) {
                        Ok(jval) => {
                            for (var_name, raw_ptr) in json_ptrs {
                                if let Some(raw_val) = lookup_json_by_pointer(&jval, raw_ptr) {
                                    let scalar = extract_json_scalar_by_pointer(&jval, raw_ptr)
                                        .unwrap_or_else(|| {
                                            serde_json::to_string(raw_val).unwrap_or_default()
                                        });
                                    register_extracted_step_var(
                                        &mut vars,
                                        &mut extracted_json_vars,
                                        idx,
                                        step.step_id.as_deref(),
                                        var_name,
                                        scalar,
                                        raw_val.clone(),
                                    );
                                } else {
                                    ok = false;
                                    notes.push(format!(
                                        "step {idx}: JSON pointer '{raw_ptr}' missing in response"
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
        if enforce_anti_vacuous && ok && !has_strong_assertion && !has_distinct_statuses {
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
            vars,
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

/// Exempts genuine 5xx stack-trace / framework-debug / driver-exception disclosure findings
/// (`SensitiveDataExposure`) from `OriginResponseBaseline` false-falsification when the 5xx
/// response body itself exposes concrete stack frames or internal implementation symbols and
/// `expect_body_contains` explicitly asserts that disclosure.
pub(crate) fn is_5xx_verbose_disclosure_exempt(
    class: holmes_kernel::FindingClass,
    expect_body_contains: Option<&str>,
    body_text: &str,
) -> bool {
    if class != holmes_kernel::FindingClass::SensitiveDataExposure {
        return false;
    }
    let Some(needle) = expect_body_contains
        .map(str::trim)
        .filter(|s| s.len() >= 6)
    else {
        return false;
    };
    if !body_text.contains(needle) {
        return false;
    }
    const VERBOSE_DISCLOSURE_MARKERS: &[&str] = &[
        "\tat ",
        "\n\tat ",
        "    at ",
        ".java:",
        ".kt:",
        ".scala:",
        "Exception:",
        "Exception\n",
        "Exception\r\n",
        "java.lang.",
        "javax.servlet.",
        "jakarta.servlet.",
        "org.eclipse.jetty.",
        "org.springframework.",
        "Traceback (most recent call last)",
        "Stack trace:",
        "goroutine ",
        ".go:",
        "at System.",
        ".cs:line ",
        "SQLSyntaxError",
        "PSQLException",
        "MySQLSyntaxError",
        "ORA-",
    ];
    VERBOSE_DISCLOSURE_MARKERS
        .iter()
        .any(|m| body_text.contains(m))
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

/// Generates a fresh, non-reserved, non-loopback, non-private IPv4 test literal (`v4.6.1` `VC5`)
/// suitable for client-IP spoofing headers (`X-Forwarded-For`, `X-Real-IP`, etc.) across replays.
pub fn generate_fresh_public_test_ipv4() -> String {
    const SAFE_FIRST_OCTETS: [u8; 16] = [
        11, 13, 15, 23, 31, 45, 52, 64, 74, 88, 93, 104, 138, 149, 157, 185,
    ];
    let raw = uuid::Uuid::new_v4();
    let b = raw.as_bytes();
    let o1 = SAFE_FIRST_OCTETS[(b[0] as usize) % SAFE_FIRST_OCTETS.len()];
    let o2 = (b[1] % 253) + 1;
    let o3 = (b[2] % 253) + 1;
    let o4 = (b[3] % 253) + 1;
    format!("{o1}.{o2}.{o3}.{o4}")
}

/// Canonical valid `1x1` transparent RGBA PNG (`68` bytes) accepted by `sharp`/`libvips`/`libpng`/Pillow (`VC5.1`).
pub const MINIMAL_VALID_1X1_PNG_BASE64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

pub(crate) fn seed_run_scoped_random_vars() -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    vars.insert("random_uuid".to_string(), uuid::Uuid::new_v4().to_string());
    let hex10 = &uuid::Uuid::new_v4().simple().to_string()[..10];
    vars.insert("random_slug".to_string(), format!("hlm{hex10}"));
    let ip1 = generate_fresh_public_test_ipv4();
    let mut ip2 = generate_fresh_public_test_ipv4();
    if ip2 == ip1 {
        ip2 = generate_fresh_public_test_ipv4();
    }
    vars.insert("random_ipv4".to_string(), ip1);
    vars.insert("random_ipv4_2".to_string(), ip2);
    vars.insert(
        "minimal_png_base64".to_string(),
        MINIMAL_VALID_1X1_PNG_BASE64.to_string(),
    );
    vars
}

/// Losslessly expand built-in run-scoped macros (`{{random_uuid}}`, `{{random_slug}}`,
/// `{{random_ipv4}}`, `{{random_ipv4_2}}`, `{{minimal_png_base64}}`) across `multipart_parts`
/// while preserving any unknown `{{...}}` template literals (`VC5.1`).
pub fn expand_run_scoped_macros_in_multipart_parts(
    parts: &[holmes_kernel::MultipartPartSpec],
) -> Vec<holmes_kernel::MultipartPartSpec> {
    let vars = seed_run_scoped_random_vars();
    parts
        .iter()
        .map(|p| holmes_kernel::MultipartPartSpec {
            name: p.name.clone(),
            filename: p
                .filename
                .as_deref()
                .map(|f| interpolate_known_vars_lossless(f, &vars)),
            content_type: p.content_type.clone(),
            value: interpolate_known_vars_lossless(&p.value, &vars),
            value_base64: p
                .value_base64
                .as_deref()
                .map(|b| interpolate_known_vars_lossless(b, &vars)),
        })
        .collect()
}

/// Register all canonical & alias step-variable bindings (`{var}`, `step{idx}.{var}`, `s{idx}.{var}`,
/// and optional `{step_id}.{var}`) so `WirePlanSpec` and `HttpSequence` share a single runtime
/// symbol algebra (`v4.5.1` `C1`).
pub(crate) fn register_extracted_step_var(
    vars: &mut BTreeMap<String, String>,
    extracted_json_vars: &mut BTreeMap<String, serde_json::Value>,
    idx: usize,
    step_id: Option<&str>,
    var_name: &str,
    scalar: String,
    json_val: serde_json::Value,
) {
    let step_key = format!("step{idx}.{var_name}");
    let short_key = format!("s{idx}.{var_name}");
    extracted_json_vars.insert(var_name.to_string(), json_val.clone());
    extracted_json_vars.insert(step_key.clone(), json_val.clone());
    extracted_json_vars.insert(short_key.clone(), json_val.clone());
    vars.insert(var_name.to_string(), scalar.clone());
    vars.insert(step_key, scalar.clone());
    vars.insert(short_key, scalar.clone());
    if let Some(sid) = step_id.map(str::trim).filter(|s| !s.is_empty()) {
        let sid_key = format!("{sid}.{var_name}");
        extracted_json_vars.insert(sid_key.clone(), json_val);
        vars.insert(sid_key, scalar);
    }
}

pub(crate) fn interpolate_known_vars_lossless(
    raw: &str,
    vars: &BTreeMap<String, String>,
) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str("{{");
            rest = after;
            break;
        };
        let key = after[..close].trim();
        if let Some(val) = vars.get(key) {
            out.push_str(val);
        } else {
            out.push_str("{{");
            out.push_str(&after[..close]);
            out.push_str("}}");
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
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

pub(crate) fn lookup_json_by_pointer<'a>(
    val: &'a serde_json::Value,
    raw_ptr: &str,
) -> Option<&'a serde_json::Value> {
    let trimmed = raw_ptr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ptr = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    val.pointer(&ptr)
}

pub(crate) fn json_values_canonically_equal(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    match (a, b) {
        (serde_json::Value::Number(na), serde_json::Value::Number(nb)) => {
            if na == nb {
                return true;
            }
            match (na.as_f64(), nb.as_f64()) {
                (Some(fa), Some(fb)) => (fa - fb).abs() <= f64::EPSILON,
                _ => false,
            }
        }
        (serde_json::Value::Array(aa), serde_json::Value::Array(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(va, vb)| json_values_canonically_equal(va, vb))
        }
        (serde_json::Value::Object(ma), serde_json::Value::Object(mb)) => {
            ma.len() == mb.len()
                && ma.iter().all(|(k, va)| {
                    mb.get(k)
                        .is_some_and(|vb| json_values_canonically_equal(va, vb))
                })
        }
        _ => a == b,
    }
}

pub(crate) fn extract_json_scalar_by_pointer(
    val: &serde_json::Value,
    raw_ptr: &str,
) -> Option<String> {
    let target = lookup_json_by_pointer(val, raw_ptr)?;
    match target {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
