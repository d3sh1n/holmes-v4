//! Tier-1 physical replay across `HttpReplay`, `HttpSequence`, `CommandPoC`, `StaticCodeProof`, `CrashTrace`, and `BrowserCheck`, plus Tier-2 Blind Judge orchestration.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use holmes_kernel::{
    ActorRole, CaseOperationalState, ExecutionStatus, FindingStatus, VerificationOutcome,
    VerificationReceipt, VerificationSpec,
};
use url::Url;
use uuid::Uuid;

use super::blind_judge_packet::clip_str_utf8;
use super::http_sequence::{
    is_origin_baseline_guarded_class, match_origin_fault_baseline, response_headers_contain,
};
use super::{
    html_has_unescaped_executable_sink, verification_not_executed_reason,
    xss_needle_has_unescaped_reflection_context,
};
use crate::broker::http_client::{
    is_credential_header_name, is_expired_auth_wall_response, merge_refreshed_session_headers,
};
use crate::broker::risk_gate::{
    collect_command_and_referenced_scripts, normalize_shell_command_and_args,
    verifier_command_action_class,
};
use crate::broker::{
    BlindJudgePacket, BlindJudgeVerdict, HttpProbeRequest, PhysicalVerifySig, RuntimeBroker,
    ShellExecRequest, SigmaJudgeEntry, SigmaJudgeState, normalize_workspace_rel_path,
};
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

impl RuntimeBroker {
    pub(crate) async fn run_verification_target(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        raw_finding_id: &str,
        instance_id: Option<&str>,
        require_active_case: bool,
    ) -> Result<VerificationReceipt> {
        let (pre_wait_rev, pre_wait_receipts) = self
            .store
            .read_arc()
            .ok()
            .map(|st| {
                let count = st
                    .findings
                    .get(raw_finding_id)
                    .map(|f| match instance_id {
                        Some(iid) => f
                            .instances
                            .iter()
                            .find(|i| i.id == iid)
                            .map(|i| i.verifications.len())
                            .unwrap_or(0),
                        None => f.verifications.len(),
                    })
                    .unwrap_or(0);
                (st.revision, count)
            })
            .unwrap_or((0, 0));

        let sf_key = match instance_id {
            Some(iid) => format!("{raw_finding_id}#{iid}"),
            None => raw_finding_id.to_string(),
        };
        let target_mutex = {
            let mut guard = self
                .verify_singleflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                guard
                    .entry(sf_key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _sf_guard = target_mutex.lock().await;

        let state = self.store.read_arc()?;
        if state.operational_state == CaseOperationalState::Stopped {
            return Err(RuntimeError::Denied(format!(
                "Case '{}' is Stopped; reopen before running verification",
                state.case_id
            )));
        }
        if require_active_case && state.operational_state != CaseOperationalState::Active {
            return Err(RuntimeError::Denied(format!(
                "Case '{}' is {:?}; background Verifier skipped without network traffic",
                state.case_id, state.operational_state
            )));
        }
        let finding = state
            .findings
            .get(raw_finding_id)
            .ok_or_else(|| RuntimeError::Denied(format!("unknown finding '{raw_finding_id}'")))?
            .clone();
        if matches!(
            finding.status,
            FindingStatus::Signed | FindingStatus::Rejected
        ) {
            return Err(RuntimeError::Denied(format!(
                "finding '{raw_finding_id}' is {:?} and frozen against re-verification",
                finding.status
            )));
        }
        let target_spec: VerificationSpec = match instance_id {
            Some(iid) => {
                let inst = finding
                    .instances
                    .iter()
                    .find(|i| i.id == iid)
                    .ok_or_else(|| {
                        RuntimeError::Denied(format!(
                            "unknown instance '{iid}' on finding '{raw_finding_id}'"
                        ))
                    })?;
                inst.verification.clone().ok_or_else(|| {
                    RuntimeError::Denied(format!(
                        "instance '{iid}' on finding '{raw_finding_id}' has no VerificationSpec"
                    ))
                })?
            }
            None => finding.verification.clone(),
        };
        let spec_author_id: &str = match instance_id {
            Some(iid) => finding
                .instances
                .iter()
                .find(|i| i.id == iid)
                .map(|i| i.proposed_by.as_str())
                .unwrap_or(finding.proposed_by.as_str()),
            None => finding.proposed_by.as_str(),
        };
        let spec_hash = target_spec.canonical_hash();
        let cur_verifications: &[VerificationReceipt] = match instance_id {
            Some(iid) => finding
                .instances
                .iter()
                .find(|i| i.id == iid)
                .map(|i| i.verifications.as_slice())
                .unwrap_or(&[]),
            None => finding.verifications.as_slice(),
        };
        if cur_verifications.len() > pre_wait_receipts
            && state.revision > pre_wait_rev
            && let Some(last_receipt) = cur_verifications.last()
            && last_receipt.verification_hash.as_deref() == Some(spec_hash.as_str())
        {
            return Ok(last_receipt.clone());
        }
        let finding_id: (&str, Option<&str>) = (raw_finding_id, instance_id);

        let (mut outcome, mut summary, mut raw_report) = match &target_spec {
            VerificationSpec::HttpReplay {
                method,
                url,
                headers,
                body,
                expect_status,
                expect_body_contains,
                expect_header_contains,
                negative_control_url,
                negative_control_method,
                negative_control_headers,
                negative_control_body,
                negative_control_must_not_contain,
                negative_control_must_not_contain_header,
                object_id_location,
                sentinel_object_id,
            } => {
                let mut pos = match self
                    .http_request(
                        ActorRole::Verifier,
                        verifier_id,
                        HttpProbeRequest {
                            method: method.clone(),
                            url: url.clone(),
                            headers: headers.clone(),
                            body: body.clone(),
                            timeout_secs: Some(30),
                            intent_id: None,
                            session_slot: None,
                            follow_redirects: false,
                            auth_role: None,
                        },
                    )
                    .await
                {
                    Ok(resp) => resp,
                    Err(RuntimeError::Http(e)) => {
                        let msg = format!(
                            "http_replay transport error for {url} (verify upstream_proxy if behind VPN/Burp): {e}"
                        );
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            msg.clone(),
                            serde_json::json!({
                                "kind": "http_replay",
                                "status": "inconclusive",
                                "error": msg,
                            }),
                        );
                    }
                    Err(RuntimeError::Io(e)) => {
                        let msg = format!("http_replay DNS/transport error for {url}: {e}");
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            msg.clone(),
                            serde_json::json!({
                                "kind": "http_replay",
                                "status": "inconclusive",
                                "error": msg,
                            }),
                        );
                    }
                    // A replay the runtime refused to send (operator ban, policy, or an
                    // approval nobody granted) proves nothing either way.
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("verification replay was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let mut pos_full_body = self
                    .load_captured_json_str(&pos.artifact_hash, "/response/body")
                    .unwrap_or_else(|| pos.body_preview.clone());

                let had_credential_headers = headers.keys().any(|k| is_credential_header_name(k));
                let mut hit_expired_auth_wall = is_expired_auth_wall_response(
                    pos.status,
                    &pos_full_body,
                    *expect_status,
                    expect_body_contains.as_deref(),
                    had_credential_headers,
                );
                let mut refreshed_profile_used: Option<String> = None;
                if hit_expired_auth_wall {
                    for (prof_name, prof_hdrs) in
                        self.load_vault_auth_profile_headers_for_url(url, &state)
                    {
                        let merged_hdrs = merge_refreshed_session_headers(headers, &prof_hdrs);
                        if merged_hdrs == *headers {
                            continue;
                        }
                        if let Ok(retry_resp) = self
                            .http_request(
                                ActorRole::Verifier,
                                verifier_id,
                                HttpProbeRequest {
                                    method: method.clone(),
                                    url: url.clone(),
                                    headers: merged_hdrs,
                                    body: body.clone(),
                                    timeout_secs: Some(30),
                                    intent_id: None,
                                    session_slot: None,
                                    follow_redirects: false,
                                    auth_role: None,
                                },
                            )
                            .await
                        {
                            let retry_body = self
                                .load_captured_json_str(&retry_resp.artifact_hash, "/response/body")
                                .unwrap_or_else(|| retry_resp.body_preview.clone());
                            let still_wall = is_expired_auth_wall_response(
                                retry_resp.status,
                                &retry_body,
                                *expect_status,
                                expect_body_contains.as_deref(),
                                true,
                            );
                            pos = retry_resp;
                            pos_full_body = retry_body;
                            hit_expired_auth_wall = still_wall;
                            if !still_wall {
                                refreshed_profile_used = Some(prof_name);
                                break;
                            }
                        }
                    }
                }

                let mut ok = true;
                let mut notes = vec![format!(
                    "positive status={} len={}{}",
                    pos.status,
                    pos.body_len,
                    refreshed_profile_used
                        .as_deref()
                        .map(|p| format!(" (refreshed via auth_profile '{p}')"))
                        .unwrap_or_default()
                )];
                if let Some(want) = expect_status
                    && pos.status != *want
                {
                    ok = false;
                    notes.push(format!("expected status {want}, got {}", pos.status));
                }
                if let Some(needle) = expect_body_contains
                    && !pos_full_body.contains(needle)
                {
                    ok = false;
                    notes.push(format!("positive body missing '{needle}'"));
                }
                if let Some(h_needle) = expect_header_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    && !response_headers_contain(&pos.headers, h_needle)
                {
                    ok = false;
                    notes.push(format!("positive headers missing '{h_needle}'"));
                }
                if !ok && hit_expired_auth_wall {
                    notes.push(
                        "authentication session expired during replay (got login/401/403 wall); refresh `workspace/auth_profiles.json` and re-verify"
                            .into(),
                    );
                    return self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model,
                        finding_id,
                        Some(spec_hash),
                        notes.join("; "),
                        serde_json::json!({
                            "kind": "http_replay",
                            "status": "inconclusive_auth_expired",
                            "notes": notes,
                            "artifact": pos.artifact_hash,
                        }),
                    );
                }
                let has_positive_needle = expect_body_contains
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || expect_header_contains
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());

                // #94 Item 9: Tier-1 Deterministic OriginResponseBaseline Guard — falsify 5xx
                // positive replays that match the target origin's uniform application fault baseline.
                if pos.status >= 500 && is_origin_baseline_guarded_class(finding.class) {
                    let cur_state = self.store.read_arc().unwrap_or_else(|_| Arc::clone(&state));
                    if let Some(sig) = match_origin_fault_baseline(
                        &cur_state,
                        url,
                        pos.status,
                        pos.body_len,
                        &pos_full_body,
                    ) {
                        ok = false;
                        notes.push(format!(
                            "falsified by OriginResponseBaseline guard: positive replay status={} len={} matches target origin '{}' uniform fault template (fingerprint='{}', sample_paths={}) across multiple routes rather than endpoint-specific data/authorization bypass",
                            pos.status,
                            pos.body_len,
                            sig.origin,
                            sig.body_fingerprint,
                            sig.sample_paths.len()
                        ));
                    }
                }
                let is_empty_2xx_with_neg = (pos.status == 204
                    || ((200..300).contains(&pos.status) && pos.body_len == 0))
                    && negative_control_url
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                let has_negative_diff = negative_control_url
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    && (negative_control_must_not_contain
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                        || negative_control_must_not_contain_header
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty())
                        || is_empty_2xx_with_neg);
                if ok && !has_positive_needle && !has_negative_diff {
                    ok = false;
                    notes.push(
                        "falsified: vacuous status-only http_replay spec (must assert non-empty expect_body_contains, expect_header_contains, or negative_control differential)"
                            .into(),
                    );
                }

                // Truth Gate #2 (#85 / #87): Gate A for BrokenAccessControl / PrivilegeEscalation
                // when `pos.status >= 400`. Unqualified error responses (e.g. shared downstream SDK
                // 401/500 or router 404/405) are Falsified; error-differential auth-middleware
                // bypasses are allowed ONLY when `negative_control_url` is declared and ALL 4
                // differential assertions hold.
                let is_bac_or_pe = matches!(
                    finding.class,
                    holmes_kernel::FindingClass::BrokenAccessControl
                        | holmes_kernel::FindingClass::PrivilegeEscalation
                );
                let has_declared_neg_url = negative_control_url
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let is_error_diff_mode = is_bac_or_pe && pos.status >= 400;
                if ok && is_error_diff_mode {
                    if !has_declared_neg_url {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} (must prove 2xx/3xx unauthorized access or supply negative_control_url for business-4xx differential)",
                            finding.class, pos.status
                        ));
                    } else if !(400..500).contains(&pos.status)
                        || matches!(pos.status, 401 | 403 | 404 | 405 | 429)
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} (error-differential proof requires business-layer 4xx positive status excluding 401/403/404/405/429 and 5xx)",
                            finding.class, pos.status
                        ));
                    } else if !has_positive_needle {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} without non-empty expect_body_contains business-error signature",
                            finding.class, pos.status
                        ));
                    }
                }

                // Reflected/HTTP CrossSiteScripting contract: JSON / plain-text responses and
                // HTML/Unicode-escaped reflections (`\u003c`, `&lt;`) are not executable XSS (#40).
                if ok && finding.class == holmes_kernel::FindingClass::CrossSiteScripting {
                    let resp_ct = pos
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.to_ascii_lowercase())
                        .unwrap_or_default();
                    let non_renderable_ct = resp_ct.contains("application/json")
                        || resp_ct.contains("problem+json")
                        || resp_ct.contains("text/plain")
                        || resp_ct.contains("text/csv")
                        || resp_ct.contains("application/octet-stream");
                    let has_unescaped_xss_sink = html_has_unescaped_executable_sink(&pos_full_body);
                    let needle_only_escaped = expect_body_contains.as_deref().is_some_and(|n| {
                        let n_lc = n.to_ascii_lowercase();
                        (n_lc.contains("\\u003c") || n_lc.contains("&lt;") || n_lc.contains("%3c"))
                            && !n_lc.contains('<')
                    });
                    let reflection_escaped_around_needle =
                        expect_body_contains.as_deref().is_some_and(|needle| {
                            !needle.trim().is_empty()
                                && !xss_needle_has_unescaped_reflection_context(
                                    &pos_full_body,
                                    needle,
                                )
                        });
                    if non_renderable_ct
                        || needle_only_escaped
                        || !has_unescaped_xss_sink
                        || reflection_escaped_around_needle
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified by CrossSiteScripting contract: content-type='{}', unescaped_sink={has_unescaped_xss_sink}, escaped_reflection={reflection_escaped_around_needle}",
                            if resp_ct.is_empty() { "(none)" } else { &resp_ct }
                        ));
                    }
                }

                let asserts_html = expect_body_contains.as_deref().is_some_and(|n| {
                    let lc = n.to_ascii_lowercase();
                    lc.contains("<script")
                        || lc.contains("onerror=")
                        || lc.contains("onload=")
                        || lc.contains("<svg")
                });
                if ok
                    && !asserts_html
                    && finding.class != holmes_kernel::FindingClass::CrossSiteScripting
                    && let Ok(parsed_pos_url) = Url::parse(url)
                    && let Some(s404) = crate::telemetry::detect_spa_soft_404(
                        pos.status,
                        parsed_pos_url.path(),
                        &pos.headers,
                        &pos_full_body,
                    )
                {
                    ok = false;
                    notes.push(format!("falsified by SPA Soft-404 guard: {s404}"));
                }

                if ok
                    && let Some(neg_url) = negative_control_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    let neg_method = negative_control_method
                        .clone()
                        .unwrap_or_else(|| method.clone());
                    let neg_body = negative_control_body
                        .clone()
                        .or_else(|| if neg_url == url { body.clone() } else { None });
                    let neg = match self
                        .execute_verification_control_probe(
                            verifier_id,
                            HttpProbeRequest {
                                method: neg_method.clone(),
                                url: neg_url.to_string(),
                                headers: negative_control_headers.clone(),
                                body: neg_body,
                                timeout_secs: Some(30),
                                intent_id: None,
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: None,
                            },
                        )
                        .await
                    {
                        Ok(resp) => resp,
                        Err(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("negative control was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "negative_control_status": "not_executed",
                                    "reason": why,
                                    "notes": notes,
                                }),
                            );
                        }
                    };
                    let neg_full_body = self
                        .load_captured_json_str(&neg.artifact_hash, "/response/body")
                        .unwrap_or_else(|| neg.body_preview.clone());
                    notes.push(format!(
                        "negative_control ({neg_method}) status={}",
                        neg.status
                    ));
                    if let Some(forbidden) = negative_control_must_not_contain
                        && neg_full_body.contains(forbidden)
                    {
                        ok = false;
                        notes.push(format!(
                            "negative control unexpectedly contained '{forbidden}'"
                        ));
                    }
                    if let Some(forbidden_hdr) = negative_control_must_not_contain_header
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        && response_headers_contain(&neg.headers, forbidden_hdr)
                    {
                        ok = false;
                        notes.push(format!(
                            "negative control headers unexpectedly contained '{forbidden_hdr}'"
                        ));
                    }
                    if ok
                        && is_empty_2xx_with_neg
                        && !has_positive_needle
                        && negative_control_must_not_contain
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty())
                        && negative_control_must_not_contain_header
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty())
                        && (neg.status < 400 || neg.status == pos.status)
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified: empty-body {} status-differential requires negative_control error status >= 400 != {}, got {}",
                            pos.status, pos.status, neg.status
                        ));
                    }
                    if ok && is_error_diff_mode {
                        if !matches!(neg.status, 401 | 403) || neg.status == pos.status {
                            ok = false;
                            notes.push(format!(
                                "falsified: error-differential negative control must return auth-denial 401/403 != pos.status ({}), got neg.status={}",
                                pos.status, neg.status
                            ));
                        }
                        if let Some(needle) = expect_body_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            && neg_full_body.contains(needle)
                        {
                            ok = false;
                            notes.push(format!(
                                "falsified: negative control also contained positive business-error needle '{needle}'"
                            ));
                        }
                    }
                } else if ok
                    && is_bac_or_pe
                    && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
                    && headers.keys().any(|k| is_credential_header_name(k))
                {
                    let anon_headers: BTreeMap<String, String> = headers
                        .iter()
                        .filter(|(k, _)| !is_credential_header_name(k))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    let anon_resp = match self
                        .execute_verification_control_probe(
                            verifier_id,
                            HttpProbeRequest {
                                method: method.clone(),
                                url: url.clone(),
                                headers: anon_headers,
                                body: body.clone(),
                                timeout_secs: Some(20),
                                intent_id: None,
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: None,
                            },
                        )
                        .await
                    {
                        Ok(resp) => resp,
                        Err(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("unauthenticated baseline control was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "anon_baseline_status": "not_executed",
                                    "reason": why,
                                    "notes": notes,
                                }),
                            );
                        }
                    };
                    let anon_body = self
                        .load_captured_json_str(&anon_resp.artifact_hash, "/response/body")
                        .unwrap_or_else(|| anon_resp.body_preview.clone());
                    let same_as_pos = if let Some(n) = expect_body_contains
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        anon_body.contains(n)
                    } else if let Some(hn) = expect_header_contains
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        response_headers_contain(&anon_resp.headers, hn)
                    } else {
                        anon_body == pos_full_body
                            && anon_body.len().abs_diff(pos_full_body.len()) <= 16
                    };
                    if (200..300).contains(&anon_resp.status) && same_as_pos {
                        ok = false;
                        notes.push(format!(
                            "falsified: unauthenticated baseline returned matching {} response (len={}; public resource, not BrokenAccessControl)",
                            anon_resp.status,
                            anon_body.len()
                        ));
                    }
                }
                // Truth Gate #2 (#85 / #87 / #89): Gate B ignored-object-ID sentinel control for
                // idempotent 2xx GET/HEAD BrokenAccessControl (and object-scoped PrivilegeEscalation)
                // claims. Note (#89.2): 4xx error-differential claims (`is_error_diff_mode`) already
                // exclude router misses via 401/403 negative control, and handlers that validate
                // request parameters before querying objects legitimately return the same 400 for
                // non-existent IDs — so Gate B runs strictly on 2xx positive responses.
                let has_declared_id_slot = object_id_location
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let gate_b_class_eligible = finding.class
                    == holmes_kernel::FindingClass::BrokenAccessControl
                    || (finding.class == holmes_kernel::FindingClass::PrivilegeEscalation
                        && has_declared_id_slot);
                let gate_b_status_eligible = (200..300).contains(&pos.status);
                if ok
                    && gate_b_class_eligible
                    && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
                    && gate_b_status_eligible
                {
                    let entropy = *Uuid::new_v4().as_bytes();
                    let resolved_sentinel: Option<(String, String, &'static str)> = if let Some(
                        loc,
                    ) =
                        object_id_location
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    {
                        match holmes_kernel::resolve_url_object_id_slot(url, loc) {
                            Ok((slot, orig_id)) => {
                                let chosen_id = match sentinel_object_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    Some(explicit)
                                        if holmes_kernel::sentinel_matches_id_shape(
                                            &orig_id, explicit,
                                        ) =>
                                    {
                                        explicit.to_string()
                                    }
                                    Some(_) => {
                                        notes.push(
                                                "sentinel_object_id did not match original ID shape; substituted shape-preserving random sentinel"
                                                    .into(),
                                            );
                                        holmes_kernel::synthesize_sentinel_for_id(
                                            &orig_id, &entropy,
                                        )
                                    }
                                    None => holmes_kernel::synthesize_sentinel_for_id(
                                        &orig_id, &entropy,
                                    ),
                                };
                                let slot_label = match slot {
                                    holmes_kernel::ResolvedObjectIdSlot::PathSegment(_) => "path",
                                    holmes_kernel::ResolvedObjectIdSlot::QueryParam(_) => "query",
                                };
                                match holmes_kernel::rewrite_url_object_id(url, &slot, &chosen_id) {
                                    Some(u) => Some((u, chosen_id, slot_label)),
                                    None => {
                                        let msg = format!(
                                            "declared object_id_location '{loc}' could not rewrite URL '{url}'"
                                        );
                                        return self.record_inconclusive_receipt(
                                            verifier_id,
                                            verifier_model,
                                            finding_id,
                                            Some(spec_hash),
                                            msg.clone(),
                                            serde_json::json!({
                                                "kind": "http_replay",
                                                "status": "inconclusive_invalid_spec",
                                                "sentinel_status": "not_executed",
                                                "object_id_location": loc,
                                                "reason": msg,
                                                "notes": notes,
                                            }),
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                let msg =
                                    format!("invalid declared object_id_location '{loc}': {err}");
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    msg.clone(),
                                    serde_json::json!({
                                        "kind": "http_replay",
                                        "status": "inconclusive_invalid_spec",
                                        "sentinel_status": "not_executed",
                                        "object_id_location": loc,
                                        "reason": msg,
                                        "notes": notes,
                                    }),
                                );
                            }
                        }
                    } else {
                        holmes_kernel::substitute_fallback_random_sentinel_url(url, &entropy)
                            .map(|(u, sid)| (u, sid, "path"))
                    };

                    if ok
                        && let Some((sentinel_url, sentinel_id, slot_label)) = resolved_sentinel
                        && negative_control_url.as_deref() != Some(sentinel_url.as_str())
                    {
                        let sentinel_resp = match self
                            .execute_verification_control_probe(
                                verifier_id,
                                HttpProbeRequest {
                                    method: method.clone(),
                                    url: sentinel_url.clone(),
                                    headers: headers.clone(),
                                    body: body.clone(),
                                    timeout_secs: Some(20),
                                    intent_id: None,
                                    session_slot: None,
                                    follow_redirects: false,
                                    auth_role: None,
                                },
                            )
                            .await
                        {
                            Ok(resp) => resp,
                            Err(why) => {
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    format!("Gate B sentinel control was not executed: {why}"),
                                    serde_json::json!({
                                        "kind": "http_replay",
                                        "status": "inconclusive_not_executed",
                                        "sentinel_status": "not_executed",
                                        "sentinel_url": sentinel_url,
                                        "reason": why,
                                        "notes": notes,
                                    }),
                                );
                            }
                        };
                        let sentinel_body = self
                            .load_captured_json_str(&sentinel_resp.artifact_hash, "/response/body")
                            .unwrap_or_else(|| sentinel_resp.body_preview.clone());
                        notes.push(format!(
                            "sentinel_control ({slot_label}={sentinel_id}) status={}",
                            sentinel_resp.status
                        ));
                        if let Some(needle) = expect_body_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                        {
                            if sentinel_resp.status == pos.status && sentinel_body.contains(needle)
                            {
                                if holmes_kernel::is_weak_structural_bac_needle(needle)
                                    && sentinel_body != pos_full_body
                                {
                                    let msg = format!(
                                        "Gate B inconclusive: expect_body_contains '{needle}' is a generic structural token also present in sentinel {} skeleton (sentinel len={} vs positive len={}); update expect_body_contains to a victim-specific value",
                                        sentinel_resp.status,
                                        sentinel_body.len(),
                                        pos_full_body.len()
                                    );
                                    return self.record_inconclusive_receipt(
                                        verifier_id,
                                        verifier_model,
                                        finding_id,
                                        Some(spec_hash),
                                        msg.clone(),
                                        serde_json::json!({
                                            "kind": "http_replay",
                                            "status": "inconclusive_weak_needle",
                                            "sentinel_status": sentinel_resp.status,
                                            "sentinel_url": sentinel_url,
                                            "needle": needle,
                                            "reason": msg,
                                            "notes": notes,
                                        }),
                                    );
                                }
                                ok = false;
                                notes.push(format!(
                                    "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned {} response still containing declared needle, len={})",
                                    sentinel_resp.status,
                                    sentinel_body.len()
                                ));
                            }
                        } else if let Some(h_needle) = expect_header_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                        {
                            if sentinel_resp.status == pos.status
                                && response_headers_contain(&sentinel_resp.headers, h_needle)
                            {
                                ok = false;
                                notes.push(format!(
                                    "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned {} response still containing declared header needle)",
                                    sentinel_resp.status
                                ));
                            }
                        } else {
                            notes.push(
                                "hint: declare a victim-specific expect_body_contains needle instead of relying on body-length fallback"
                                    .into(),
                            );
                            if sentinel_resp.status == pos.status
                                && sentinel_body == pos_full_body
                                && sentinel_body.len().abs_diff(pos_full_body.len()) <= 16
                            {
                                ok = false;
                                notes.push(format!(
                                    "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned identical {} response, len={})",
                                    sentinel_resp.status,
                                    sentinel_body.len()
                                ));
                            }
                        }
                    }
                }
                let verdict = if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({ "kind": "http_replay", "ok": ok, "notes": notes, "artifact": pos.artifact_hash }),
                )
            }

            VerificationSpec::HttpSequence { steps } => {
                match self
                    .run_http_sequence_verification(
                        verifier_id,
                        &verifier_model,
                        finding_id,
                        &spec_hash,
                        &finding,
                        steps,
                    )
                    .await?
                {
                    std::ops::ControlFlow::Break(inconc_receipt) => return Ok(inconc_receipt),
                    std::ops::ControlFlow::Continue(triple) => triple,
                }
            }

            VerificationSpec::CommandPoC {
                command,
                args,
                cwd,
                expect_exit_code,
                expect_stdout_contains,
                expect_stderr_contains,
                timeout_secs,
                ..
            } => {
                let (exec_cmd, exec_args) = normalize_shell_command_and_args(command, args);
                let norm_cwd = cwd
                    .as_deref()
                    .map(normalize_workspace_rel_path)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let cmd_action_class = verifier_command_action_class(
                    self.store.workspace_dir().as_path(),
                    command,
                    args,
                );
                let is_local_only_target = finding.target.starts_with("repo:")
                    || finding.target.starts_with("binary:")
                    || finding.target.starts_with("lab:");
                if !is_local_only_target {
                    let _ = self.ensure_proxy().await;
                }
                let poc_started_ms = now_ms();
                let res = match self
                    .exec_shell_with_author(
                        ActorRole::Verifier,
                        verifier_id,
                        Some(spec_author_id),
                        ShellExecRequest {
                            command: exec_cmd,
                            args: exec_args,
                            cwd: norm_cwd,
                            env: BTreeMap::new(),
                            stdin: None,
                            timeout_secs: *timeout_secs,
                            action_class: cmd_action_class,
                            target: Some(finding.target.clone()),
                            intent_id: None,
                            session_slot: None,
                        },
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("PoC was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "command_poc",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let full_stdout = self
                    .load_captured_json_str(&res.artifact_hash, "/stdout")
                    .unwrap_or_else(|| res.stdout_preview.clone());
                let full_stderr = self
                    .load_captured_json_str(&res.artifact_hash, "/stderr")
                    .unwrap_or_else(|| res.stderr_preview.clone());
                let script_invocation_broken = matches!(res.exit_code, Some(2 | 126 | 127))
                    && *expect_exit_code != res.exit_code
                    && (full_stderr.contains("No such file or directory")
                        || full_stderr.contains("can't open file")
                        || full_stderr.contains("SyntaxError")
                        || full_stderr.contains("ModuleNotFoundError")
                        || full_stderr.contains("ImportError")
                        || full_stderr.contains("command not found"));
                let mut ok = !res.timed_out && !script_invocation_broken;
                let mut notes = vec![format!(
                    "exit_code={:?} timed_out={}",
                    res.exit_code, res.timed_out
                )];
                if script_invocation_broken {
                    let err_line = full_stderr
                        .lines()
                        .rfind(|l| !l.trim().is_empty())
                        .unwrap_or("PoC script execution error");
                    notes.push(format!("script invocation error: {err_line}"));
                }
                let has_out_needle = expect_stdout_contains
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || expect_stderr_contains
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                if ok && !has_out_needle {
                    ok = false;
                    notes.push(
                        "falsified: vacuous command_poc without non-empty expect_stdout_contains or expect_stderr_contains"
                            .into(),
                    );
                }
                let cmd_lc = command.trim().to_ascii_lowercase();
                let full_inline = collect_command_and_referenced_scripts(
                    self.store.workspace_dir().as_path(),
                    None,
                    command,
                    args,
                    None,
                );
                let observed_proxy_wire = self.store.read_arc().ok().is_some_and(|after| {
                    after.executions.values().any(|ex| {
                        ex.started_at_ms >= poc_started_ms
                            && matches!(ex.tool.as_str(), "proxy_http" | "proxy_connect")
                            && ex.status == ExecutionStatus::Succeeded
                    })
                });
                let inline_contains_needle = expect_stdout_contains
                    .as_deref()
                    .is_some_and(|n| !n.trim().is_empty() && full_inline.contains(n));
                let inline_prints_literal = {
                    let uncommented: String = full_inline
                        .lines()
                        .map(|l| l.split('#').next().unwrap_or(l))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .to_ascii_lowercase();
                    uncommented.contains("echo ")
                        || uncommented.contains("printf ")
                        || uncommented.contains("print(")
                        || uncommented.contains("sys.stdout.write")
                        || uncommented.contains("console.log(")
                };
                let is_inline_dash_c = args.iter().any(|a| a == "-c") || cmd_lc.contains(" -c ");
                let touches_local_target = (is_local_only_target && !is_inline_dash_c)
                    || ["/targets/", "repo:", "binary:"]
                        .iter()
                        .any(|kw| full_inline.contains(kw));
                let self_echoing = matches!(cmd_lc.as_str(), "echo" | "printf" | "true")
                    || (inline_contains_needle
                        && !observed_proxy_wire
                        && res.receipts_harvested == 0
                        && (!touches_local_target
                            || (!is_local_only_target && inline_prints_literal)));
                if ok && self_echoing {
                    ok = false;
                    notes.push(
                        "falsified: self-echoing command_poc prints its own expected marker without interacting with target"
                            .into(),
                    );
                }
                if let Some(want) = expect_exit_code
                    && res.exit_code != Some(*want)
                {
                    ok = false;
                    notes.push(format!("expected exit {want}, got {:?}", res.exit_code));
                }
                if let Some(needle) = expect_stdout_contains
                    && !full_stdout.contains(needle)
                {
                    ok = false;
                    notes.push(format!("stdout missing '{needle}'"));
                }
                if let Some(needle) = expect_stderr_contains
                    && !full_stderr.contains(needle)
                {
                    ok = false;
                    notes.push(format!("stderr missing '{needle}'"));
                }
                let proxy_wire_exchanges = self.collect_proxy_wire_summaries_since(poc_started_ms);
                let verdict = if res.timed_out || script_invocation_broken {
                    VerificationOutcome::Inconclusive
                } else if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({
                        "kind": "command_poc",
                        "ok": ok,
                        "notes": notes,
                        "artifact": res.artifact_hash,
                        "poc_script_source": clip_str_utf8(&full_inline, 6144),
                        "proxy_wire_exchanges": proxy_wire_exchanges,
                    }),
                )
            }

            VerificationSpec::StaticCodeProof {
                repo_target_id,
                file_path,
                start_line,
                end_line,
                harness_command,
                ..
            } => {
                let excerpt = match self.fs_read(
                    &format!("repo:{repo_target_id}/{file_path}"),
                    Some(*start_line as usize),
                    Some(*end_line as usize),
                ) {
                    Ok(s) => s,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("static_code_proof was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "static_code_proof",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let mut ok = !excerpt.trim().is_empty();
                let mut notes = vec![format!(
                    "verified source slice {file_path}:{start_line}-{end_line} ({} bytes)",
                    excerpt.len()
                )];
                if ok && let Some(cmd_str) = harness_command {
                    let harness_args = vec!["-c".to_string(), cmd_str.clone()];
                    let harness_class = verifier_command_action_class(
                        self.store.workspace_dir().as_path(),
                        "sh",
                        &harness_args,
                    );
                    let res = match self
                        .exec_shell(
                            ActorRole::Verifier,
                            verifier_id,
                            ShellExecRequest {
                                command: "sh".into(),
                                args: harness_args,
                                cwd: None,
                                env: BTreeMap::new(),
                                stdin: None,
                                timeout_secs: 60,
                                action_class: harness_class,
                                target: Some(finding.target.clone()),
                                intent_id: None,
                                session_slot: None,
                            },
                        )
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => match verification_not_executed_reason(&err) {
                            Some(why) => {
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    format!("static_code_proof harness was not executed: {why}"),
                                    serde_json::json!({
                                        "kind": "static_code_proof",
                                        "status": "inconclusive_not_executed",
                                        "reason": why,
                                    }),
                                );
                            }
                            None => return Err(err),
                        },
                    };
                    if res.exit_code != Some(0) {
                        ok = false;
                        notes.push(format!("harness failed exit={:?}", res.exit_code));
                    } else {
                        notes.push("harness exited 0".into());
                    }
                }
                let verdict = if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({ "kind": "static_code_proof", "ok": ok, "excerpt": excerpt }),
                )
            }

            VerificationSpec::CrashTrace {
                input_artifact_hash,
                runner_command,
                expected_signal_or_sanitizer,
                ..
            } => {
                let seed_bytes = self.store.read_artifact(input_artifact_hash)?;
                let rel_seed = format!("scratch/verify_{}.bin", &input_artifact_hash[..12]);
                if let Err(err) =
                    self.fs_write(ActorRole::Verifier, verifier_id, &rel_seed, &seed_bytes)
                {
                    if let Some(why) = verification_not_executed_reason(&err) {
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            format!("crash_trace setup was not executed: {why}"),
                            serde_json::json!({
                                "kind": "crash_trace",
                                "status": "inconclusive_not_executed",
                                "reason": why,
                            }),
                        );
                    }
                    return Err(err);
                }
                let cmd_line = runner_command.replace("{INPUT}", &rel_seed);
                let runner_args = vec!["-c".to_string(), cmd_line];
                let runner_class = verifier_command_action_class(
                    self.store.workspace_dir().as_path(),
                    "sh",
                    &runner_args,
                );
                let res = match self
                    .exec_shell(
                        ActorRole::Verifier,
                        verifier_id,
                        ShellExecRequest {
                            command: "sh".into(),
                            args: runner_args,
                            cwd: None,
                            env: BTreeMap::new(),
                            stdin: None,
                            timeout_secs: 60,
                            action_class: runner_class,
                            target: Some(finding.target.clone()),
                            intent_id: None,
                            session_slot: None,
                        },
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("crash_trace was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "crash_trace",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let combined = format!("{}\n{}", res.stdout_preview, res.stderr_preview);
                let matched = combined.contains(expected_signal_or_sanitizer);
                let verdict = if matched {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    format!("crash trace match={matched} exit={:?}", res.exit_code),
                    serde_json::json!({ "kind": "crash_trace", "matched": matched, "artifact": res.artifact_hash }),
                )
            }

            VerificationSpec::BrowserCheck {
                start_url,
                steps,
                expect_dom_or_cookie,
                expect_cookie_contains,
                expect_dialog_contains,
                auth_profile,
                headers,
                ..
            } => {
                let merged_headers = match self.resolve_verifier_headers(
                    auth_profile.as_deref(),
                    start_url,
                    &state,
                    headers,
                ) {
                    Ok(h) => h,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("browser_check was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "browser_check",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                match self
                    .execute_browser_check_verification(
                        &state,
                        verifier_id,
                        start_url,
                        steps,
                        expect_dom_or_cookie,
                        expect_cookie_contains.as_deref(),
                        expect_dialog_contains.as_deref(),
                        &merged_headers,
                    )
                    .await
                {
                    Ok(res_tuple) => res_tuple,
                    Err(RuntimeError::Sandbox(msg))
                        if msg.contains("no headless browser binary") =>
                    {
                        (
                            VerificationOutcome::Inconclusive,
                            format!("headless browser binary not found on host for {start_url}"),
                            serde_json::json!({ "kind": "browser_check", "status": "inconclusive" }),
                        )
                    }
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("browser_check was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "browser_check",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                }
            }
        };

        // Tier 2 (#88): Narrative-Blind Semantic Judge & Single-Use / Full-Table FN Rescue.
        // Invariants:
        // 1. Input packet NEVER includes Worker-authored `title`, `summary`, `impact`, or `remediation`.
        // 2. Wire-First Axiom: when Tier 1 physical replay failed (`!tier1_passed`), Tier 2 can at
        //    most rescue genuine wire-captured evidence to `NeedsRepair` (never `Verified`).
        let (finding_id, instance_id) = finding_id;
        let mut verifier_model = verifier_model;
        let mut repair_hint: Option<String> = None;
        if outcome != VerificationOutcome::Inconclusive
            && let Some(judge) = self.semantic_judge()
        {
            let tier1_passed = outcome == VerificationOutcome::Verified;
            let packet = self.assemble_blind_judge_packet(
                &finding,
                instance_id,
                &target_spec,
                tier1_passed,
                &summary,
                &raw_report,
            );
            // Skip Tier 2 when Tier 1 failed and there are zero on-wire original captures to rescue.
            let should_invoke_tier2 = tier1_passed || !packet.original_wire_artifacts.is_empty();
            if should_invoke_tier2 {
                let sigma_opt = if tier1_passed {
                    compute_physical_verify_sig(&finding, &target_spec, &packet)
                } else {
                    None
                };
                if let Some((sig, cur_path_tpl)) = sigma_opt {
                    let sig_mutex = {
                        let mut map = self
                            .blind_judge_sigma_ledger
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        Arc::clone(map.entry(sig).or_insert_with(|| {
                            Arc::new(tokio::sync::Mutex::new(SigmaJudgeState::default()))
                        }))
                    };
                    let mut sig_state = sig_mutex.lock().await;
                    let candidate_key = match instance_id {
                        Some(iid) => format!("{finding_id}#{iid}"),
                        None => finding_id.to_string(),
                    };
                    // 1. Positive (`Verified`) representative reuse: safe ONLY because this sibling
                    //    already passed its own independent 0-token Tier-1 physical replay with
                    //    matching `(origin, class, status, skeleton_hash, oracle_sig)`.
                    let verified_rep = sig_state
                        .entries
                        .iter()
                        .find(|e| e.verdict == BlindJudgeVerdict::Verified)
                        .cloned();
                    // 2. Asymmetric Negative Rule: `Falsified` is STRICTLY FORBIDDEN from
                    //    cross-endpoint reuse (`e.path_template != cur_path_tpl`).
                    let same_endpoint_falsified = sig_state
                        .entries
                        .iter()
                        .find(|e| {
                            e.verdict == BlindJudgeVerdict::Falsified
                                && !cur_path_tpl.is_empty()
                                && e.path_template == cur_path_tpl
                        })
                        .cloned();

                    if let Some(rep) = verified_rep {
                        if verifier_model.is_none() && !rep.judge_model.is_empty() {
                            verifier_model = Some(rep.judge_model.clone());
                        }
                        outcome = VerificationOutcome::Verified;
                        summary.push_str(&format!(
                            "; [tier2_blind_judge=verified_representative:{}] {}",
                            rep.finding_id,
                            clip_str_utf8(&rep.reason, 280)
                        ));
                        if let Some(obj) = raw_report.as_object_mut() {
                            obj.insert(
                                "tier2_blind_judge".into(),
                                serde_json::json!({
                                    "model": rep.judge_model,
                                    "reused_verified_representative": rep.finding_id,
                                    "final_outcome": outcome,
                                    "reason": rep.reason,
                                }),
                            );
                        }
                    } else if sig_state.distinct_judged_findings.len() >= 2
                        && !sig_state.distinct_judged_findings.contains(&candidate_key)
                    {
                        if let Some(same_ep) = same_endpoint_falsified {
                            if verifier_model.is_none() && !same_ep.judge_model.is_empty() {
                                verifier_model = Some(same_ep.judge_model.clone());
                            }
                            outcome = VerificationOutcome::Falsified;
                            summary.push_str(&format!(
                                "; [tier2_blind_judge=falsified_same_endpoint:{}] {}",
                                same_ep.finding_id,
                                clip_str_utf8(&same_ep.reason, 280)
                            ));
                        } else {
                            // 3rd+ distinct-endpoint candidate sharing $\sigma_{\text{phys}}$ after
                            // the 2-call BlindJudge cap: never reuse another endpoint's negative
                            // `Falsified` verdict; record `Tier1ReplayedPendingReview` (`0` LLM tokens,
                            // non-blocking for `E8`).
                            outcome = VerificationOutcome::Tier1ReplayedPendingReview;
                            summary.push_str(
                                "; [tier2_blind_judge=throttled_pending_review] Tier-1 physical replay passed; BlindJudge 2-call cap reached for physical signature sigma_phys without cross-endpoint negative reuse",
                            );
                            if let Some(obj) = raw_report.as_object_mut() {
                                obj.insert(
                                    "tier2_blind_judge".into(),
                                    serde_json::json!({
                                        "throttled_by_sigma_phys": true,
                                        "cap_per_sigma_phys": 2,
                                        "final_outcome": outcome,
                                    }),
                                );
                            }
                        }
                    } else {
                        match judge.judge(&packet).await {
                            Ok(decision) => {
                                let judge_label = judge.judge_model_label();
                                if verifier_model.is_none() && !judge_label.is_empty() {
                                    verifier_model = Some(judge_label.clone());
                                }
                                sig_state
                                    .distinct_judged_findings
                                    .insert(candidate_key.clone());
                                sig_state.entries.push(SigmaJudgeEntry {
                                    finding_id: candidate_key,
                                    path_template: cur_path_tpl,
                                    verdict: decision.verdict,
                                    judge_model: judge_label.clone(),
                                    reason: decision.reason.clone(),
                                });
                                apply_tier2_judge_decision(
                                    true,
                                    &judge_label,
                                    decision,
                                    &mut outcome,
                                    &mut repair_hint,
                                    &mut summary,
                                    &mut raw_report,
                                );
                            }
                            Err(err) => {
                                outcome = VerificationOutcome::Inconclusive;
                                summary.push_str(&format!(
                                    " [inconclusive: tier2_blind_judge error: {}]",
                                    clip_str_utf8(&err.to_string(), 240)
                                ));
                            }
                        }
                    }
                } else {
                    match judge.judge(&packet).await {
                        Ok(decision) => {
                            let judge_label = judge.judge_model_label();
                            if verifier_model.is_none() && !judge_label.is_empty() {
                                verifier_model = Some(judge_label.clone());
                            }
                            apply_tier2_judge_decision(
                                tier1_passed,
                                &judge_label,
                                decision,
                                &mut outcome,
                                &mut repair_hint,
                                &mut summary,
                                &mut raw_report,
                            );
                        }
                        Err(err) => {
                            outcome = VerificationOutcome::Inconclusive;
                            summary.push_str(&format!(
                                " [inconclusive: tier2_blind_judge error: {}]",
                                clip_str_utf8(&err.to_string(), 240)
                            ));
                        }
                    }
                }
            }
        }

        // Re-read current finding/instance spec before committing receipt (#47.1 race guard).
        if outcome != VerificationOutcome::Inconclusive
            && let Ok(latest) = self.store.read_arc()
            && let Some(cur_finding) = latest.findings.get(finding_id)
        {
            let latest_hash_matches = match instance_id {
                Some(iid) => cur_finding
                    .instances
                    .iter()
                    .find(|i| i.id == iid)
                    .and_then(|i| i.verification.as_ref())
                    .is_some_and(|s| s.canonical_hash() == spec_hash),
                None => cur_finding.verification.canonical_hash() == spec_hash,
            };
            if !latest_hash_matches {
                outcome = VerificationOutcome::Inconclusive;
                repair_hint = None;
                summary.push_str(" [inconclusive: verification spec changed concurrently]");
            }
        }

        let artifact_src = match instance_id {
            Some(iid) => format!("verify:{finding_id}:{iid}"),
            None => format!("verify:{finding_id}"),
        };
        let report_meta = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/json",
            artifact_src,
            &serde_json::to_vec_pretty(&raw_report)?,
        )?;
        let mut receipt_artifacts: BTreeSet<String> = [report_meta.hash].into();
        if let Some(step_arr) = raw_report.get("step_artifacts").and_then(|v| v.as_array()) {
            for h in step_arr.iter().filter_map(|v| v.as_str()) {
                if receipt_artifacts.len() < 16 {
                    receipt_artifacts.insert(h.to_string());
                }
            }
        }
        let receipt = VerificationReceipt {
            id: format!("ver-{}", &Uuid::new_v4().simple().to_string()[..12]),
            finding_id: finding_id.to_string(),
            verifier_id: verifier_id.to_string(),
            verifier_model,
            verification_hash: Some(spec_hash),
            outcome,
            summary,
            repair_hint,
            artifact_hashes: receipt_artifacts,
            verified_at_ms: now_ms(),
        };
        let updated = match instance_id {
            Some(iid) => {
                let mut st = self.store.verify_finding_instance(
                    ActorRole::Verifier,
                    verifier_id,
                    finding_id,
                    iid,
                    receipt.clone(),
                )?;
                if receipt.outcome == VerificationOutcome::Verified
                    && let Some(cur_f) = st.findings.get(finding_id)
                    && !matches!(
                        cur_f.status,
                        FindingStatus::Signed | FindingStatus::Candidate
                    )
                    && let Some(cur_inst) = cur_f.instances.iter().find(|i| i.id == iid)
                    && cur_inst.status == holmes_kernel::InstanceVerificationStatus::Verified
                    && let Some(inst_sev) = cur_inst.severity_candidate
                    && inst_sev.severity_rank() > cur_f.severity_candidate.severity_rank()
                {
                    let from_sev = cur_f.severity_candidate;
                    let base_sev = cur_f.base_severity_candidate.unwrap_or(from_sev);
                    let clamped_to = holmes_kernel::SeverityCandidate::from_rank(
                        inst_sev
                            .severity_rank()
                            .min(base_sev.severity_rank().saturating_add(1)),
                    );
                    if clamped_to.severity_rank() > from_sev.severity_rank() {
                        let esc_reason = format!(
                            "Escalated monotonically by independently verified instance '{iid}' at {}",
                            cur_inst.location
                        );
                        if let Ok(esc_st) = self.store.escalate_finding_severity(
                            ActorRole::Verifier,
                            verifier_id,
                            finding_id,
                            iid,
                            from_sev,
                            clamped_to,
                            esc_reason,
                        ) {
                            st = esc_st;
                        }
                    }
                }
                st
            }
            None => {
                let mut st =
                    self.store
                        .verify_finding(ActorRole::Verifier, verifier_id, receipt.clone())?;
                if receipt.outcome == VerificationOutcome::Verified
                    && let Some(cur_f) = st.findings.get(finding_id)
                    && cur_f.status == FindingStatus::Verified
                    && let Some((iid, loc, inst_sev)) = cur_f
                        .instances
                        .iter()
                        .filter(|i| i.status == holmes_kernel::InstanceVerificationStatus::Verified)
                        .filter_map(|i| {
                            i.severity_candidate
                                .map(|sev| (i.id.clone(), i.location.clone(), sev))
                        })
                        .max_by_key(|(_, _, sev)| sev.severity_rank())
                    && inst_sev.severity_rank() > cur_f.severity_candidate.severity_rank()
                {
                    let from_sev = cur_f.severity_candidate;
                    let base_sev = cur_f.base_severity_candidate.unwrap_or(from_sev);
                    let clamped_to = holmes_kernel::SeverityCandidate::from_rank(
                        inst_sev
                            .severity_rank()
                            .min(base_sev.severity_rank().saturating_add(1)),
                    );
                    if clamped_to.severity_rank() > from_sev.severity_rank() {
                        let esc_reason = format!(
                            "Escalated monotonically by independently verified instance '{iid}' at {loc}"
                        );
                        if let Ok(esc_st) = self.store.escalate_finding_severity(
                            ActorRole::Verifier,
                            verifier_id,
                            finding_id,
                            &iid,
                            from_sev,
                            clamped_to,
                            esc_reason,
                        ) {
                            st = esc_st;
                        }
                    }
                }
                st
            }
        };
        let new_status = updated
            .findings
            .get(finding_id)
            .map(|f| f.status)
            .unwrap_or(FindingStatus::Candidate);
        let _ = self.events.send(RuntimeEvent::FindingUpdated {
            case_id: updated.case_id.clone(),
            finding_id: finding_id.to_string(),
            status: new_status,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(receipt)
    }
}

fn apply_tier2_judge_decision(
    tier1_passed: bool,
    judge_label: &str,
    decision: crate::broker::BlindJudgeDecision,
    outcome: &mut VerificationOutcome,
    repair_hint: &mut Option<String>,
    summary: &mut String,
    raw_report: &mut serde_json::Value,
) {
    let mut clamped_from_verified = false;
    match (tier1_passed, decision.verdict) {
        (true, BlindJudgeVerdict::Verified) => {
            *outcome = VerificationOutcome::Verified;
            summary.push_str(&format!(
                "; [tier2_blind_judge=verified] {}",
                clip_str_utf8(&decision.reason, 320)
            ));
        }
        (_, BlindJudgeVerdict::Falsified) => {
            *outcome = VerificationOutcome::Falsified;
            summary.push_str(&format!(
                "; [tier2_blind_judge=falsified] {}",
                clip_str_utf8(&decision.reason, 360)
            ));
        }
        (true, BlindJudgeVerdict::NeedsRepair) => {
            *outcome = VerificationOutcome::NeedsRepair;
            let hint = decision
                .repair_hint
                .clone()
                .filter(|h| !h.trim().is_empty())
                .unwrap_or_else(|| decision.reason.clone());
            *repair_hint = Some(clip_str_utf8(&hint, 512));
            summary.push_str(&format!(
                "; [tier2_blind_judge=needs_repair] {}",
                clip_str_utf8(&decision.reason, 320)
            ));
        }
        (false, BlindJudgeVerdict::NeedsRepair | BlindJudgeVerdict::Verified) => {
            // Enforce Wire-First Axiom: failed Tier 1 physical replay can NEVER
            // become `Verified` directly; clamp to `NeedsRepair` for spec rewrite.
            clamped_from_verified = decision.verdict == BlindJudgeVerdict::Verified;
            *outcome = VerificationOutcome::NeedsRepair;
            let hint = decision
                .repair_hint
                .clone()
                .filter(|h| !h.trim().is_empty())
                .unwrap_or_else(|| decision.reason.clone());
            *repair_hint = Some(clip_str_utf8(&hint, 512));
            summary.push_str(&format!(
                "; [tier2_blind_judge=needs_repair{}] {}",
                if clamped_from_verified {
                    " (clamped: tier1 physical replay required before Verified)"
                } else {
                    ""
                },
                clip_str_utf8(&decision.reason, 320)
            ));
        }
    }
    if let Some(obj) = raw_report.as_object_mut() {
        obj.insert(
            "tier2_blind_judge".into(),
            serde_json::json!({
                "model": judge_label,
                "raw_verdict": decision.verdict,
                "clamped_from_verified": clamped_from_verified,
                "final_outcome": *outcome,
                "reason": decision.reason,
                "repair_hint": *repair_hint,
            }),
        );
    }
}

fn canonicalize_json_skeleton_for_verify(v: &serde_json::Value, depth: usize, out: &mut String) {
    if depth > 6 {
        out.push_str("\"*\"");
        return;
    }
    match v {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(_) => out.push('0'),
        serde_json::Value::String(s) => {
            if s.is_empty() {
                out.push_str("\"\"");
            } else {
                out.push_str("\"S\"");
            }
        }
        serde_json::Value::Array(arr) => {
            out.push('[');
            if let Some(first) = arr.first() {
                canonicalize_json_skeleton_for_verify(first, depth + 1, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (idx, k) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(k);
                out.push_str("\":");
                let val = &map[k];
                if depth == 0
                    && matches!(
                        k.to_ascii_lowercase().as_str(),
                        "code" | "status" | "errcode" | "error_code" | "ret"
                    )
                    && (val.is_number() || val.is_boolean())
                {
                    out.push_str(&val.to_string());
                } else {
                    canonicalize_json_skeleton_for_verify(val, depth + 1, out);
                }
            }
            out.push('}');
        }
    }
}

fn compute_verify_body_skeleton_hash(body: &str) -> String {
    let trimmed = body.trim();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let mut skel = String::with_capacity(256);
        canonicalize_json_skeleton_for_verify(&val, 0, &mut skel);
        return blake3::hash(skel.as_bytes()).to_hex().to_string()[..24].to_string();
    }
    let mut norm = String::with_capacity(trimmed.len().min(2048));
    let mut prev_digit = false;
    for ch in trimmed.chars().take(2048) {
        if ch.is_ascii_digit() {
            if !prev_digit {
                norm.push('#');
                prev_digit = true;
            }
        } else {
            prev_digit = false;
            if ch.is_whitespace() {
                if !norm.ends_with(' ') {
                    norm.push(' ');
                }
            } else {
                norm.push(ch.to_ascii_lowercase());
            }
        }
    }
    blake3::hash(norm.as_bytes()).to_hex().to_string()[..24].to_string()
}

fn compute_physical_verify_sig(
    finding: &holmes_kernel::Finding,
    spec: &VerificationSpec,
    packet: &BlindJudgePacket,
) -> Option<(PhysicalVerifySig, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(finding)?;
    let (oracle_sig, raw_url) = match spec {
        VerificationSpec::HttpReplay {
            url,
            expect_status,
            expect_body_contains,
            expect_header_contains,
            negative_control_url,
            negative_control_headers,
            object_id_location,
            sentinel_object_id,
            ..
        } => (
            format!(
                "http_replay:st={:?}:b={}:h={}:nc={}:oid={}",
                expect_status,
                expect_body_contains.is_some(),
                expect_header_contains.is_some(),
                negative_control_url.is_some() || !negative_control_headers.is_empty(),
                object_id_location.is_some() || sentinel_object_id.is_some(),
            ),
            Some(url.as_str()),
        ),
        VerificationSpec::HttpSequence { steps } => (
            format!("http_sequence:steps={}", steps.len()),
            steps.last().map(|s| s.url.as_str()),
        ),
        _ => return None,
    };
    let ev = packet.tier1_wire_evidence.last()?;
    let status = ev
        .pointer("/response/status")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())?;
    let resp_body = ev
        .pointer("/response/body")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let skeleton_hash = compute_verify_body_skeleton_hash(resp_body);
    let path_template = raw_url
        .and_then(|u| {
            let clean = holmes_kernel::sanitize_sequence_template_url(u);
            Url::parse(&clean).ok()
        })
        .map(|u| holmes_kernel::endpoint_path_template(u.path()))
        .unwrap_or_default();
    Some((
        PhysicalVerifySig {
            origin,
            class: finding.class,
            status,
            skeleton_hash,
            oracle_sig,
        },
        path_template,
    ))
}
