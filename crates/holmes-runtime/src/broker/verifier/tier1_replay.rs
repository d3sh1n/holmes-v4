//! Tier-1 physical replay across `HttpReplay`, `HttpSequence`, `CommandPoC`, `StaticCodeProof`, `CrashTrace`, and `BrowserCheck`, plus Tier-2 Blind Judge orchestration.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use holmes_kernel::{
    ActorRole, CaseOperationalState, ExecutionStatus, FindingStatus, VerificationAssurance,
    VerificationOutcome, VerificationReceipt, VerificationSpec,
};
use url::Url;
use uuid::Uuid;

use super::blind_judge_packet::clip_str_utf8;
use super::http_sequence::{
    interpolate_known_vars_lossless, is_5xx_verbose_disclosure_exempt,
    is_origin_baseline_guarded_class, match_origin_fault_baseline,
    response_headers_contain, seed_run_scoped_random_vars,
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

        let mut pre_persisted_stage1: Option<(crate::broker::BlindJudgePacket, usize)> = None;
        let (mut outcome, mut summary, mut raw_report) = match super::persisted_stage1::inspect_receipt_linked_stage1_reentry(
            &self.store,
            cur_verifications,
            &target_spec,
            &spec_hash,
        ) {
            super::persisted_stage1::Stage1ReentryDisposition::RehydratePersistedStage1 {
                summary,
                raw_report,
                packet,
                prior_stage2_failures,
            } => {
                pre_persisted_stage1 = Some((*packet, prior_stage2_failures));
                (VerificationOutcome::Verified, summary, raw_report)
            }
            super::persisted_stage1::Stage1ReentryDisposition::ConvergePendingReviewMissingStatefulPacket {
                summary,
                raw_report,
            } => (
                VerificationOutcome::Tier1ReplayedPendingReview,
                summary,
                raw_report,
            ),
            super::persisted_stage1::Stage1ReentryDisposition::RunStage1Normally => match &target_spec {
            VerificationSpec::HttpReplay {
                method,
                url: raw_url,
                headers: raw_headers,
                body: raw_body,
                expect_status,
                expect_body_contains: raw_expect_body_contains,
                expect_header_contains: raw_expect_header_contains,
                negative_control_url: raw_negative_control_url,
                negative_control_method,
                negative_control_headers: raw_negative_control_headers,
                negative_control_body: raw_negative_control_body,
                negative_control_must_not_contain: raw_negative_control_must_not_contain,
                negative_control_must_not_contain_header:
                    raw_negative_control_must_not_contain_header,
                object_id_location,
                sentinel_object_id,
            } => {
                // v4.2.3 P2.10 / R2: Run-scoped fresh random variables (`{{random_slug}}`, `{{random_uuid}}`)
                // shared deterministically across positive request, assertions, and negative control within this run.
                let replay_vars = seed_run_scoped_random_vars();
                let rendered_url = interpolate_known_vars_lossless(raw_url, &replay_vars);
                let url = &rendered_url;
                let rendered_headers: BTreeMap<String, String> = raw_headers
                    .iter()
                    .map(|(k, v)| (k.clone(), interpolate_known_vars_lossless(v, &replay_vars)))
                    .collect();
                let headers = &rendered_headers;
                let rendered_body = raw_body
                    .as_deref()
                    .map(|b| interpolate_known_vars_lossless(b, &replay_vars));
                let body = &rendered_body;
                let rendered_expect_body = raw_expect_body_contains
                    .as_deref()
                    .map(|s| interpolate_known_vars_lossless(s, &replay_vars));
                let expect_body_contains = &rendered_expect_body;
                let rendered_expect_header = raw_expect_header_contains
                    .as_deref()
                    .map(|s| interpolate_known_vars_lossless(s, &replay_vars));
                let expect_header_contains = &rendered_expect_header;
                let rendered_neg_url = raw_negative_control_url
                    .as_deref()
                    .map(|s| interpolate_known_vars_lossless(s, &replay_vars));
                let negative_control_url = &rendered_neg_url;
                let rendered_neg_headers: BTreeMap<String, String> = raw_negative_control_headers
                    .iter()
                    .map(|(k, v)| (k.clone(), interpolate_known_vars_lossless(v, &replay_vars)))
                    .collect();
                let negative_control_headers = &rendered_neg_headers;
                let rendered_neg_body = raw_negative_control_body
                    .as_deref()
                    .map(|s| interpolate_known_vars_lossless(s, &replay_vars));
                let negative_control_body = &rendered_neg_body;
                let rendered_neg_must_not = raw_negative_control_must_not_contain
                    .as_deref()
                    .map(|s| interpolate_known_vars_lossless(s, &replay_vars));
                let negative_control_must_not_contain = &rendered_neg_must_not;
                let rendered_neg_must_not_hdr = raw_negative_control_must_not_contain_header
                    .as_deref()
                    .map(|s| interpolate_known_vars_lossless(s, &replay_vars));
                let negative_control_must_not_contain_header = &rendered_neg_must_not_hdr;
                let mut write_sentinel_indistinguishable = false;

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
                            suppress_ambient_headers: std::collections::BTreeSet::new(),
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
                                    suppress_ambient_headers: std::collections::BTreeSet::new(),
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
                // positive replays that match the target origin's uniform application fault baseline
                // (exempting genuine verbose stack-trace / internal-symbol disclosures).
                if pos.status >= 500
                    && is_origin_baseline_guarded_class(finding.class)
                    && !is_5xx_verbose_disclosure_exempt(
                        finding.class,
                        expect_body_contains.as_deref(),
                        &pos_full_body,
                    )
                {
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
                    let mut suppress_ambient: BTreeSet<String> = headers
                        .keys()
                        .filter(|k| {
                            !holmes_kernel::is_sensitive_header_name(k)
                                && !negative_control_headers
                                    .keys()
                                    .any(|nk| nk.eq_ignore_ascii_case(k))
                        })
                        .map(|k| k.trim().to_ascii_lowercase())
                        .collect();
                    if headers
                        .keys()
                        .any(|k| holmes_kernel::is_client_ip_header_name(k))
                    {
                        for k in headers.keys() {
                            if holmes_kernel::is_client_ip_header_name(k)
                                && !negative_control_headers
                                    .keys()
                                    .any(|nk| nk.eq_ignore_ascii_case(k))
                            {
                                suppress_ambient.insert(k.trim().to_ascii_lowercase());
                            }
                        }
                    }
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
                                suppress_ambient_headers: suppress_ambient,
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
                    let (pos_env_verdict, pos_bcode) =
                        holmes_kernel::EndpointObservation::classify_envelope_with_spec(
                            pos.status,
                            None,
                            pos_full_body.as_bytes(),
                            None,
                            None,
                        );
                    let (neg_env_verdict, neg_bcode) =
                        holmes_kernel::EndpointObservation::classify_envelope_with_spec(
                            neg.status,
                            None,
                            neg_full_body.as_bytes(),
                            None,
                            None,
                        );
                    let has_envelope_denial_diff = pos_env_verdict
                        == holmes_kernel::EnvelopeVerdict::BusinessSuccess
                        && neg_env_verdict == holmes_kernel::EnvelopeVerdict::BusinessDenied
                        && (pos_bcode != neg_bcode || neg_bcode.is_some());
                    if ok
                        && is_empty_2xx_with_neg
                        && !has_positive_needle
                        && negative_control_must_not_contain
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty())
                        && negative_control_must_not_contain_header
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty())
                        && !has_envelope_denial_diff
                        && (neg.status < 400 || neg.status == pos.status)
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified: empty-body {} status-differential requires negative_control error status >= 400 != {} (or BusinessSuccess vs BusinessDenied envelope differential), got {}",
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
                                suppress_ambient_headers: std::collections::BTreeSet::new(),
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
                    let (pos_env_v, _) =
                        holmes_kernel::EndpointObservation::classify_envelope_with_spec(
                            pos.status,
                            None,
                            pos_full_body.as_bytes(),
                            None,
                            None,
                        );
                    let (anon_env_v, _) =
                        holmes_kernel::EndpointObservation::classify_envelope_with_spec(
                            anon_resp.status,
                            None,
                            anon_body.as_bytes(),
                            None,
                            None,
                        );
                    let anon_is_envelope_denied = pos_env_v
                        == holmes_kernel::EnvelopeVerdict::BusinessSuccess
                        && anon_env_v == holmes_kernel::EnvelopeVerdict::BusinessDenied;
                    let same_as_pos = if anon_is_envelope_denied {
                        false
                    } else if let Some(n) = expect_body_contains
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
                                    suppress_ambient_headers: std::collections::BTreeSet::new(),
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
                // v4.2.3 P2.9: Unauthenticated single-step DELETE/PATCH Gate B nonexistent sentinel check.
                // When an anonymous write endpoint returns 2xx and a shape-matched nonexistent sentinel ID
                // returns the exact same 2xx status and response skeleton without readback persistence proof,
                // mark `write_sentinel_indistinguishable_without_readback = true` and cap severity <= Medium (CWE-306).
                if ok
                    && gate_b_status_eligible
                    && !had_credential_headers
                    && matches!(method.to_ascii_uppercase().as_str(), "DELETE" | "PATCH")
                {
                    let entropy = *Uuid::new_v4().as_bytes();
                    let anon_write_sentinel = if let Some(loc) = object_id_location
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        holmes_kernel::resolve_url_object_id_slot(url, loc)
                            .ok()
                            .and_then(|(slot, orig_id)| {
                                let sid =
                                    holmes_kernel::synthesize_sentinel_for_id(&orig_id, &entropy);
                                holmes_kernel::rewrite_url_object_id(url, &slot, &sid)
                                    .map(|u| (u, sid))
                            })
                    } else {
                        holmes_kernel::substitute_fallback_random_sentinel_url(url, &entropy)
                    };
                    if let Some((sentinel_url, sentinel_id)) = anon_write_sentinel
                        && sentinel_url != *url
                        && negative_control_url.as_deref() != Some(sentinel_url.as_str())
                        && let Ok(sentinel_resp) = self
                            .execute_verification_control_probe(
                                verifier_id,
                                HttpProbeRequest {
                                    method: method.clone(),
                                    url: sentinel_url,
                                    headers: headers.clone(),
                                    body: body.clone(),
                                    timeout_secs: Some(20),
                                    intent_id: None,
                                    session_slot: None,
                                    follow_redirects: false,
                                    auth_role: None,
                                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                                },
                            )
                            .await
                    {
                        let sentinel_body = self
                            .load_captured_json_str(&sentinel_resp.artifact_hash, "/response/body")
                            .unwrap_or_else(|| sentinel_resp.body_preview.clone());
                        if sentinel_resp.status == pos.status
                            && compute_verify_body_skeleton_hash(&sentinel_body)
                                == compute_verify_body_skeleton_hash(&pos_full_body)
                        {
                            write_sentinel_indistinguishable = true;
                            notes.push(format!(
                                "anon_write_sentinel (id={sentinel_id}) returned matching {} skeleton without readback persistence proof; capped at Medium (CWE-306)",
                                sentinel_resp.status
                            ));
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
                    serde_json::json!({
                        "kind": "http_replay",
                        "ok": ok,
                        "notes": notes,
                        "artifact": pos.artifact_hash,
                        "write_sentinel_indistinguishable_without_readback": write_sentinel_indistinguishable,
                    }),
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
                let repo_roots_cmd: Vec<String> = self
                    .store
                    .read_arc()
                    .ok()
                    .map(|st| {
                        st.targets
                            .values()
                            .filter_map(|t| match t {
                                holmes_kernel::TargetSpec::RepoPath { path, .. } => {
                                    let mut roots = vec![path.clone()];
                                    if let Ok(c) = std::fs::canonicalize(path) {
                                        let cs = c.to_string_lossy().into_owned();
                                        if cs != *path {
                                            roots.push(cs);
                                        }
                                    }
                                    Some(roots)
                                }
                                _ => None,
                            })
                            .flatten()
                            .collect()
                    })
                    .unwrap_or_default();
                let is_inline_dash_c = args.iter().any(|a| a == "-c") || cmd_lc.contains(" -c ");
                let touches_local_target = (is_local_only_target && !is_inline_dash_c)
                    || ["/targets/", "repo:", "binary:"]
                        .iter()
                        .any(|kw| full_inline.contains(kw))
                    || repo_roots_cmd
                        .iter()
                        .any(|r| !r.is_empty() && full_inline.contains(r.as_str()));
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
                dataflow_summary,
                harness_command,
                expect_harness_stdout_contains,
                trace_spans,
                preconditions,
                ..
            } => {
                const MAX_SPAN_LINES: u32 = 80;
                const MAX_SPAN_BYTES: usize = 2_560;
                const MAX_TOTAL_SPANS_BYTES: usize = 12_288;

                let mut remaining_budget = MAX_TOTAL_SPANS_BYTES;
                let mut ok = true;
                let mut notes: Vec<String> = Vec::new();
                let mut step_artifacts: Vec<String> = Vec::new();

                let mut read_span = |role_label: &str,
                                     rid: &str,
                                     rel: &str,
                                     s_line: u32,
                                     e_line: u32,
                                     note_opt: Option<&str>|
                 -> std::result::Result<serde_json::Value, (bool, String)> {
                    let s_eff = s_line.max(1);
                    let e_eff = e_line.max(s_eff);
                    let capped_end = e_eff.min(s_eff.saturating_add(MAX_SPAN_LINES - 1));
                    let lines_clipped = capped_end < e_eff;
                    let spec_path = format!("repo:{rid}/{rel}");
                    let raw_excerpt = match self.fs_read(
                        &spec_path,
                        Some(s_eff as usize),
                        Some(capped_end as usize),
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            if matches!(
                                err,
                                RuntimeError::ApprovalRejected(_)
                                    | RuntimeError::ApprovalTimedOut(_)
                            ) {
                                return Err((true, err.to_string()));
                            }
                            return Err((false, format!("could not read {spec_path}: {err}")));
                        }
                    };
                    if raw_excerpt.trim().is_empty() {
                        return Err((
                            false,
                            format!("empty source span at {spec_path}:{s_eff}-{capped_end}"),
                        ));
                    }
                    let sanitized = crate::code_graph::sanitize_untrusted_repo_slice(&raw_excerpt);
                    let budget = remaining_budget.min(MAX_SPAN_BYTES);
                    let mut clipped = clip_str_utf8(&sanitized, budget);
                    remaining_budget = remaining_budget.saturating_sub(clipped.len());
                    if lines_clipped {
                        clipped.push_str(&format!(
                            "\n[SPAN CLIPPED to {MAX_SPAN_LINES} lines (requested {s_eff}-{e_eff})]"
                        ));
                    }
                    let wrapped =
                        format!("<untrusted_repo_slice>\n{clipped}\n</untrusted_repo_slice>");
                    let mut obj = serde_json::json!({
                        "role": role_label,
                        "repo_target_id": rid,
                        "file_path": rel,
                        "start_line": s_eff,
                        "end_line": e_eff,
                        "excerpt_bytes": clipped.len(),
                        "excerpt": wrapped,
                    });
                    if let Some(n) = note_opt.map(str::trim).filter(|s| !s.is_empty())
                        && let Some(map) = obj.as_object_mut()
                    {
                        map.insert(
                            "note".into(),
                            serde_json::json!(clip_str_utf8(
                                &holmes_kernel::strip_ansi_and_control_chars(n),
                                200
                            )),
                        );
                    }
                    Ok(obj)
                };

                let primary_span = match read_span(
                    "primary",
                    repo_target_id,
                    file_path,
                    *start_line,
                    *end_line,
                    None,
                ) {
                    Ok(v) => {
                        let bytes = v
                            .get("excerpt_bytes")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        notes.push(format!(
                            "verified primary source slice {repo_target_id}/{file_path}:{start_line}-{end_line} ({bytes} bytes)"
                        ));
                        Some(v)
                    }
                    Err((true, why)) => {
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
                    Err((false, why)) => {
                        ok = false;
                        notes.push(format!("falsified: {why}"));
                        None
                    }
                };

                let mut resolved_trace_spans: Vec<serde_json::Value> = Vec::with_capacity(
                    trace_spans
                        .len()
                        .min(holmes_kernel::MAX_STATIC_CODE_PROOF_SPANS),
                );
                for span in trace_spans
                    .iter()
                    .take(holmes_kernel::MAX_STATIC_CODE_PROOF_SPANS)
                {
                    let rid = span
                        .repo_target_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(repo_target_id.as_str())
                        .trim_start_matches("repo:");
                    let role_str = serde_json::to_value(span.role)
                        .ok()
                        .and_then(|v| v.as_str().map(ToOwned::to_owned))
                        .unwrap_or_else(|| "propagator".to_string());
                    match read_span(
                        &role_str,
                        rid,
                        &span.file_path,
                        span.start_line,
                        span.end_line,
                        span.note.as_deref(),
                    ) {
                        Ok(v) => resolved_trace_spans.push(v),
                        Err((true, why)) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("static_code_proof trace span was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "static_code_proof",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        Err((false, why)) => {
                            ok = false;
                            notes.push(format!("falsified trace_span: {why}"));
                        }
                    }
                }
                if !resolved_trace_spans.is_empty() {
                    notes.push(format!(
                        "resolved {} trace_span(s)",
                        resolved_trace_spans.len()
                    ));
                }

                let sanitized_summary = clip_str_utf8(
                    &holmes_kernel::strip_ansi_and_control_chars(dataflow_summary),
                    1_536,
                );
                let mut all_spans: Vec<serde_json::Value> = Vec::new();
                if let Some(ref p) = primary_span {
                    all_spans.push(p.clone());
                }
                all_spans.extend(resolved_trace_spans.iter().cloned());

                let mut slice_artifact_hash: Option<String> = None;
                if primary_span.is_some() || !resolved_trace_spans.is_empty() {
                    let bundle = serde_json::json!({
                        "schema": "holmes.code_slice.v1",
                        "repo_target_id": repo_target_id,
                        "primary_span": primary_span,
                        "trace_spans": resolved_trace_spans,
                        "dataflow_summary_unverified_claim": sanitized_summary,
                        "preconditions": preconditions,
                    });
                    if let Ok(bytes) = serde_json::to_vec(&bundle)
                        && let Ok(meta) = self.store.store_artifact(
                            ActorRole::Verifier,
                            verifier_id,
                            "application/vnd.holmes.code-slice+json",
                            format!("code-slice:{}", finding_id.0),
                            &bytes,
                        )
                    {
                        step_artifacts.push(meta.hash.clone());
                        slice_artifact_hash = Some(meta.hash);
                    }
                }

                let mut harness_passed = false;
                let mut harness_report: Option<serde_json::Value> = None;
                if ok && let Some(cmd_raw) = harness_command.as_deref() {
                    let cmd_str = cmd_raw.trim();
                    let harness_args = vec!["-c".to_string(), cmd_str.to_string()];
                    let full_inline = collect_command_and_referenced_scripts(
                        self.store.workspace_dir().as_path(),
                        None,
                        "sh",
                        &harness_args,
                        None,
                    );
                    let repo_roots: Vec<String> = self
                        .store
                        .read_arc()
                        .ok()
                        .map(|st| {
                            st.targets
                                .values()
                                .filter_map(|t| match t {
                                    holmes_kernel::TargetSpec::RepoPath { path, .. } => {
                                        let mut roots = vec![path.clone()];
                                        if let Ok(c) = std::fs::canonicalize(path) {
                                            let cs = c.to_string_lossy().into_owned();
                                            if cs != *path {
                                                roots.push(cs);
                                            }
                                        }
                                        Some(roots)
                                    }
                                    _ => None,
                                })
                                .flatten()
                                .collect()
                        })
                        .unwrap_or_default();
                    let cmd_lc = cmd_str.to_ascii_lowercase();
                    let first_tok = cmd_lc.split_whitespace().next().unwrap_or("");
                    let bare_trivial = matches!(first_tok, "echo" | "printf" | "true");
                    let touches_local_target = ["/targets/", "repo:", "binary:"]
                        .iter()
                        .any(|kw| full_inline.contains(kw))
                        || repo_roots
                            .iter()
                            .any(|r| !r.is_empty() && full_inline.contains(r.as_str()));
                    let needle_opt = expect_harness_stdout_contains
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let inline_contains_needle =
                        needle_opt.is_some_and(|n| full_inline.contains(n));
                    let inline_prints_literal = {
                        let lc = full_inline.to_ascii_lowercase();
                        lc.contains("echo ")
                            || lc.contains("echo\"")
                            || lc.contains("echo'")
                            || lc.contains("printf ")
                            || lc.contains("print(")
                            || lc.contains("sys.stdout.write")
                            || lc.contains("console.log(")
                    };
                    let self_echoing = (bare_trivial && !touches_local_target)
                        || (inline_contains_needle
                            && inline_prints_literal
                            && !touches_local_target);
                    if self_echoing {
                        ok = false;
                        notes.push(
                            "falsified: self-echoing harness_command prints expected output without touching an authorized repository target"
                                .into(),
                        );
                        harness_report = Some(serde_json::json!({
                            "command": clip_str_utf8(cmd_str, 1_024),
                            "rejected_self_echo": true,
                        }));
                    } else {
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
                                        format!(
                                            "static_code_proof harness was not executed: {why}"
                                        ),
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
                        let full_stdout = self
                            .load_captured_json_str(&res.artifact_hash, "/stdout")
                            .unwrap_or_else(|| res.stdout_preview.clone());
                        let full_stderr = self
                            .load_captured_json_str(&res.artifact_hash, "/stderr")
                            .unwrap_or_else(|| res.stderr_preview.clone());
                        if !res.artifact_hash.is_empty() {
                            step_artifacts.push(res.artifact_hash.clone());
                        }
                        let mut run_ok = !res.timed_out && res.exit_code == Some(0);
                        if res.timed_out {
                            notes.push("harness timed out".into());
                        } else if res.exit_code != Some(0) {
                            notes.push(format!("harness failed exit={:?}", res.exit_code));
                        } else {
                            notes.push("harness exited 0".into());
                        }
                        if run_ok
                            && let Some(needle) = needle_opt
                            && !full_stdout.contains(needle)
                        {
                            run_ok = false;
                            notes.push(format!("harness stdout missing '{needle}'"));
                        } else if run_ok && needle_opt.is_some() {
                            notes.push("harness stdout matched expected marker".into());
                        }
                        harness_passed = run_ok;
                        if !run_ok {
                            ok = false;
                        }
                        let clean_out = clip_str_utf8(
                            &holmes_kernel::strip_ansi_and_control_chars(&full_stdout),
                            2_048,
                        );
                        let clean_err = clip_str_utf8(
                            &holmes_kernel::strip_ansi_and_control_chars(&full_stderr),
                            2_048,
                        );
                        harness_report = Some(serde_json::json!({
                            "command": clip_str_utf8(cmd_str, 1_024),
                            "script_source": clip_str_utf8(&full_inline, 4_096),
                            "exit_code": res.exit_code,
                            "timed_out": res.timed_out,
                            "artifact_hash": res.artifact_hash,
                            "stdout": clean_out,
                            "stderr": clean_err,
                            "passed": run_ok,
                        }));
                    }
                }

                let verdict = if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                let primary_excerpt_legacy = primary_span
                    .as_ref()
                    .and_then(|v| v.get("excerpt"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut report = serde_json::json!({
                    "kind": "static_code_proof",
                    "ok": ok,
                    "excerpt": primary_excerpt_legacy,
                    "primary_span": primary_span,
                    "trace_spans": resolved_trace_spans,
                    "spans": all_spans,
                    "dataflow_summary": sanitized_summary,
                    "preconditions": preconditions,
                    "has_preconditions": !preconditions.is_empty(),
                    "harness_passed": harness_passed,
                    "step_artifacts": step_artifacts,
                });
                if let Some(obj) = report.as_object_mut() {
                    if let Some(ah) = slice_artifact_hash {
                        obj.insert("artifact".into(), serde_json::json!(ah));
                    }
                    if let Some(hr) = harness_report {
                        obj.insert("harness".into(), hr);
                    }
                }
                (verdict, notes.join("; "), report)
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
                let cmd_line = runner_command
                    .replace("{INPUT}", &rel_seed)
                    .replace("{input}", &rel_seed);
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

            VerificationSpec::HttpRace {
                setup_steps,
                race_requests,
                repeat,
                race_mode,
                settle_ms,
                min_winning_responses,
                verify_steps,
            } => {
                match self
                    .run_http_race_verification(
                        verifier_id,
                        &verifier_model,
                        finding_id,
                        &spec_hash,
                        &finding,
                        setup_steps,
                        race_requests,
                        *repeat,
                        *race_mode,
                        *settle_ms,
                        *min_winning_responses,
                        verify_steps,
                    )
                    .await?
                {
                    std::ops::ControlFlow::Break(receipt) => return Ok(receipt),
                    std::ops::ControlFlow::Continue(res) => res,
                }
            }

            VerificationSpec::AsyncOob {
                token,
                trigger_spec,
                min_hits,
                sync_wait_secs,
            } => {
                self.run_async_oob_verification(
                    verifier_id,
                    &finding,
                    token,
                    trigger_spec,
                    *min_hits,
                    *sync_wait_secs,
                )
                .await?
            }

            VerificationSpec::AsyncStatePoll {
                trigger_steps,
                witness_steps,
                poll_intervals_secs,
                negative_control_step,
            } => {
                match self
                    .run_async_state_poll_verification(
                        verifier_id,
                        &verifier_model,
                        finding_id,
                        &spec_hash,
                        &finding,
                        trigger_steps,
                        witness_steps,
                        poll_intervals_secs,
                        negative_control_step.as_deref(),
                    )
                    .await?
                {
                    std::ops::ControlFlow::Break(receipt) => return Ok(receipt),
                    std::ops::ControlFlow::Continue(res) => res,
                }
            }
            },
        };

        // Tier 2 (#88 & v4.2.2 P3.2): Narrative-Blind Semantic Judge & Receipt-Linked Stage-1 Persistence.
        // Invariants:
        // 1. Input packet NEVER includes Worker-authored `title`, `summary`, `impact`, or `remediation`.
        // 2. Wire-First Axiom: when Tier 1 physical replay failed (`!tier1_passed`), Tier 2 can at
        //    most rescue genuine wire-captured evidence to `NeedsRepair` (never `Verified`).
        let (finding_id, instance_id) = finding_id;
        let mut verifier_model = verifier_model;
        let mut repair_hint: Option<String> = None;
        let mut judge_max_severity: Option<holmes_kernel::SeverityCandidate> = None;
        let mut judge_conditional = false;
        if !matches!(
            outcome,
            VerificationOutcome::Inconclusive
                | VerificationOutcome::Tier1ReplayedPendingReview
                | VerificationOutcome::PendingAsyncOob
        ) && let Some(judge) = self.semantic_judge()
        {
            let tier1_passed = outcome == VerificationOutcome::Verified;
            let stage1_summary = summary.clone();
            let (packet, prior_stage2_failures) = match pre_persisted_stage1.take() {
                Some((persisted_pkt, prior_fails)) => (persisted_pkt, prior_fails),
                None => (
                    self.assemble_blind_judge_packet(
                        &finding,
                        instance_id,
                        &target_spec,
                        tier1_passed,
                        &summary,
                        &raw_report,
                    ),
                    0usize,
                ),
            };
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
                        judge_max_severity = rep.max_severity;
                        judge_conditional = rep.conditional;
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
                        let _judge_permit = self.blind_judge_semaphore().acquire().await;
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
                                    max_severity: decision.max_severity,
                                    conditional: decision.conditional,
                                });
                                judge_max_severity = decision.max_severity;
                                judge_conditional = decision.conditional;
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
                                if prior_stage2_failures >= 1 {
                                    outcome = VerificationOutcome::Tier1ReplayedPendingReview;
                                    summary.push_str(&format!(
                                        " [tier1_replayed_pending_review: tier2_blind_judge error on 2nd attempt: {}]",
                                        clip_str_utf8(&err.to_string(), 240)
                                    ));
                                    super::persisted_stage1::attach_persisted_stage1_packet(
                                        &mut raw_report,
                                        &spec_hash,
                                        &stage1_summary,
                                        &packet,
                                    );
                                } else {
                                    outcome = VerificationOutcome::Inconclusive;
                                    summary.push_str(&format!(
                                        " [inconclusive: tier2_blind_judge error: {}]",
                                        clip_str_utf8(&err.to_string(), 240)
                                    ));
                                    super::persisted_stage1::attach_persisted_stage1_packet(
                                        &mut raw_report,
                                        &spec_hash,
                                        &stage1_summary,
                                        &packet,
                                    );
                                }
                            }
                        }
                    }
                } else {
                    let _judge_permit = self.blind_judge_semaphore().acquire().await;
                    match judge.judge(&packet).await {
                        Ok(decision) => {
                            let judge_label = judge.judge_model_label();
                            if verifier_model.is_none() && !judge_label.is_empty() {
                                verifier_model = Some(judge_label.clone());
                            }
                            judge_max_severity = decision.max_severity;
                            judge_conditional = decision.conditional;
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
                            if tier1_passed && prior_stage2_failures >= 1 {
                                outcome = VerificationOutcome::Tier1ReplayedPendingReview;
                                summary.push_str(&format!(
                                    " [tier1_replayed_pending_review: tier2_blind_judge error on 2nd attempt: {}]",
                                    clip_str_utf8(&err.to_string(), 240)
                                ));
                                super::persisted_stage1::attach_persisted_stage1_packet(
                                    &mut raw_report,
                                    &spec_hash,
                                    &stage1_summary,
                                    &packet,
                                );
                            } else {
                                outcome = VerificationOutcome::Inconclusive;
                                summary.push_str(&format!(
                                    " [inconclusive: tier2_blind_judge error: {}]",
                                    clip_str_utf8(&err.to_string(), 240)
                                ));
                                if tier1_passed {
                                    super::persisted_stage1::attach_persisted_stage1_packet(
                                        &mut raw_report,
                                        &spec_hash,
                                        &stage1_summary,
                                        &packet,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // v4.2.3 P0.4 & P2.9: Compute deterministic Rust severity caps and combine monotonically
        // with optional `BlindJudgeDecision.max_severity` (`min` rank across active caps on THIS receipt).
        let mut receipt_max_severity: Option<holmes_kernel::SeverityCandidate> = if outcome
            == VerificationOutcome::Verified
        {
            let mut cap: Option<holmes_kernel::SeverityCandidate> = None;
            let mut tighten_cap = |next: holmes_kernel::SeverityCandidate| {
                cap = Some(match cap {
                    None => next,
                    Some(prev) => holmes_kernel::SeverityCandidate::from_rank(
                        prev.severity_rank().min(next.severity_rank()),
                    ),
                });
            };
            if let Some(j_cap) = judge_max_severity {
                tighten_cap(j_cap);
            }
            if raw_report
                .get("write_sentinel_indistinguishable_without_readback")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                tighten_cap(holmes_kernel::SeverityCandidate::Medium);
            }
            let auth_audit = self.compute_origin_auth_transport_audit(
                &finding,
                &target_spec,
                instance_id
                    .and_then(|iid| finding.instances.iter().find(|i| i.id == iid))
                    .map(|i| i.location.as_str())
                    .unwrap_or(&finding.target),
            );
            let proven_cookie_free = auth_audit
                .get("proven_cookie_free_header_auth")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if proven_cookie_free && is_pure_cors_header_reflection_finding(&finding, &target_spec)
            {
                tighten_cap(holmes_kernel::SeverityCandidate::Low);
                if !summary.contains("max_severity=low") {
                    summary.push_str(
                            "; [v4.2.3 P0.4 max_severity=low: origin uses proven cookie-free header auth with 0 Set-Cookie responses]",
                        );
                }
            }
            cap
        } else {
            None
        };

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
                receipt_max_severity = None;
                summary.push_str(" [inconclusive: verification spec changed concurrently]");
            }
        }

        let receipt_assurance: Option<VerificationAssurance> = if outcome
            == VerificationOutcome::Verified
        {
            if matches!(target_spec, VerificationSpec::StaticCodeProof { .. }) {
                let harness_passed = raw_report
                    .get("harness_passed")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let has_preconditions = raw_report
                    .get("has_preconditions")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if harness_passed {
                    Some(VerificationAssurance::DynamicReproduced)
                } else if judge_conditional || has_preconditions || receipt_max_severity.is_some() {
                    Some(VerificationAssurance::StaticConditional)
                } else {
                    Some(VerificationAssurance::StaticVerified)
                }
            } else {
                Some(VerificationAssurance::DynamicReproduced)
            }
        } else {
            None
        };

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
        if let Some(ah) = raw_report.get("artifact").and_then(|v| v.as_str())
            && !ah.is_empty()
        {
            receipt_artifacts.insert(ah.to_string());
        }
        if let Some(hh) = raw_report
            .pointer("/harness/artifact_hash")
            .and_then(|v| v.as_str())
            && !hh.is_empty()
        {
            receipt_artifacts.insert(hh.to_string());
        }
        if let Some(step_arr) = raw_report.get("step_artifacts").and_then(|v| v.as_array()) {
            for h in step_arr.iter().filter_map(|v| v.as_str()) {
                if receipt_artifacts.len() < 16 {
                    receipt_artifacts.insert(h.to_string());
                }
            }
        }
        let receipt_claim_hash = if instance_id.is_none() {
            Some(finding.canonical_claim_hash())
        } else {
            None
        };
        let receipt_expired = outcome == VerificationOutcome::PendingAsyncOob
            && raw_report
                .get("expired")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
        // Serialize final receipt commit per parent `finding_id` (`v4.5` Wave 1B) while
        // allowing sibling `instance_id` wire replays + BlindJudge calls to run concurrently.
        let _finding_commit_guard = self.acquire_finding_commit_lock(finding_id).await;
        let receipt = VerificationReceipt {
            id: format!("ver-{}", &Uuid::new_v4().simple().to_string()[..12]),
            finding_id: finding_id.to_string(),
            verifier_id: verifier_id.to_string(),
            verifier_model,
            verification_hash: Some(spec_hash),
            claim_hash: receipt_claim_hash,
            outcome,
            expired: receipt_expired,
            summary,
            repair_hint,
            max_severity: receipt_max_severity,
            assurance_level: receipt_assurance,
            artifact_hashes: receipt_artifacts.clone(),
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
                    let ceiling_rank = cur_f.effective_verified_severity_ceiling().severity_rank();
                    let clamped_to = holmes_kernel::SeverityCandidate::from_rank(
                        inst_sev
                            .severity_rank()
                            .min(base_sev.severity_rank().saturating_add(1))
                            .min(ceiling_rank),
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
                    let ceiling_rank = cur_f.effective_verified_severity_ceiling().severity_rank();
                    let clamped_to = holmes_kernel::SeverityCandidate::from_rank(
                        inst_sev
                            .severity_rank()
                            .min(base_sev.severity_rank().saturating_add(1))
                            .min(ceiling_rank),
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

        // WP5: Automatically link verification artifacts to the Finding subject without LLM boilerplate.
        if matches!(
            receipt.outcome,
            VerificationOutcome::Verified | VerificationOutcome::Falsified
        ) {
            let eff_attempt = crate::broker::current_active_attempt_id()
                .or_else(|| finding.attempt_id.clone())
                .unwrap_or_else(|| format!("att-{}", &receipt.id));
            let rel = if receipt.outcome == VerificationOutcome::Verified {
                holmes_kernel::EvidenceRelation::Supporting
            } else {
                holmes_kernel::EvidenceRelation::Contradicting
            };
            let mut auto_links = Vec::new();
            for art_hash in &receipt_artifacts {
                if updated.artifacts.contains_key(art_hash) {
                    let exec_id = updated
                        .executions
                        .values()
                        .rev()
                        .find(|e| e.artifact_hashes.contains(art_hash))
                        .map(|e| e.id.clone())
                        .unwrap_or_else(|| format!("exec-{}", &receipt.id));
                    auto_links.push(holmes_kernel::EvidenceLink {
                        attempt_id: eff_attempt.clone(),
                        execution_id: exec_id,
                        artifact_hash: art_hash.clone(),
                        relation: rel,
                        subject: holmes_kernel::EvidenceSubject::Finding {
                            id: finding_id.to_string(),
                        },
                        note: Some(format!("verifier receipt {}", receipt.id)),
                    });
                }
            }
            if !auto_links.is_empty() {
                let _ = self
                    .store
                    .link_evidence(ActorRole::Verifier, verifier_id, auto_links);
            }
        }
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
                "max_severity": decision.max_severity,
                "conditional": decision.conditional,
            }),
        );
    }
}

fn is_pure_cors_header_reflection_finding(
    finding: &holmes_kernel::Finding,
    spec: &VerificationSpec,
) -> bool {
    if finding
        .cwe
        .as_deref()
        .is_some_and(|c| c.trim().eq_ignore_ascii_case("CWE-942"))
    {
        return true;
    }
    if finding.root_cause_key.as_deref().is_some_and(|k| {
        let lc = k.to_ascii_lowercase();
        lc.contains("#cors") || lc.contains("#cwe-942")
    }) {
        return true;
    }
    match spec {
        VerificationSpec::HttpReplay {
            expect_header_contains: Some(hdr),
            expect_body_contains,
            ..
        } => {
            let h_lc = hdr.to_ascii_lowercase();
            (h_lc.contains("access-control-allow-origin")
                || h_lc.contains("access-control-allow-credentials"))
                && expect_body_contains
                    .as_deref()
                    .is_none_or(|b| b.trim().is_empty())
        }
        VerificationSpec::HttpSequence { steps } => {
            steps.iter().all(|s| {
                s.expect_body_contains
                    .as_deref()
                    .is_none_or(|b| b.trim().is_empty())
                    && s.expect_json_pointer_equals.is_empty()
                    && s.expect_json_pointer_ne_var.is_empty()
            }) && steps.iter().any(|s| {
                s.expect_header_contains.as_deref().is_some_and(|h| {
                    let lc = h.to_ascii_lowercase();
                    lc.contains("access-control-allow-origin")
                        || lc.contains("access-control-allow-credentials")
                })
            })
        }
        _ => false,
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

fn step_matches_probe_response(
    step: &holmes_kernel::HttpSequenceStep,
    resp: &crate::broker::HttpProbeResponse,
    body_text: &str,
) -> bool {
    if let Some(exp_st) = step.expect_status
        && resp.status != exp_st
    {
        return false;
    }
    if let Some(ref needle) = step.expect_body_contains
        && !needle.is_empty()
        && !body_text.contains(needle.as_str())
    {
        return false;
    }
    if let Some(ref forbidden) = step.expect_body_not_contains
        && !forbidden.is_empty()
        && body_text.contains(forbidden.as_str())
    {
        return false;
    }
    if let Some(ref hdr_needle) = step.expect_header_contains
        && !hdr_needle.is_empty()
        && !response_headers_contain(&resp.headers, hdr_needle)
    {
        return false;
    }
    true
}

impl RuntimeBroker {
    #[allow(clippy::too_many_arguments)]
    async fn run_http_race_verification(
        &self,
        verifier_id: &str,
        verifier_model: &Option<String>,
        finding_id: (&str, Option<&str>),
        spec_hash: &str,
        finding: &holmes_kernel::Finding,
        setup_steps: &[holmes_kernel::HttpSequenceStep],
        race_requests: &[holmes_kernel::HttpSequenceStep],
        repeat: u32,
        race_mode: holmes_kernel::HttpRaceMode,
        settle_ms: u64,
        min_winning_responses: u32,
        verify_steps: &[holmes_kernel::HttpSequenceStep],
    ) -> Result<
        std::ops::ControlFlow<
            VerificationReceipt,
            (VerificationOutcome, String, serde_json::Value),
        >,
    > {
        let cur_claim_hash = finding.canonical_claim_hash();
        let has_mutating = race_requests.iter().any(|s| {
            matches!(
                s.method.trim().to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE"
            )
        });
        if has_mutating
            && finding.verifications.iter().any(|r| {
                r.claim_hash.as_deref() == Some(cur_claim_hash.as_str())
                    && matches!(
                        r.outcome,
                        VerificationOutcome::Verified | VerificationOutcome::Falsified
                    )
            })
        {
            return Ok(std::ops::ControlFlow::Continue((
                VerificationOutcome::Inconclusive,
                "http_race mutating cohort already replayed once for current claim_hash (single-shot guard)".to_string(),
                serde_json::json!({
                    "kind": "http_race",
                    "status": "single_shot_replay_guarded",
                    "claim_hash": cur_claim_hash,
                }),
            )));
        }

        if verify_steps.is_empty() {
            return Ok(std::ops::ControlFlow::Continue((
                VerificationOutcome::Falsified,
                "http_race verification requires non-empty verify_steps persistent state readback (`14.5`)".to_string(),
                serde_json::json!({
                    "kind": "http_race",
                    "status": "missing_persistent_readback",
                }),
            )));
        }

        let mut step_artifacts: Vec<String> = Vec::new();
        let min_wins = min_winning_responses.max(2) as usize;
        let state_snap = self.store.read_arc()?;
        let recorded_prior_wins = if setup_steps.is_empty() && has_mutating {
            finding
                .artifact_hashes
                .iter()
                .filter(|h| {
                    state_snap.executions.values().any(|ex| {
                        ex.artifact_hashes.contains(*h)
                            && ex
                                .endpoint
                                .as_ref()
                                .and_then(|ep| ep.status)
                                .is_some_and(|st| (200..300).contains(&st))
                    })
                })
                .count()
        } else {
            0
        };

        if setup_steps.is_empty() && has_mutating && recorded_prior_wins >= min_wins {
            for h in &finding.artifact_hashes {
                if step_artifacts.len() < 16 {
                    step_artifacts.push(h.clone());
                }
            }
            let race_vars = seed_run_scoped_random_vars();
            let (verify_out, verify_sum, verify_rep, _) = match self
                .run_http_sequence_verification_with_vars(
                    verifier_id,
                    verifier_model,
                    finding_id,
                    spec_hash,
                    finding,
                    verify_steps,
                    Some(race_vars),
                    false,
                )
                .await?
            {
                std::ops::ControlFlow::Break(r) => return Ok(std::ops::ControlFlow::Break(r)),
                std::ops::ControlFlow::Continue(res) => res,
            };
            if let Some(arr) = verify_rep.get("step_artifacts").and_then(|v| v.as_array()) {
                for h in arr.iter().filter_map(|v| v.as_str()) {
                    if step_artifacts.len() < 16 {
                        step_artifacts.push(h.to_string());
                    }
                }
            }
            let passed = verify_out == VerificationOutcome::Verified;
            let outcome = if passed {
                VerificationOutcome::Verified
            } else {
                VerificationOutcome::Falsified
            };
            let summary = if passed {
                format!(
                    "http_race verified: {recorded_prior_wins}/{min_wins} persisted winning responses + persistent readback confirmed ({verify_sum})"
                )
            } else {
                format!(
                    "http_race falsified: winning_count={recorded_prior_wins} (required >= {min_wins}), readback={verify_out:?} ({verify_sum})"
                )
            };
            return Ok(std::ops::ControlFlow::Continue((
                outcome,
                summary,
                serde_json::json!({
                    "kind": "http_race",
                    "winning_count": recorded_prior_wins,
                    "required_min_wins": min_wins,
                    "telemetry": {
                        "mode": "persisted_cohort_readback_only",
                        "recorded_prior_wins": recorded_prior_wins,
                        "client_dispatch_only": true,
                    },
                    "readback_report": verify_rep,
                    "step_artifacts": step_artifacts,
                }),
            )));
        }

        // `R3` Probabilistic Multi-Trial Discipline: when `setup_steps` seed a fresh per-trial
        // disposable state (`!setup_steps.is_empty()`), execute up to `repeat.clamp(1, 5)` trials
        // and require BOTH `winning_count >= min_wins` AND `verify_steps == Verified` persistent
        // state readback so client-side single-packet bursts are never mistaken for server proof.
        let max_trials = if !setup_steps.is_empty() && race_requests.len() >= 2 {
            repeat.clamp(1, 5) as usize
        } else {
            1usize
        };
        let cohort_repeat = if race_requests.len() == 1 {
            repeat.max(1) as usize
        } else {
            1usize
        };

        let mut last_winning_count = 0usize;
        let mut last_telemetry_json = serde_json::Value::Null;
        let mut last_verify_out = VerificationOutcome::Falsified;
        let mut last_verify_sum = String::new();
        let mut last_verify_rep = serde_json::Value::Null;
        let mut trials_executed = 0usize;

        for _trial_idx in 0..max_trials {
            trials_executed += 1;
            let mut trial_artifacts: Vec<String> = Vec::new();
            let mut race_vars = seed_run_scoped_random_vars();
            if !setup_steps.is_empty() {
                match self
                    .run_http_sequence_verification_with_vars(
                        verifier_id,
                        verifier_model,
                        finding_id,
                        spec_hash,
                        finding,
                        setup_steps,
                        Some(race_vars.clone()),
                        false,
                    )
                    .await?
                {
                    std::ops::ControlFlow::Break(r) => return Ok(std::ops::ControlFlow::Break(r)),
                    std::ops::ControlFlow::Continue((out, sum, rep, updated_vars)) => {
                        race_vars = updated_vars;
                        if let Some(arr) = rep.get("step_artifacts").and_then(|v| v.as_array()) {
                            for h in arr.iter().filter_map(|v| v.as_str()) {
                                trial_artifacts.push(h.to_string());
                            }
                        }
                        if out != VerificationOutcome::Verified {
                            return Ok(std::ops::ControlFlow::Continue((
                                VerificationOutcome::Falsified,
                                format!("http_race setup_steps failed: {sum}"),
                                serde_json::json!({
                                    "kind": "http_race",
                                    "status": "setup_failed",
                                    "setup_report": rep,
                                    "step_artifacts": trial_artifacts,
                                }),
                            )));
                        }
                    }
                }
            }

            let mut cohort_items = Vec::with_capacity(race_requests.len());
            for (idx, step) in race_requests.iter().enumerate() {
                let url = interpolate_known_vars_lossless(&step.url, &race_vars);
                let body = step
                    .body
                    .as_deref()
                    .map(|b| interpolate_known_vars_lossless(b, &race_vars));
                let mut interpolated_hdrs = BTreeMap::new();
                for (k, v) in &step.headers {
                    interpolated_hdrs
                        .insert(k.clone(), interpolate_known_vars_lossless(v, &race_vars));
                }
                let headers = self
                    .resolve_verifier_headers(
                        step.auth_profile.as_deref(),
                        &url,
                        &state_snap,
                        &interpolated_hdrs,
                    )
                    .unwrap_or(interpolated_hdrs);
                cohort_items.push((
                    Some(format!("race#{idx}")),
                    HttpProbeRequest {
                        method: step.method.clone(),
                        url,
                        headers,
                        body,
                        timeout_secs: Some(15),
                        intent_id: None,
                        session_slot: None,
                        follow_redirects: false,
                        auth_role: step.auth_profile.clone(),
                        suppress_ambient_headers: std::collections::BTreeSet::new(),
                    },
                ));
            }

            let cohort_resp = match self
                .http_concurrency_cohort(
                    ActorRole::Verifier,
                    verifier_id,
                    cohort_items,
                    crate::broker::HttpCohortOptions {
                        mode: race_mode,
                        repeat: cohort_repeat,
                        settle_ms,
                        fail_warmup_at_index: None,
                    },
                )
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    let why =
                        verification_not_executed_reason(&err).unwrap_or_else(|| err.to_string());
                    return Ok(std::ops::ControlFlow::Continue((
                        VerificationOutcome::Inconclusive,
                        format!("http_race cohort not executed: {why}"),
                        serde_json::json!({
                            "kind": "http_race",
                            "status": "inconclusive_not_executed",
                            "reason": why,
                        }),
                    )));
                }
            };

            let mut wins = 0usize;
            for out in &cohort_resp.batch.outcomes {
                if let Some(ref ah) = out.artifact_hash
                    && trial_artifacts.len() < 16
                {
                    trial_artifacts.push(ah.clone());
                }
                let tmpl_step = race_requests
                    .get(out.index)
                    .or_else(|| race_requests.first());
                if let (Some(step), Some(st)) = (tmpl_step, out.status) {
                    let body_txt = out
                        .artifact_hash
                        .as_deref()
                        .and_then(|h| self.store.read_artifact(h).ok())
                        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                        .and_then(|v| {
                            v.pointer("/response/body")
                                .and_then(serde_json::Value::as_str)
                                .map(ToOwned::to_owned)
                        })
                        .or_else(|| out.body_preview.clone())
                        .unwrap_or_default();
                    let synthetic = crate::broker::HttpProbeResponse {
                        execution_id: out.execution_id.clone().unwrap_or_default(),
                        status: st,
                        final_url: None,
                        redirect_location: out.redirect_location.clone(),
                        headers: BTreeMap::new(),
                        set_cookies: Vec::new(),
                        is_binary: false,
                        body_preview: body_txt.clone(),
                        body_len: out.body_len,
                        artifact_hash: out.artifact_hash.clone().unwrap_or_default(),
                        waf_warning: None,
                        soft_404_hint: None,
                    };
                    if step_matches_probe_response(step, &synthetic, &body_txt)
                        && (step.expect_status.is_some() || (200..300).contains(&st))
                    {
                        wins += 1;
                    }
                }
            }

            let (verify_out, verify_sum, verify_rep, _) = match self
                .run_http_sequence_verification_with_vars(
                    verifier_id,
                    verifier_model,
                    finding_id,
                    spec_hash,
                    finding,
                    verify_steps,
                    Some(race_vars),
                    false,
                )
                .await?
            {
                std::ops::ControlFlow::Break(r) => return Ok(std::ops::ControlFlow::Break(r)),
                std::ops::ControlFlow::Continue(res) => res,
            };
            if let Some(arr) = verify_rep.get("step_artifacts").and_then(|v| v.as_array()) {
                for h in arr.iter().filter_map(|v| v.as_str()) {
                    if trial_artifacts.len() < 16 {
                        trial_artifacts.push(h.to_string());
                    }
                }
            }

            last_winning_count = wins;
            last_telemetry_json = serde_json::to_value(&cohort_resp.telemetry).unwrap_or_default();
            last_verify_out = verify_out;
            last_verify_sum = verify_sum;
            last_verify_rep = verify_rep;
            step_artifacts = trial_artifacts;

            if last_winning_count >= min_wins && last_verify_out == VerificationOutcome::Verified {
                break;
            }
        }

        let passed =
            last_winning_count >= min_wins && last_verify_out == VerificationOutcome::Verified;
        let outcome = if passed {
            VerificationOutcome::Verified
        } else {
            VerificationOutcome::Falsified
        };
        let summary = if passed {
            format!(
                "http_race verified (trial {trials_executed}/{max_trials}): {last_winning_count}/{min_wins} concurrent winning responses + persistent readback confirmed ({last_verify_sum})"
            )
        } else {
            format!(
                "http_race falsified (after {trials_executed}/{max_trials} trials): winning_count={last_winning_count} (required >= {min_wins}), readback={last_verify_out:?} ({last_verify_sum})"
            )
        };
        Ok(std::ops::ControlFlow::Continue((
            outcome,
            summary,
            serde_json::json!({
                "kind": "http_race",
                "trials_executed": trials_executed,
                "max_trials": max_trials,
                "winning_count": last_winning_count,
                "required_min_wins": min_wins,
                "telemetry": last_telemetry_json,
                "readback_report": last_verify_rep,
                "step_artifacts": step_artifacts,
            }),
        )))
    }

    async fn run_async_oob_verification(
        &self,
        verifier_id: &str,
        finding: &holmes_kernel::Finding,
        token: &str,
        trigger_spec: &VerificationSpec,
        min_hits: u32,
        sync_wait_secs: u64,
    ) -> Result<(VerificationOutcome, String, serde_json::Value)> {
        let required_hits = min_hits.max(1) as usize;
        let cur_claim_hash = finding.canonical_claim_hash();
        let already_polled_once = finding.verifications.iter().any(|r| {
            r.claim_hash.as_deref() == Some(cur_claim_hash.as_str())
                && r.outcome == VerificationOutcome::PendingAsyncOob
        });

        let count_causal = |st: &holmes_kernel::CaseState| -> (usize, Vec<String>, Option<u64>) {
            let Some(canary) = st.oob_canaries.get(token) else {
                return (0, Vec::new(), None);
            };
            let mut arts = Vec::new();
            let mut count = 0usize;
            for hit in &canary.hits {
                let proof = crate::oob_daemon::parse_oob_callback_causal_proof(
                    &self.store,
                    st,
                    canary,
                    hit,
                );
                if proof.causal_verified {
                    count += 1;
                    if let Some(dh) = proof.delivery_artifact_hash
                        && !arts.contains(&dh)
                    {
                        arts.push(dh);
                    }
                    if !arts.contains(&hit.callback_artifact_hash) {
                        arts.push(hit.callback_artifact_hash.clone());
                    }
                }
            }
            (count, arts, canary.expires_at_ms)
        };

        let initial_state = self.store.read_arc()?;
        let (mut causal_hits, mut step_artifacts, mut expires_at_opt) =
            count_causal(&initial_state);

        if causal_hits < required_hits
            && !already_polled_once
            && verifier_id != holmes_kernel::OOB_LISTENER_ACTOR_ID
        {
            if let VerificationSpec::HttpReplay {
                method,
                url,
                headers,
                body,
                ..
            } = trigger_spec
            {
                let _ = self
                    .http_request(
                        ActorRole::Verifier,
                        verifier_id,
                        HttpProbeRequest {
                            method: method.clone(),
                            url: url.clone(),
                            headers: headers.clone(),
                            body: body.clone(),
                            timeout_secs: Some(10),
                            intent_id: None,
                            session_slot: None,
                            follow_redirects: false,
                            auth_role: Some("verifier".into()),
                            suppress_ambient_headers: std::collections::BTreeSet::new(),
                        },
                    )
                    .await;
            }
            let wait_ms = sync_wait_secs.min(15) * 1_000;
            if wait_ms > 0 {
                let deadline =
                    std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
                while std::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                    let latest = self.store.read_arc()?;
                    let (c, arts, exp) = count_causal(&latest);
                    causal_hits = c;
                    step_artifacts = arts;
                    expires_at_opt = exp;
                    if causal_hits >= required_hits {
                        break;
                    }
                }
            } else {
                let latest = self.store.read_arc()?;
                let (c, arts, exp) = count_causal(&latest);
                causal_hits = c;
                step_artifacts = arts;
                expires_at_opt = exp;
            }
        }

        if causal_hits >= required_hits {
            return Ok((
                VerificationOutcome::Verified,
                format!(
                    "async_oob canary '{token}' verified with {causal_hits}/{required_hits} causally anchored callback hit(s)"
                ),
                serde_json::json!({
                    "kind": "async_oob",
                    "token": token,
                    "status": "causal_callback_verified",
                    "observed_hits": causal_hits,
                    "required_hits": required_hits,
                    "step_artifacts": step_artifacts,
                }),
            ));
        }

        let is_expired = expires_at_opt.is_some_and(|exp| now_ms() >= exp);
        let summary = if is_expired {
            format!(
                "[ASYNC-OOB-EXPIRED] async_oob canary '{token}' TTL expired without out-of-band callback ({causal_hits}/{required_hits} hits)"
            )
        } else {
            format!(
                "async_oob canary '{token}' awaiting out-of-band callback ({causal_hits}/{required_hits} causal hits)"
            )
        };
        Ok((
            VerificationOutcome::PendingAsyncOob,
            summary,
            serde_json::json!({
                "kind": "async_oob",
                "token": token,
                "status": if is_expired { "expired_unknown" } else { "pending_async_oob" },
                "expired": is_expired,
                "observed_hits": causal_hits,
                "required_hits": required_hits,
            }),
        ))
    }

    /// Deterministically seal any `PendingAsyncOob` findings whose canary TTL has expired
    /// (`PendingAsyncOob { expired: true }`, zero `Falsified` pollution, zero E3 retry waste).
    pub fn sweep_expired_async_oob_findings(&self) -> Result<usize> {
        let state = self.store.read_arc()?;
        let cur_ms = now_ms();
        let mut to_seal: Vec<(String, String, String, usize, usize)> = Vec::new();

        for f in state.findings.values() {
            if f.status != FindingStatus::Candidate {
                continue;
            }
            let VerificationSpec::AsyncOob {
                ref token,
                min_hits,
                ..
            } = f.verification
            else {
                continue;
            };
            let Some(canary) = state.oob_canaries.get(token) else {
                continue;
            };
            let Some(exp_ms) = canary.expires_at_ms else {
                continue;
            };
            if cur_ms < exp_ms {
                continue;
            }
            let req_hits = min_hits.max(1) as usize;
            let causal_hits = canary
                .hits
                .iter()
                .filter(|h| {
                    crate::oob_daemon::parse_oob_callback_causal_proof(
                        &self.store,
                        &state,
                        canary,
                        h,
                    )
                    .causal_verified
                })
                .count();
            if causal_hits >= req_hits {
                continue;
            }
            let spec_hash = f.verification.canonical_hash();
            let claim_hash = f.canonical_claim_hash();
            let already_expired = f.verifications.last().is_some_and(|r| {
                r.outcome == VerificationOutcome::PendingAsyncOob
                    && r.expired
                    && r.claim_hash.as_deref() == Some(claim_hash.as_str())
            });
            if !already_expired {
                to_seal.push((
                    f.id.clone(),
                    token.clone(),
                    spec_hash,
                    causal_hits,
                    req_hits,
                ));
            }
        }

        let mut sealed = 0usize;
        for (fid, token, spec_hash, causal_hits, req_hits) in to_seal {
            let fresh = self.store.read_arc()?;
            let Some(cur_f) = fresh.findings.get(&fid) else {
                continue;
            };
            if cur_f.status != FindingStatus::Candidate {
                continue;
            }
            let claim_hash = cur_f.canonical_claim_hash();
            let report = serde_json::json!({
                "kind": "async_oob",
                "token": token,
                "status": "expired_unknown",
                "expired": true,
                "observed_hits": causal_hits,
                "required_hits": req_hits,
            });
            let meta = self.store.store_artifact(
                ActorRole::Verifier,
                "oob-expiry-sweeper",
                "application/json",
                format!("verify-expired:{fid}"),
                &serde_json::to_vec_pretty(&report)?,
            )?;
            let receipt = VerificationReceipt {
                id: format!("ver-exp-{}", &Uuid::new_v4().simple().to_string()[..10]),
                finding_id: fid,
                verifier_id: "oob-expiry-sweeper".into(),
                verifier_model: None,
                verification_hash: Some(spec_hash),
                claim_hash: Some(claim_hash),
                outcome: VerificationOutcome::PendingAsyncOob,
                expired: true,
                summary: format!(
                    "[ASYNC-OOB-EXPIRED] async_oob canary '{token}' TTL expired without out-of-band callback ({causal_hits}/{req_hits} hits)"
                ),
                repair_hint: None,
                max_severity: None,
                assurance_level: None,
                artifact_hashes: [meta.hash].into(),
                verified_at_ms: now_ms(),
            };
            self.store
                .verify_finding(ActorRole::Verifier, "oob-expiry-sweeper", receipt)?;
            sealed += 1;
        }
        Ok(sealed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_async_state_poll_verification(
        &self,
        verifier_id: &str,
        verifier_model: &Option<String>,
        finding_id: (&str, Option<&str>),
        spec_hash: &str,
        finding: &holmes_kernel::Finding,
        trigger_steps: &[holmes_kernel::HttpSequenceStep],
        witness_steps: &[holmes_kernel::HttpSequenceStep],
        poll_intervals_secs: &[u64],
        negative_control_step: Option<&holmes_kernel::HttpSequenceStep>,
    ) -> Result<
        std::ops::ControlFlow<
            VerificationReceipt,
            (VerificationOutcome, String, serde_json::Value),
        >,
    > {
        let cur_claim_hash = finding.canonical_claim_hash();
        let intervals: Vec<u64> = if poll_intervals_secs.is_empty() {
            vec![15, 45, 120, 300]
        } else {
            poll_intervals_secs.to_vec()
        };

        // Check whether `trigger_steps` already executed once for the current contract (`WS2.2`).
        type PriorAsyncPollState = (BTreeMap<String, String>, Vec<String>, usize, u64);
        let mut prior_poll_state: Option<PriorAsyncPollState> = None;
        for rec in finding.verifications.iter().rev() {
            if rec.outcome == VerificationOutcome::PendingAsyncOob
                && finding.receipt_matches_current_contract(rec)
            {
                for ah in &rec.artifact_hashes {
                    if let Ok(bytes) = self.store.read_artifact(ah)
                        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                        && val.get("kind").and_then(serde_json::Value::as_str)
                            == Some("async_state_poll")
                    {
                        let vars: BTreeMap<String, String> = val
                            .get("frozen_vars")
                            .cloned()
                            .and_then(|v| serde_json::from_value(v).ok())
                            .unwrap_or_default();
                        let trig_arts: Vec<String> = val
                            .get("trigger_artifacts")
                            .and_then(serde_json::Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(serde_json::Value::as_str)
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let polls_done = val
                            .get("polls_completed")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0) as usize;
                        let deadline = val
                            .get("deadline_ms")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or_else(|| now_ms().saturating_add(300_000));
                        prior_poll_state = Some((vars, trig_arts, polls_done, deadline));
                        break;
                    }
                }
                if prior_poll_state.is_some() {
                    break;
                }
            }
        }

        let (frozen_vars, trigger_artifacts, polls_completed, deadline_ms) = match prior_poll_state
        {
            Some(saved) => saved,
            None => {
                // First execution: run `trigger_steps` strictly ONCE and freeze extracted variables!
                let init_vars = seed_run_scoped_random_vars();
                let (trig_out, trig_sum, trig_rep, after_trig_vars) = match self
                    .run_http_sequence_verification_with_vars(
                        verifier_id,
                        verifier_model,
                        finding_id,
                        spec_hash,
                        finding,
                        trigger_steps,
                        Some(init_vars),
                        false,
                    )
                    .await?
                {
                    std::ops::ControlFlow::Break(r) => return Ok(std::ops::ControlFlow::Break(r)),
                    std::ops::ControlFlow::Continue(res) => res,
                };
                let mut trig_arts = Vec::new();
                if let Some(arr) = trig_rep
                    .get("step_artifacts")
                    .and_then(serde_json::Value::as_array)
                {
                    for h in arr.iter().filter_map(serde_json::Value::as_str) {
                        trig_arts.push(h.to_string());
                    }
                }
                if trig_out != VerificationOutcome::Verified {
                    return Ok(std::ops::ControlFlow::Continue((
                        VerificationOutcome::Falsified,
                        format!("async_state_poll trigger_steps failed: {trig_sum}"),
                        serde_json::json!({
                            "kind": "async_state_poll",
                            "status": "trigger_failed",
                            "trigger_report": trig_rep,
                            "step_artifacts": trig_arts,
                        }),
                    )));
                }
                let total_ttl_ms: u64 = intervals
                    .iter()
                    .copied()
                    .sum::<u64>()
                    .saturating_mul(1_000)
                    .max(1_000);
                let deadline = now_ms().saturating_add(total_ttl_ms);
                (after_trig_vars, trig_arts, 0usize, deadline)
            }
        };

        // Execute strictly read-only `witness_steps` using frozen trigger variables (`0` mutating replays!).
        let (wit_out, wit_sum, wit_rep, after_wit_vars) = match self
            .run_http_sequence_verification_with_vars(
                verifier_id,
                verifier_model,
                finding_id,
                spec_hash,
                finding,
                witness_steps,
                Some(frozen_vars.clone()),
                false,
            )
            .await?
        {
            std::ops::ControlFlow::Break(r) => return Ok(std::ops::ControlFlow::Break(r)),
            std::ops::ControlFlow::Continue(res) => res,
        };

        let mut combined_artifacts = trigger_artifacts.clone();
        if let Some(arr) = wit_rep
            .get("step_artifacts")
            .and_then(serde_json::Value::as_array)
        {
            for h in arr.iter().filter_map(serde_json::Value::as_str) {
                if !combined_artifacts.contains(&h.to_string()) && combined_artifacts.len() < 16 {
                    combined_artifacts.push(h.to_string());
                }
            }
        }

        if wit_out == VerificationOutcome::Verified {
            if let Some(nc_step) = negative_control_step {
                let (nc_out, nc_sum, nc_rep, _) = match self
                    .run_http_sequence_verification_with_vars(
                        verifier_id,
                        verifier_model,
                        finding_id,
                        spec_hash,
                        finding,
                        std::slice::from_ref(nc_step),
                        Some(after_wit_vars),
                        false,
                    )
                    .await?
                {
                    std::ops::ControlFlow::Break(r) => return Ok(std::ops::ControlFlow::Break(r)),
                    std::ops::ControlFlow::Continue(res) => res,
                };
                if let Some(arr) = nc_rep
                    .get("step_artifacts")
                    .and_then(serde_json::Value::as_array)
                {
                    for h in arr.iter().filter_map(serde_json::Value::as_str) {
                        if !combined_artifacts.contains(&h.to_string())
                            && combined_artifacts.len() < 16
                        {
                            combined_artifacts.push(h.to_string());
                        }
                    }
                }
                if nc_out != VerificationOutcome::Verified {
                    return Ok(std::ops::ControlFlow::Continue((
                        VerificationOutcome::Falsified,
                        format!(
                            "async_state_poll negative_control_step failed differential check: {nc_sum}"
                        ),
                        serde_json::json!({
                            "kind": "async_state_poll",
                            "status": "negative_control_failed",
                            "witness_report": wit_rep,
                            "negative_control_report": nc_rep,
                            "step_artifacts": combined_artifacts,
                        }),
                    )));
                }
            }

            return Ok(std::ops::ControlFlow::Continue((
                VerificationOutcome::Verified,
                format!(
                    "async_state_poll verified on poll #{polls_completed}: delayed state witness confirmed ({wit_sum})"
                ),
                serde_json::json!({
                    "kind": "async_state_poll",
                    "status": "delayed_witness_verified",
                    "polls_completed": polls_completed,
                    "witness_report": wit_rep,
                    "step_artifacts": combined_artifacts,
                }),
            )));
        }

        // Witness has not materialized yet: schedule next exponential backoff tick or seal expired.
        let cur_ms = now_ms();
        let is_expired = polls_completed >= intervals.len() || cur_ms >= deadline_ms;
        let next_poll_at_ms = if is_expired {
            None
        } else {
            let wait_s = intervals[polls_completed].clamp(1, 1_800);
            Some(cur_ms.saturating_add(wait_s * 1_000).min(deadline_ms))
        };
        let next_polls_completed = polls_completed.saturating_add(1);
        let summary = if is_expired {
            format!(
                "[ASYNC-POLL-EXPIRED] async_state_poll exhausted {} poll window(s) without delayed witness materializing (last: {wit_sum})",
                intervals.len()
            )
        } else {
            format!(
                "async_state_poll awaiting delayed application state (poll {next_polls_completed}/{} scheduled; trigger fired once)",
                intervals.len()
            )
        };
        Ok(std::ops::ControlFlow::Continue((
            VerificationOutcome::PendingAsyncOob,
            summary,
            serde_json::json!({
                "kind": "async_state_poll",
                "claim_hash": cur_claim_hash,
                "status": if is_expired { "expired_unknown" } else { "pending_async_poll" },
                "expired": is_expired,
                "polls_completed": next_polls_completed,
                "max_polls": intervals.len(),
                "next_poll_at_ms": next_poll_at_ms,
                "deadline_ms": deadline_ms,
                "frozen_vars": frozen_vars,
                "trigger_artifacts": trigger_artifacts,
                "step_artifacts": combined_artifacts,
            }),
        )))
    }

    /// Return `(finding_id, spec_hash, next_poll_at_ms)` for all active `Candidate`
    /// `VerificationSpec::AsyncStatePoll` findings currently awaiting their next read-only poll (`WS2.2`).
    pub fn pending_async_state_poll_schedule(&self) -> Vec<(String, String, u64)> {
        let Ok(state) = self.store.read_arc() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for f in state.findings.values() {
            if f.status != FindingStatus::Candidate
                || !matches!(f.verification, VerificationSpec::AsyncStatePoll { .. })
            {
                continue;
            }
            let Some(last) = f.verifications.last() else {
                continue;
            };
            if last.outcome != VerificationOutcome::PendingAsyncOob
                || last.expired
                || !f.receipt_matches_current_contract(last)
            {
                continue;
            }
            let mut next_due_opt = None;
            for ah in &last.artifact_hashes {
                if let Ok(bytes) = self.store.read_artifact(ah)
                    && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                    && val.get("kind").and_then(serde_json::Value::as_str)
                        == Some("async_state_poll")
                {
                    next_due_opt = val
                        .get("next_poll_at_ms")
                        .and_then(serde_json::Value::as_u64);
                    break;
                }
            }
            if let Some(due_ms) = next_due_opt {
                out.push((f.id.clone(), f.verification.canonical_hash(), due_ms));
            }
        }
        out
    }

    /// Return `(finding_id, spec_hash)` pairs for `AsyncStatePoll` findings whose backoff timer has matured.
    pub fn due_async_state_poll_finding_ids(&self, now_ms: u64) -> Vec<(String, String)> {
        self.pending_async_state_poll_schedule()
            .into_iter()
            .filter_map(|(fid, sh, due)| (now_ms >= due).then_some((fid, sh)))
            .collect()
    }

    /// Earliest upcoming `next_poll_at_ms` across pending `AsyncStatePoll` findings.
    pub fn next_async_state_poll_due_ms(&self) -> Option<u64> {
        self.pending_async_state_poll_schedule()
            .into_iter()
            .map(|(_, _, due)| due)
            .min()
    }
}
