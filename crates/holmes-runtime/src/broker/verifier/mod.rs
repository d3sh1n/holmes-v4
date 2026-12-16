//! Truth Gate #2: Multi-Domain Independent Verification Runner & `BrowserCheck` step executor.

pub mod blind_judge_packet;
pub mod crypto_facts;
pub mod http_sequence;
pub(crate) mod persisted_stage1;
pub mod tier1_replay;

pub use crypto_facts::{
    JwtCryptoFacts, detect_unkeyed_or_empty_secret_jwt, extract_jwt_identity_claims,
    inspect_credential_header_crypto_facts,
};
pub use http_sequence::{
    MINIMAL_VALID_1X1_PNG_BASE64, expand_run_scoped_macros_in_multipart_parts,
    generate_fresh_public_test_ipv4,
};

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use holmes_kernel::{ActorRole, CaseState, VerificationOutcome, VerificationReceipt};
use url::Url;
use uuid::Uuid;

use super::RuntimeBroker;
use super::browser_slots::split_selector_and_value;
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

impl RuntimeBroker {
    // -----------------------------------------------------------------------
    // 5. Truth Gate #2: Multi-Domain Independent Verification Runner
    // -----------------------------------------------------------------------

    pub async fn run_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(verifier_id, verifier_model, finding_id, None, false)
            .await
    }

    pub async fn run_background_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(verifier_id, verifier_model, finding_id, None, true)
            .await
    }

    /// Independently replay and verify a child `FindingInstance` (`#84` Truth Gate #2),
    /// escalating parent `severity_candidate` monotonically ONLY if the instance passes
    /// verification and the parent finding is `Verified` (never `Candidate` or `Signed`).
    pub async fn run_instance_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
        instance_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(
            verifier_id,
            verifier_model,
            finding_id,
            Some(instance_id),
            false,
        )
        .await
    }

    pub async fn run_background_instance_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
        instance_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(
            verifier_id,
            verifier_model,
            finding_id,
            Some(instance_id),
            true,
        )
        .await
    }

    pub(crate) fn load_captured_json_str(
        &self,
        artifact_hash: &str,
        pointer: &str,
    ) -> Option<String> {
        let bytes = self.store.read_artifact(artifact_hash).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        val.pointer(pointer)
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
    }

    pub(crate) fn record_inconclusive_receipt(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        (finding_id, instance_id): (&str, Option<&str>),
        verification_hash: Option<String>,
        summary: String,
        report_json: serde_json::Value,
    ) -> Result<VerificationReceipt> {
        let artifact_src = match instance_id {
            Some(iid) => format!("verify:{finding_id}:{iid}"),
            None => format!("verify:{finding_id}"),
        };
        let report_meta = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/json",
            artifact_src,
            &serde_json::to_vec_pretty(&report_json)?,
        )?;
        let receipt_claim_hash = if instance_id.is_none() {
            self.store.read_arc().ok().and_then(|st| {
                st.findings
                    .get(finding_id)
                    .map(|f| f.canonical_claim_hash())
            })
        } else {
            None
        };
        let receipt = VerificationReceipt {
            id: format!("ver-{}", &Uuid::new_v4().simple().to_string()[..12]),
            finding_id: finding_id.to_string(),
            verifier_id: verifier_id.to_string(),
            verifier_model,
            verification_hash,
            claim_hash: receipt_claim_hash,
            outcome: VerificationOutcome::Inconclusive,
            expired: false,
            summary,
            repair_hint: None,
            max_severity: None,
            assurance_level: None,
            artifact_hashes: [report_meta.hash].into(),
            verified_at_ms: now_ms(),
        };
        let updated = match instance_id {
            Some(iid) => self.store.verify_finding_instance(
                ActorRole::Verifier,
                verifier_id,
                finding_id,
                iid,
                receipt.clone(),
            )?,
            None => self
                .store
                .verify_finding(ActorRole::Verifier, verifier_id, receipt.clone())?,
        };
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(receipt)
    }

    /// Execute real multi-step `VerificationSpec::BrowserCheck` (`#93`) inside an isolated
    /// `BrowserContext` with `#89` Origin-Pinned headers, evaluating DOM, origin Cookies, and JS Dialogs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_browser_check_verification(
        &self,
        state: &CaseState,
        verifier_id: &str,
        start_url: &str,
        steps: &[String],
        expect_dom_or_cookie: &str,
        expect_cookie_contains: Option<&str>,
        expect_dialog_contains: Option<&str>,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<(VerificationOutcome, String, serde_json::Value)> {
        let parsed_start = self.validate_effective_url_target(state, start_url).await?;
        let egress_proxy_url = self.ensure_proxy().await?;

        let mut origin_pinned = BTreeMap::new();
        if !extra_headers.is_empty()
            && let Some(norm_orig) = crate::vault::normalize_origin_entry(parsed_start.as_str())
        {
            origin_pinned.insert(norm_orig, extra_headers.clone());
        }

        let slot = self
            .browser_manager
            .create_ephemeral_slot(
                &format!("verify-{verifier_id}"),
                &egress_proxy_url,
                origin_pinned,
            )
            .await?;

        type BrowserCheckRunOutput = (
            String,
            String,
            Vec<serde_json::Value>,
            Vec<String>,
            Vec<crate::browser::CapturedJsDialog>,
        );
        let check_run: Result<BrowserCheckRunOutput> = async {
            let nav = slot.navigate(parsed_start.as_str(), 1_200).await?;
            let mut cur_url = nav
                .get("url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(parsed_start.as_str())
                .to_string();
            let mut step_log = Vec::with_capacity(steps.len());

            for raw_step in steps {
                let s = raw_step.trim();
                if s.is_empty()
                    || matches!(
                        s.to_ascii_lowercase().as_str(),
                        "navigate_and_dump_dom" | "dump_dom" | "noop"
                    )
                {
                    step_log.push(serde_json::json!({ "step": s, "status": "noop" }));
                    continue;
                }
                let outcome = self.run_single_browser_check_step(state, &slot, s).await?;
                if let Some(u) = outcome.get("url").and_then(serde_json::Value::as_str) {
                    cur_url = u.to_string();
                }
                step_log.push(outcome);
            }

            tokio::time::sleep(Duration::from_millis(120)).await;
            let dom = slot.outer_html().await?;
            let raw_cookies = slot.get_cookies().await.unwrap_or_default();
            let target_host_lc = parsed_start.host_str().unwrap_or("").to_ascii_lowercase();
            let mut origin_cookies = Vec::new();
            for c in &raw_cookies {
                let cname = c
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let cval = c
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let cdom = c
                    .get("domain")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                if !cname.is_empty()
                    && (cdom.is_empty()
                        || cdom == target_host_lc
                        || target_host_lc.ends_with(&format!(".{cdom}")))
                {
                    origin_cookies.push(format!("{cname}={cval}"));
                }
            }
            let dialogs = slot.dialogs();
            Ok((dom, cur_url, step_log, origin_cookies, dialogs))
        }
        .await;

        let _ = slot.close().await;
        let (rendered_dom, final_url, step_log, origin_cookies, dialogs) = check_run?;

        let cookie_summary = origin_cookies.join("; ");
        let dialog_summary: String = dialogs
            .iter()
            .map(|d| format!("{}:{}", d.dialog_type, d.message))
            .collect::<Vec<_>>()
            .join(" | ");

        let has_dom_exp = !expect_dom_or_cookie.trim().is_empty();
        let has_cookie_exp = expect_cookie_contains.is_some_and(|s| !s.trim().is_empty());
        let has_dialog_exp = expect_dialog_contains.is_some_and(|s| !s.trim().is_empty());

        let dom_ok = if has_dom_exp {
            rendered_dom.contains(expect_dom_or_cookie)
                || cookie_summary.contains(expect_dom_or_cookie)
                || dialogs
                    .iter()
                    .any(|d| d.message.contains(expect_dom_or_cookie))
        } else {
            true
        };
        let cookie_ok = match expect_cookie_contains.filter(|s| !s.trim().is_empty()) {
            Some(exp_c) => cookie_summary.contains(exp_c),
            None => true,
        };
        let dialog_ok = match expect_dialog_contains.filter(|s| !s.trim().is_empty()) {
            Some(exp_d) => dialogs
                .iter()
                .any(|d| d.message.contains(exp_d) || d.dialog_type.contains(exp_d)),
            None => true,
        };

        let matched =
            (has_dom_exp || has_cookie_exp || has_dialog_exp) && dom_ok && cookie_ok && dialog_ok;

        let capture = serde_json::json!({
            "url": parsed_start.as_str(),
            "final_url": final_url,
            "steps_executed": step_log,
            "cookies": origin_cookies,
            "dialogs": dialogs,
            "rendered_dom": rendered_dom,
        });
        let art = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/vnd.holmes.dom+json",
            format!("BrowserCheck {start_url}"),
            &serde_json::to_vec_pretty(&capture)?,
        )?;

        let verdict = if matched {
            VerificationOutcome::Verified
        } else {
            VerificationOutcome::Falsified
        };
        let summary = format!(
            "native CDP BrowserCheck matched={matched} (dom_ok={dom_ok}, cookie_ok={cookie_ok}, dialog_ok={dialog_ok}, dom_bytes={}, cookies={}, dialogs={}, dialog_preview='{}')",
            rendered_dom.len(),
            origin_cookies.len(),
            dialogs.len(),
            dialog_summary.chars().take(120).collect::<String>(),
        );
        let receipt = serde_json::json!({
            "kind": "browser_check",
            "matched": matched,
            "dom_ok": dom_ok,
            "cookie_ok": cookie_ok,
            "dialog_ok": dialog_ok,
            "steps_count": step_log.len(),
            "cookies_count": origin_cookies.len(),
            "dialogs_count": dialogs.len(),
            "artifact": art.hash,
        });
        Ok((verdict, summary, receipt))
    }

    async fn run_single_browser_check_step(
        &self,
        state: &CaseState,
        slot: &crate::browser::BrowserSlot,
        step: &str,
    ) -> Result<serde_json::Value> {
        let trimmed = step.trim();
        // 1. Structured JSON step object: `{"kind":"click","selector":"#btn"}` / `{"goto":"..."}` / `{"eval":"..."}`.
        if trimmed.starts_with('{')
            && let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            if let Some(u) = obj
                .get("goto")
                .or_else(|| obj.get("url"))
                .and_then(serde_json::Value::as_str)
            {
                let validated = self.validate_effective_url_target(state, u).await?;
                return slot.navigate(validated.as_str(), 900).await;
            }
            if let Some(expr) = obj
                .get("eval")
                .or_else(|| obj.get("js"))
                .or_else(|| obj.get("expression"))
                .and_then(serde_json::Value::as_str)
            {
                return slot.eval_js(Some(expr), false).await;
            }
            if let Some(ms) = obj
                .get("wait")
                .or_else(|| obj.get("wait_ms"))
                .and_then(serde_json::Value::as_u64)
            {
                tokio::time::sleep(Duration::from_millis(ms.clamp(10, 5_000))).await;
                return Ok(serde_json::json!({ "step": trimmed, "status": "waited", "ms": ms }));
            }
            let kind = obj
                .get("kind")
                .or_else(|| obj.get("action"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let req = crate::browser::BrowserActionRequest {
                action_id: obj
                    .get("action_id")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                kind,
                selector: obj
                    .get("selector")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                text: obj
                    .get("text")
                    .or_else(|| obj.get("value"))
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                key: obj
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                url: None,
                x: obj.get("x").and_then(serde_json::Value::as_f64),
                y: obj.get("y").and_then(serde_json::Value::as_f64),
                submit: obj
                    .get("submit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                observe: false,
                wait_ms: obj.get("wait_ms").and_then(serde_json::Value::as_u64),
            };
            return slot.perform_action(req).await;
        }

        // 2. Concise imperative step DSL: `goto <url>`, `wait <ms>`, `click <sel>`, `fill <sel> <val>`, `type <sel> <val>`, `press <key>`, `eval <js>`.
        let (verb_raw, rest_raw) = match trimmed.split_once(|c: char| c.is_whitespace() || c == ':')
        {
            Some((v, r)) => (v.trim(), r.trim()),
            None => (trimmed, ""),
        };
        let verb = verb_raw.to_ascii_lowercase();
        match verb.as_str() {
            "goto" | "navigate"
                if rest_raw.starts_with("http://")
                    || rest_raw.starts_with("https://")
                    || rest_raw.starts_with("//") =>
            {
                // Note: if `split_once(':')` split `goto:http://...`, `rest_raw` is `http://...`; if `goto http://...`, `rest_raw` is `http://...`.
                let validated = self.validate_effective_url_target(state, rest_raw).await?;
                slot.navigate(validated.as_str(), 900).await
            }
            "wait" | "sleep" => {
                let ms = rest_raw
                    .trim_end_matches("ms")
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(300)
                    .clamp(10, 5_000);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(serde_json::json!({ "step": trimmed, "status": "waited", "ms": ms }))
            }
            "click" if !rest_raw.is_empty() => {
                let is_jev_id = rest_raw.starts_with('e')
                    && rest_raw.len() <= 5
                    && rest_raw[1..].bytes().all(|b| b.is_ascii_digit());
                let req = crate::browser::BrowserActionRequest {
                    action_id: is_jev_id.then(|| rest_raw.to_string()),
                    kind: Some("click".into()),
                    selector: (!is_jev_id).then(|| rest_raw.to_string()),
                    observe: false,
                    ..Default::default()
                };
                slot.perform_action(req).await
            }
            "fill" | "type" if !rest_raw.is_empty() => {
                if let Some((sel, val)) = split_selector_and_value(rest_raw) {
                    let req = crate::browser::BrowserActionRequest {
                        kind: Some("fill".into()),
                        selector: Some(sel),
                        text: Some(val),
                        observe: false,
                        ..Default::default()
                    };
                    slot.perform_action(req).await
                } else {
                    let req = crate::browser::BrowserActionRequest {
                        kind: Some("type".into()),
                        text: Some(rest_raw.trim_matches(['"', '\'']).to_string()),
                        observe: false,
                        ..Default::default()
                    };
                    slot.perform_action(req).await
                }
            }
            "press" | "key" if !rest_raw.is_empty() => {
                let req = crate::browser::BrowserActionRequest {
                    kind: Some("press".into()),
                    key: Some(rest_raw.trim_matches(['"', '\'']).to_string()),
                    observe: false,
                    ..Default::default()
                };
                slot.perform_action(req).await
            }
            "eval" | "js" if !rest_raw.is_empty() => slot.eval_js(Some(rest_raw), false).await,
            _ => {
                // Free-text narrative step description: allow brief settle without failing.
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(serde_json::json!({ "step": trimmed, "status": "narrative_noop" }))
            }
        }
    }
}

pub(crate) fn verification_not_executed_reason(err: &RuntimeError) -> Option<String> {
    match err {
        RuntimeError::Denied(msg) => Some(format!("denied by runtime policy: {msg}")),
        RuntimeError::ApprovalRejected(reason) => {
            Some(format!("operator rejected the approval ({reason})"))
        }
        RuntimeError::ApprovalTimedOut(_) => {
            Some("no operator approval arrived before the timeout".to_string())
        }
        _ => None,
    }
}

fn tag_slice_has_executable_sink(raw_tag_lc: &str) -> bool {
    if raw_tag_lc.starts_with("<script")
        || raw_tag_lc.starts_with("<iframe")
        || raw_tag_lc.starts_with("<object")
        || raw_tag_lc.starts_with("<embed")
        || raw_tag_lc.starts_with("<applet")
        || raw_tag_lc.starts_with("<base")
        || raw_tag_lc.contains("javascript:")
        || raw_tag_lc.contains("vbscript:")
        || raw_tag_lc.contains("srcdoc=")
        || (raw_tag_lc.starts_with("<meta")
            && raw_tag_lc.contains("http-equiv")
            && raw_tag_lc.contains("refresh"))
    {
        return true;
    }
    // Match ANY inline DOM event handler `[\s/"']on[a-z]{2,32}\s*=` inside a real raw `<...>` tag (`#64`).
    let bytes = raw_tag_lc.as_bytes();
    let mut i = 1usize;
    while i + 4 < bytes.len() {
        let prev = bytes[i - 1];
        if matches!(prev, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'"' | b'\'')
            && bytes[i] == b'o'
            && bytes[i + 1] == b'n'
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_lowercase() && (j - (i + 2)) <= 32 {
                j += 1;
            }
            if j >= i + 4 {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

pub(crate) fn html_has_unescaped_executable_sink(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') {
        let lt = i + rel;
        if lt + 1 >= bytes.len() {
            break;
        }
        let next = bytes[lt + 1];
        if next.is_ascii_alphabetic() {
            let end_bound = (lt + 8192).min(bytes.len());
            let mut end = bytes[lt..end_bound]
                .iter()
                .position(|&b| b == b'>')
                .map(|p| lt + p + 1)
                .unwrap_or(end_bound);
            while end < bytes.len() && !body.is_char_boundary(end) {
                end += 1;
            }
            let tag_lc = body[lt..end].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&tag_lc) {
                return true;
            }
        }
        i = lt + 1;
    }
    false
}

pub(crate) fn xss_needle_has_unescaped_reflection_context(body: &str, needle: &str) -> bool {
    for (idx, _) in body.match_indices(needle) {
        let mut left = idx.saturating_sub(8192);
        while left > 0 && !body.is_char_boundary(left) {
            left -= 1;
        }
        let mut right = (idx + needle.len() + 8192).min(body.len());
        while right < body.len() && !body.is_char_boundary(right) {
            right += 1;
        }
        let before = &body[left..idx];
        let before_lc = before.to_ascii_lowercase();
        let last_raw_lt = before_lc.rfind('<');
        let last_raw_gt = before_lc.rfind('>');
        let last_esc_lt = ["&lt;", "\\u003c", "%3c"]
            .iter()
            .filter_map(|esc| before_lc.rfind(esc))
            .max();
        let last_esc_gt = ["&gt;", "\\u003e", "%3e"]
            .iter()
            .filter_map(|esc| before_lc.rfind(esc))
            .max();

        // Reject any occurrence sitting inside an HTML-escaped pseudo-tag (`&lt;img src=x onerror=...&gt;`),
        // even when `needle` itself contains `onerror=` without `<` (`#64A`)!
        if let Some(esc_lt) = last_esc_lt {
            let closed_escaped = last_esc_gt.is_some_and(|eg| eg > esc_lt);
            let reopened_raw = last_raw_lt.is_some_and(|rl| rl > esc_lt);
            if !closed_escaped && !reopened_raw {
                continue;
            }
        }

        // Case 1: `needle` contains a raw `<` tag opening directly in `body`.
        if let Some(rel_lt) = needle.find('<') {
            let abs_lt = idx + rel_lt;
            let tag_end_rel = body[abs_lt..right]
                .find('>')
                .map(|p| abs_lt + p + 1)
                .unwrap_or(right);
            let tag_lc = body[abs_lt..tag_end_rel].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&tag_lc) {
                return true;
            }
        }

        // Case 2: `idx` sits inside an open raw `<script...>` block before `</script>`.
        if let Some(sc_pos) = before_lc.rfind("<script") {
            let closed_before = before_lc[sc_pos..].contains("</script");
            if !closed_before {
                return true;
            }
        }

        // Case 3: `idx` sits inside an unclosed raw `<tag ...>` whose full tag carries an executable sink
        // (supports `oninput=`, `<form action=javascript:...>`, and >180-char attribute distances, `#64B`).
        if let Some(raw_lt_rel) = last_raw_lt
            && last_raw_gt.is_none_or(|gt| raw_lt_rel > gt)
        {
            let abs_tag_start = left + raw_lt_rel;
            let after_idx = idx + needle.len();
            let abs_tag_end = body[after_idx..right]
                .find('>')
                .map(|p| after_idx + p + 1)
                .unwrap_or(right);
            let enclosing_tag_lc = body[abs_tag_start..abs_tag_end].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&enclosing_tag_lc) {
                return true;
            }
        }

        // Case 4 (`#76.4`): marker-only `needle` breaks out of an attribute or sits immediately
        // before an injected raw `<tag ...>` carrying an executable sink (e.g.
        // `<input value="xssmark97"><svg onload=alert(1)>` or `MARK<img src=x onerror=...>`).
        let after_idx = idx + needle.len();
        let after_window_end = (after_idx + 256).min(right);
        let after_window = &body[after_idx..after_window_end];
        if let Some(next_lt_rel) = after_window.find('<')
            && next_lt_rel <= 64
        {
            let between_lc = after_window[..next_lt_rel].to_ascii_lowercase();
            if !between_lc.contains("&lt;") && !between_lc.contains("&gt;") {
                let abs_lt = after_idx + next_lt_rel;
                let tag_end = body[abs_lt..right]
                    .find('>')
                    .map(|p| abs_lt + p + 1)
                    .unwrap_or(right);
                let next_tag_lc = body[abs_lt..tag_end].to_ascii_lowercase();
                if tag_slice_has_executable_sink(&next_tag_lc) {
                    return true;
                }
            }
        }

        // Case 5 (`#76.4`): `needle` sits as text inside an unclosed raw container element whose
        // opening tag carries an executable sink (e.g. `<a href="javascript:alert(1)">xssmark</a>`).
        for anc in [
            "<a", "<form", "<svg", "<math", "<details", "<button", "<iframe",
        ] {
            if let Some(anc_rel) = before_lc.rfind(anc) {
                let after_anc = &before_lc[anc_rel + anc.len()..];
                let valid_tag_boundary = after_anc
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
                let close_pat = format!("</{}", &anc[1..]);
                if valid_tag_boundary && !after_anc.contains(&close_pat) {
                    let abs_anc = left + anc_rel;
                    let anc_tag_end = body[abs_anc..right]
                        .find('>')
                        .map(|p| abs_anc + p + 1)
                        .unwrap_or(right);
                    let anc_tag_lc = body[abs_anc..anc_tag_end].to_ascii_lowercase();
                    if tag_slice_has_executable_sink(&anc_tag_lc) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Spawn an ephemeral loopback HTTP proxy wrapping `egress_proxy_url` that injects `extra_headers`
/// ONLY onto plaintext HTTP requests targeting `target_url`'s exact `(host, port)`, while forwarding
/// all cross-origin and `CONNECT` traffic untouched through `EgressProxy` (`#88`).
#[allow(dead_code)]
pub(crate) async fn spawn_ephemeral_origin_header_proxy(
    target_url: &Url,
    extra_headers: BTreeMap<String, String>,
    egress_proxy_url: &str,
) -> std::io::Result<(String, tokio::task::JoinHandle<()>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream_parsed = Url::parse(egress_proxy_url)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let upstream_addr = format!(
        "{}:{}",
        upstream_parsed.host_str().unwrap_or("127.0.0.1"),
        upstream_parsed.port().unwrap_or(8080)
    );
    let target_host = target_url.host_str().unwrap_or("").to_ascii_lowercase();
    let target_port = target_url.port_or_known_default();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let listen_addr = listener.local_addr()?;
    let proxy_url = format!("http://127.0.0.1:{}", listen_addr.port());

    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let upstream_addr = upstream_addr.clone();
            let target_host = target_host.clone();
            let extra = extra_headers.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    if buf.len() > 64 * 1024 {
                        return;
                    }
                    let Ok(n) = client.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };

                let Ok(mut upstream) = tokio::net::TcpStream::connect(&upstream_addr).await else {
                    return;
                };

                let head_str = String::from_utf8_lossy(&buf[..header_end - 4]);
                let mut lines = head_str.split("\r\n");
                let first_line = lines.next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let req_target = parts.next().unwrap_or("");

                let matches_origin = !method.eq_ignore_ascii_case("CONNECT")
                    && Url::parse(req_target).ok().is_some_and(|u| {
                        u.scheme() == "http"
                            && u.host_str()
                                .is_some_and(|h| h.eq_ignore_ascii_case(&target_host))
                            && u.port_or_known_default() == target_port
                    });

                if matches_origin {
                    let existing_lc: HashSet<String> =
                        extra.keys().map(|k| k.to_ascii_lowercase()).collect();
                    let mut rewritten = String::with_capacity(head_str.len() + 256);
                    rewritten.push_str(first_line);
                    rewritten.push_str("\r\n");
                    for hdr_line in lines {
                        if let Some((hk, _)) = hdr_line.split_once(':')
                            && existing_lc.contains(&hk.trim().to_ascii_lowercase())
                        {
                            continue;
                        }
                        rewritten.push_str(hdr_line);
                        rewritten.push_str("\r\n");
                    }
                    for (ek, ev) in &extra {
                        rewritten.push_str(ek);
                        rewritten.push_str(": ");
                        rewritten.push_str(ev);
                        rewritten.push_str("\r\n");
                    }
                    rewritten.push_str("\r\n");
                    if upstream.write_all(rewritten.as_bytes()).await.is_err() {
                        return;
                    }
                    if header_end < buf.len()
                        && upstream.write_all(&buf[header_end..]).await.is_err()
                    {
                        return;
                    }
                } else if upstream.write_all(&buf).await.is_err() {
                    return;
                }

                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    Ok((proxy_url, handle))
}

#[allow(dead_code)]
pub(crate) fn write_ephemeral_mv3_header_extension(
    profile_dir: &Path,
    target_url: &Url,
    extra_headers: &BTreeMap<String, String>,
) -> std::io::Result<std::path::PathBuf> {
    let ext_dir = profile_dir.join("holmes_auth_ext");
    fs::create_dir_all(&ext_dir)?;
    let host = target_url.host_str().unwrap_or("");
    let origin_pattern = match target_url.port() {
        Some(p) => format!("{}://{host}:{p}/*", target_url.scheme()),
        None => format!("{}://{host}/*", target_url.scheme()),
    };
    let manifest = serde_json::json!({
        "manifest_version": 3,
        "name": "Holmes Verifier Auth Scope",
        "version": "1.0",
        "permissions": ["declarativeNetRequest"],
        "host_permissions": [origin_pattern],
        "declarative_net_request": {
            "rule_resources": [{
                "id": "auth_rules",
                "enabled": true,
                "path": "rules.json"
            }]
        }
    });
    let req_headers: Vec<serde_json::Value> = extra_headers
        .iter()
        .map(|(k, v)| {
            serde_json::json!({
                "header": k,
                "operation": "set",
                "value": v
            })
        })
        .collect();
    let url_filter = match target_url.port() {
        Some(p) => format!("{}://{host}:{p}/", target_url.scheme()),
        None => format!("{}://{host}/", target_url.scheme()),
    };
    let rules = serde_json::json!([{
        "id": 1,
        "priority": 1,
        "action": {
            "type": "modifyHeaders",
            "requestHeaders": req_headers
        },
        "condition": {
            "urlFilter": url_filter,
            "resourceTypes": ["main_frame", "sub_frame", "xmlhttprequest", "other"]
        }
    }]);
    fs::write(
        ext_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    fs::write(
        ext_dir.join("rules.json"),
        serde_json::to_vec_pretty(&rules)?,
    )?;
    Ok(ext_dir)
}
