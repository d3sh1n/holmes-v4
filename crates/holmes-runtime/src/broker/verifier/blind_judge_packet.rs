//! Narrative-blind semantic judge packet assembly, role identity anchors, JWT claim inspection, and needle-centered evidence slicing.

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{EndpointSignal, VerificationSpec};

use crate::broker::http_client::is_credential_header_name;
use crate::broker::{BlindJudgePacket, RuntimeBroker};

impl RuntimeBroker {
    pub(crate) fn collect_proxy_wire_summaries_since(
        &self,
        since_ms: u64,
    ) -> Vec<serde_json::Value> {
        let Ok(st) = self.store.read_arc() else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for ex in st.executions.values() {
            if ex.started_at_ms < since_ms
                || !matches!(ex.tool.as_str(), "proxy_http" | "proxy_connect")
            {
                continue;
            }
            let mut entry = serde_json::json!({
                "tool": ex.tool,
                "status": ex.status,
                "target": ex.target,
                "args_preview": ex.args_preview,
            });
            if let Some(h) = ex.artifact_hashes.iter().next()
                && let Ok(raw) = self.store.read_artifact(h)
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
                && let Some(obj) = entry.as_object_mut()
            {
                if let Some(req_url) = val.pointer("/request/url").and_then(|v| v.as_str()) {
                    obj.insert("url".into(), serde_json::json!(req_url));
                }
                if let Some(req_m) = val.pointer("/request/method").and_then(|v| v.as_str()) {
                    obj.insert("method".into(), serde_json::json!(req_m));
                }
                if let Some(code) = val.pointer("/response/status").and_then(|v| v.as_u64()) {
                    obj.insert("http_status".into(), serde_json::json!(code));
                }
                if let Some(body) = val.pointer("/response/body").and_then(|v| v.as_str()) {
                    obj.insert(
                        "response_body_excerpt".into(),
                        serde_json::json!(clip_str_utf8(body, 1500)),
                    );
                }
            }
            items.push(entry);
            if items.len() >= 6 {
                break;
            }
        }
        items
    }

    /// Build desensitized role -> identity fingerprint anchors (`userId`, `orgId`, `email`, etc.)
    /// from `workspace/auth_profiles.json` metadata and JWT payload claims WITHOUT exposing raw
    /// tokens, cookies, or passwords (`#88`).
    pub fn build_sanitized_role_identity_anchors(&self) -> BTreeMap<String, BTreeSet<String>> {
        fn inspect_profile_entry(
            anchors: &mut BTreeMap<String, BTreeSet<String>>,
            role_name: &str,
            obj: &serde_json::Map<String, serde_json::Value>,
        ) {
            let set = anchors.entry(role_name.to_string()).or_default();
            for safe_key in [
                "email",
                "username",
                "account",
                "user_id",
                "userId",
                "org_id",
                "orgId",
                "tenant_id",
                "tenantId",
                "name",
            ] {
                if let Some(v) = obj.get(safe_key).and_then(|x| x.as_str())
                    && !v.trim().is_empty()
                    && set.len() < 12
                {
                    set.insert(format!("{safe_key}={}", clip_str_utf8(v.trim(), 96)));
                }
            }
            for (_, v) in obj {
                if let Some(s) = v.as_str() {
                    extract_jwt_identity_claims(s, set);
                } else if let Some(sub) = v.as_object() {
                    for (_, sv) in sub {
                        if let Some(s) = sv.as_str() {
                            extract_jwt_identity_claims(s, set);
                        }
                    }
                }
            }
        }

        let mut anchors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Ok(entries) = self.ensure_vault_synced() {
            for item in &entries {
                if let Some(obj) = item.as_object() {
                    let role = obj
                        .get("role")
                        .or_else(|| obj.get("id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if !role.is_empty() {
                        inspect_profile_entry(&mut anchors, role, obj);
                    }
                }
            }
        }
        anchors
    }

    fn summarize_wire_artifact_for_judge(
        &self,
        hash: &str,
        needles: &[String],
    ) -> Option<serde_json::Value> {
        let st = self.store.read_arc().ok()?;
        let meta = st.artifacts.get(hash)?;
        let mt = meta.media_type.as_str();
        // Only surface runtime-captured wire/DOM/shell artifacts — NEVER self-authored plain-text notes!
        if !matches!(
            mt,
            "application/vnd.holmes.http+json"
                | "application/vnd.holmes.dom+json"
                | "application/vnd.holmes.shell+json"
        ) {
            return None;
        }
        let raw = self.store.read_artifact(hash).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        match mt {
            "application/vnd.holmes.http+json" => {
                let mut req_hdrs = serde_json::Map::new();
                if let Some(hmap) = val.pointer("/request/headers").and_then(|v| v.as_object()) {
                    let vault_lits = self.vault_secret_literals();
                    for (k, v) in hmap {
                        if is_credential_header_name(k) {
                            let mut claims = BTreeSet::new();
                            let mut crypto_tags: Vec<&'static str> = Vec::new();
                            if let Some(s) = v.as_str() {
                                extract_jwt_identity_claims(s, &mut claims);
                                let in_vault = vault_lits
                                    .iter()
                                    .any(|lit| lit.len() >= 12 && s.contains(lit.as_str()));
                                if !in_vault && s.contains("eyJ") {
                                    crypto_tags.push("in_vault=false");
                                }
                                let (is_alg_none, is_empty_hs256) =
                                    detect_unkeyed_or_empty_secret_jwt(s);
                                if is_alg_none {
                                    crypto_tags.push("alg_none_unsigned=true");
                                }
                                if is_empty_hs256 {
                                    crypto_tags.push("empty_secret_hs256_forged=true");
                                }
                            }
                            let tag_prefix = if crypto_tags.is_empty() {
                                String::new()
                            } else {
                                format!(" {}", crypto_tags.join(" "))
                            };
                            let redacted = if claims.is_empty() {
                                format!("[REDACTED_CREDENTIAL{tag_prefix}]")
                            } else {
                                format!(
                                    "[REDACTED_CREDENTIAL{tag_prefix} claims={}]",
                                    claims.into_iter().collect::<Vec<_>>().join(",")
                                )
                            };
                            req_hdrs.insert(k.clone(), serde_json::json!(redacted));
                        } else {
                            req_hdrs.insert(k.clone(), v.clone());
                        }
                    }
                }
                Some(serde_json::json!({
                    "artifact_hash": hash,
                    "media_type": mt,
                    "request": {
                        "method": val.pointer("/request/method"),
                        "url": val.pointer("/request/url"),
                        "headers": req_hdrs,
                        "body": val.pointer("/request/body").and_then(|v| v.as_str()).map(|s| clip_str_utf8(s, 1200)),
                    },
                    "response": {
                        "status": val.pointer("/response/status"),
                        "headers": val.pointer("/response/headers"),
                        "body": val.pointer("/response/body").and_then(|v| v.as_str()).map(|s| slice_evidence_body_with_needles(s, 1600, needles)),
                    }
                }))
            }
            "application/vnd.holmes.dom+json" => Some(serde_json::json!({
                "artifact_hash": hash,
                "media_type": mt,
                "url": val.get("url"),
                "rendered_dom": val.get("rendered_dom").and_then(|v| v.as_str()).map(|s| slice_evidence_body_with_needles(s, 1600, needles)),
            })),
            "application/vnd.holmes.shell+json" => Some(serde_json::json!({
                "artifact_hash": hash,
                "media_type": mt,
                "command": val.get("command"),
                "args": val.get("args"),
                "exit_code": val.get("exit_code"),
                "stdout": val.get("stdout").and_then(|v| v.as_str()).map(|s| slice_evidence_body_with_needles(s, 1600, needles)),
                "stderr": val.get("stderr").and_then(|v| v.as_str()).map(|s| clip_str_utf8(s, 1000)),
            })),
            _ => None,
        }
    }

    /// Assemble the strictly narrative-blind [`BlindJudgePacket`] (`#88` / `#100` Item 2).
    ///
    /// Note: intentionally NEVER reads `finding.title`, `finding.summary`, `finding.impact`,
    /// `finding.remediation`, or `instance.symptom`.
    pub fn assemble_blind_judge_packet(
        &self,
        finding: &holmes_kernel::Finding,
        instance_id: Option<&str>,
        target_spec: &VerificationSpec,
        tier1_passed: bool,
        tier1_summary: &str,
        raw_report: &serde_json::Value,
    ) -> BlindJudgePacket {
        let needles = extract_verification_needles(target_spec);
        let spec_kind = match target_spec {
            VerificationSpec::HttpReplay { .. } => "http_replay",
            VerificationSpec::HttpSequence { .. } => "http_sequence",
            VerificationSpec::CommandPoC { .. } => "command_poc",
            VerificationSpec::BrowserCheck { .. } => "browser_check",
            VerificationSpec::StaticCodeProof { .. } => "static_code_proof",
            VerificationSpec::CrashTrace { .. } => "crash_trace",
        }
        .to_string();

        let mut tier1_wire_evidence = Vec::new();
        let mut seen_hashes = BTreeSet::new();
        if let Some(step_arr) = raw_report.get("step_artifacts").and_then(|v| v.as_array()) {
            for h in step_arr.iter().filter_map(|v| v.as_str()) {
                if seen_hashes.insert(h.to_string())
                    && let Some(ev) = self.summarize_wire_artifact_for_judge(h, &needles)
                {
                    tier1_wire_evidence.push(ev);
                }
            }
        }
        if let Some(h) = raw_report.get("artifact").and_then(|v| v.as_str())
            && !h.is_empty()
            && seen_hashes.insert(h.to_string())
            && let Some(ev) = self.summarize_wire_artifact_for_judge(h, &needles)
        {
            tier1_wire_evidence.push(ev);
        }

        // #100 Item 2: Unconditionally populate up to 4 deduplicated supporting wire artifacts
        // regardless of `tier1_passed` so multi-endpoint evidence (e.g. `/quiz/search` PII
        // alongside a `/quiz/sources` `HttpReplay`) is ALWAYS visible to the Blind Judge while
        // plain-text Worker notes remain strictly excluded!
        let mut original_wire_artifacts = Vec::new();
        let mut source_hashes: Vec<&String> = Vec::new();
        if let Some(inst) =
            instance_id.and_then(|iid| finding.instances.iter().find(|i| i.id == iid))
        {
            source_hashes.extend(inst.artifact_hashes.iter());
            for fh in &finding.artifact_hashes {
                if !inst.artifact_hashes.contains(fh) {
                    source_hashes.push(fh);
                }
            }
        } else {
            source_hashes.extend(finding.artifact_hashes.iter());
        }
        for h in source_hashes {
            if original_wire_artifacts.len() >= 4 {
                break;
            }
            if !seen_hashes.insert(h.clone()) {
                continue;
            }
            if let Some(ev) = self.summarize_wire_artifact_for_judge(h, &needles) {
                original_wire_artifacts.push(ev);
            }
        }

        let command_poc_audit = (spec_kind == "command_poc").then(|| {
            serde_json::json!({
                "poc_script_source": raw_report.get("poc_script_source"),
                "proxy_wire_exchanges": raw_report.get("proxy_wire_exchanges"),
            })
        });

        let eff_sev = instance_id
            .and_then(|iid| finding.instances.iter().find(|i| i.id == iid))
            .and_then(|i| i.severity_candidate)
            .unwrap_or(finding.severity_candidate);
        let eff_target = instance_id
            .and_then(|iid| finding.instances.iter().find(|i| i.id == iid))
            .map(|i| i.location.clone())
            .unwrap_or_else(|| finding.target.clone());

        let origin_fault_baselines =
            self.collect_origin_fault_baselines_for_judge(finding, target_spec, &eff_target);

        BlindJudgePacket {
            finding_id: finding.id.clone(),
            instance_id: instance_id.map(ToOwned::to_owned),
            class: finding.class,
            severity_candidate: eff_sev,
            target: eff_target,
            spec_kind,
            tier1_passed,
            tier1_summary: clip_str_utf8(tier1_summary, 800),
            role_identity_anchors: self.build_sanitized_role_identity_anchors(),
            tier1_wire_evidence,
            original_wire_artifacts,
            command_poc_audit,
            origin_fault_baselines,
        }
    }

    fn collect_origin_fault_baselines_for_judge(
        &self,
        finding: &holmes_kernel::Finding,
        target_spec: &VerificationSpec,
        eff_target: &str,
    ) -> Vec<serde_json::Value> {
        let Ok(st) = self.store.read_arc() else {
            return Vec::new();
        };
        let mut origins: BTreeSet<String> = holmes_kernel::extract_finding_origins(finding);
        if let Some(o) = holmes_kernel::normalize_web_origin_url(eff_target) {
            origins.insert(o);
        }
        match target_spec {
            VerificationSpec::HttpReplay { url, .. } => {
                if let Some(o) = holmes_kernel::normalize_web_origin_url(url) {
                    origins.insert(o);
                }
            }
            VerificationSpec::HttpSequence { steps } => {
                for s in steps {
                    if let Some(o) = holmes_kernel::normalize_web_origin_url(&s.url) {
                        origins.insert(o);
                    }
                }
            }
            VerificationSpec::BrowserCheck { start_url, .. } => {
                if let Some(o) = holmes_kernel::normalize_web_origin_url(start_url) {
                    origins.insert(o);
                }
            }
            _ => {}
        }
        let mut out = Vec::new();
        for origin in origins {
            let sigs = st
                .origin_fault_baselines
                .get(&origin)
                .cloned()
                .unwrap_or_default();
            let distinct_5xx_paths = st
                .endpoints
                .values()
                .filter(|node| {
                    node.origin == origin
                        && node.methods.values().any(|mc| {
                            mc.vectors.values().any(|vc| {
                                vc.roles.values().any(|ro| {
                                    matches!(
                                        ro.signal,
                                        EndpointSignal::Soft500 | EndpointSignal::ServerError
                                    )
                                })
                            })
                        })
                })
                .count();
            if !sigs.is_empty() || distinct_5xx_paths > 0 {
                out.push(serde_json::json!({
                    "origin": origin,
                    "signatures": sigs,
                    "distinct_5xx_paths": distinct_5xx_paths,
                }));
            }
        }
        out
    }
}

pub(crate) fn clip_str_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &raw[..end])
}

fn decode_b64url_bytes(segment: &str) -> Option<Vec<u8>> {
    if segment.len() > 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(segment.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in segment.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn hmac_sha256_empty_key(msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut inner = Sha256::new();
    inner.update([0x36u8; 64]);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update([0x5cu8; 64]);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn detect_unkeyed_or_empty_secret_jwt(raw: &str) -> (bool, bool) {
    let mut alg_none = false;
    let mut empty_hs256 = false;
    for tok in raw.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '=' | '"')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && let Some(hdr_bytes) = decode_b64url_bytes(parts[0])
            && let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes)
        {
            let alg = hdr_json
                .get("alg")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if alg.eq_ignore_ascii_case("none") || parts[2].is_empty() {
                alg_none = true;
            } else if alg.eq_ignore_ascii_case("HS256")
                && let Some(sig_bytes) = decode_b64url_bytes(parts[2])
            {
                let signing_input = format!("{}.{}", parts[0], parts[1]);
                if sig_bytes.as_slice() == hmac_sha256_empty_key(signing_input.as_bytes()) {
                    empty_hs256 = true;
                }
            }
        }
    }
    (alg_none, empty_hs256)
}

fn extract_jwt_identity_claims(raw: &str, out: &mut BTreeSet<String>) {
    for tok in raw.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '=' | '"')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && let Some(decoded) = decode_b64url_bytes(parts[1])
            && let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&decoded)
            && let Some(obj) = claims.as_object()
        {
            for claim_key in [
                "sub",
                "id",
                "userId",
                "user_id",
                "orgId",
                "org_id",
                "tenantId",
                "tenant_id",
                "email",
                "username",
                "role",
            ] {
                if out.len() >= 12 {
                    break;
                }
                if let Some(val) = obj.get(claim_key) {
                    let rendered = match val {
                        serde_json::Value::String(s) if !s.trim().is_empty() => {
                            Some(clip_str_utf8(s.trim(), 96))
                        }
                        serde_json::Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    };
                    if let Some(r) = rendered {
                        out.insert(format!("{claim_key}={r}"));
                    }
                }
            }
        }
    }
}

pub(crate) fn extract_verification_needles(target_spec: &VerificationSpec) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_clean = |opt: Option<&str>| {
        if let Some(s) = opt.map(str::trim).filter(|s| !s.is_empty())
            && !out.iter().any(|existing: &String| existing == s)
        {
            out.push(s.to_string());
        }
    };
    match target_spec {
        VerificationSpec::HttpReplay {
            expect_body_contains,
            expect_header_contains,
            ..
        } => {
            push_clean(expect_body_contains.as_deref());
            push_clean(expect_header_contains.as_deref());
        }
        VerificationSpec::HttpSequence { steps } => {
            for step in steps {
                push_clean(step.expect_body_contains.as_deref());
                push_clean(step.expect_header_contains.as_deref());
            }
        }
        VerificationSpec::CommandPoC {
            expect_stdout_contains,
            expect_stderr_contains,
            ..
        } => {
            push_clean(expect_stdout_contains.as_deref());
            push_clean(expect_stderr_contains.as_deref());
        }
        VerificationSpec::BrowserCheck {
            expect_dom_or_cookie,
            expect_cookie_contains,
            expect_dialog_contains,
            ..
        } => {
            push_clean(Some(expect_dom_or_cookie.as_str()));
            push_clean(expect_cookie_contains.as_deref());
            push_clean(expect_dialog_contains.as_deref());
        }
        VerificationSpec::CrashTrace {
            expected_signal_or_sanitizer,
            ..
        } => {
            push_clean(Some(expected_signal_or_sanitizer.as_str()));
        }
        VerificationSpec::StaticCodeProof { .. } => {}
    }
    out
}

fn floor_utf8_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

fn ceil_utf8_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    while pos < s.len() && !s.is_char_boundary(pos) {
        pos += 1;
    }
    pos
}

fn find_needle_past_offset(
    haystack: &str,
    needle: &str,
    min_offset: usize,
) -> Option<(usize, usize)> {
    if needle.is_empty() || min_offset >= haystack.len() {
        return None;
    }
    let start_pos = ceil_utf8_boundary(haystack, min_offset);
    if start_pos >= haystack.len() {
        return None;
    }
    let sub = &haystack[start_pos..];
    if let Some(rel) = sub.find(needle) {
        let abs = start_pos + rel;
        return Some((abs, abs + needle.len()));
    }
    // Case-insensitive fallback with exact byte-offset mapping back to `haystack`.
    if needle.is_ascii() {
        let n_bytes = needle.as_bytes();
        let h_bytes = sub.as_bytes();
        if n_bytes.len() <= h_bytes.len() {
            for i in 0..=(h_bytes.len() - n_bytes.len()) {
                if h_bytes[i..i + n_bytes.len()].eq_ignore_ascii_case(n_bytes)
                    && sub.is_char_boundary(i)
                    && sub.is_char_boundary(i + n_bytes.len())
                {
                    let abs = start_pos + i;
                    return Some((abs, abs + n_bytes.len()));
                }
            }
        }
        return None;
    }
    let needle_lc = needle.to_lowercase();
    let mut lc_buf = String::with_capacity(sub.len());
    let mut lc_to_orig: Vec<(usize, usize)> = Vec::new();
    for (orig_rel, ch) in sub.char_indices() {
        let orig_end = orig_rel + ch.len_utf8();
        for lc_ch in ch.to_lowercase() {
            let lc_len = lc_ch.len_utf8();
            lc_buf.push(lc_ch);
            for _ in 0..lc_len {
                lc_to_orig.push((orig_rel, orig_end));
            }
        }
    }
    if let Some(lc_pos) = lc_buf.find(&needle_lc) {
        let lc_end = lc_pos + needle_lc.len();
        if lc_end > 0
            && let (Some(&(orig_s, _)), Some(&(_, orig_e))) =
                (lc_to_orig.get(lc_pos), lc_to_orig.get(lc_end - 1))
        {
            return Some((start_pos + orig_s, start_pos + orig_e));
        }
    }
    None
}

/// Needle-centered UTF-8 evidence body slicer for the Tier-2 Blind Judge (`#100` Item 2):
/// - Bodies `<= 3600` bytes are returned verbatim.
/// - Larger bodies keep the head prefix (`max_head` UTF-8 safe bytes, default `1600`) AND up to
///   `3` `±900B` match windows for assertion needles occurring past byte `1400` (or a `800B`
///   `[TAIL]` window when no needle matches past `1400`).
pub(crate) fn slice_evidence_body_with_needles(
    s: &str,
    max_head: usize,
    needles: &[String],
) -> String {
    let total_len = s.len();
    if total_len <= 3600 {
        return s.to_string();
    }
    let head_end = floor_utf8_boundary(s, max_head);
    let mut out = String::with_capacity(max_head + 6000);
    out.push_str(&s[..head_end]);

    let mut windows: Vec<(usize, usize)> = Vec::new();
    for needle in needles {
        if windows.len() >= 3 {
            break;
        }
        let n = needle.trim();
        if n.is_empty() {
            continue;
        }
        if let Some((m_start, m_end)) = find_needle_past_offset(s, n, 1400) {
            let win_start = floor_utf8_boundary(s, m_start.saturating_sub(900));
            let win_end = ceil_utf8_boundary(s, (m_end + 900).min(total_len));
            if windows
                .iter()
                .any(|&(es, ee)| win_start >= es && win_end <= ee)
            {
                continue;
            }
            windows.push((win_start, win_end));
        }
    }

    if !windows.is_empty() {
        for (win_start, win_end) in windows {
            out.push_str(&format!(
                "\n\n--- [MATCH WINDOW @ byte offset {win_start}..{win_end} of {total_len}] ---\n{}",
                &s[win_start..win_end]
            ));
        }
    } else {
        let tail_start = floor_utf8_boundary(s, total_len.saturating_sub(800)).max(head_end);
        if tail_start < total_len {
            out.push_str(&format!(
                "\n\n--- [TAIL @ byte offset {tail_start}..{total_len} of {total_len}] ---\n{}",
                &s[tail_start..]
            ));
        }
    }
    out
}
