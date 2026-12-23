//! Narrative-blind semantic judge packet assembly, role identity anchors, JWT claim inspection, and needle-centered evidence slicing.

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{EndpointSignal, VerificationSpec};

use super::crypto_facts::{extract_jwt_identity_claims, inspect_credential_header_crypto_facts};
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
                | "application/vnd.holmes.code-slice+json"
        ) {
            return None;
        }
        let raw = self.store.read_artifact(hash).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        match mt {
            "application/vnd.holmes.http+json" => {
                let mut req_hdrs = serde_json::Map::new();
                if let Some(hmap) = val.pointer("/request/headers").and_then(|v| v.as_object()) {
                    let vault_lits: BTreeSet<String> =
                        self.vault_secret_literals().into_iter().collect();
                    for (k, v) in hmap {
                        if is_credential_header_name(k) {
                            let mut claims = BTreeSet::new();
                            let mut crypto_tags: Vec<&'static str> = Vec::new();
                            if let Some(s) = v.as_str() {
                                if let Some(facts) =
                                    inspect_credential_header_crypto_facts(s, &vault_lits)
                                {
                                    crypto_tags = facts.crypto_tags();
                                    claims = facts.extracted_claims;
                                } else {
                                    extract_jwt_identity_claims(s, &mut claims);
                                    let in_vault = vault_lits
                                        .iter()
                                        .any(|lit| lit.len() >= 12 && s.contains(lit.as_str()));
                                    if !in_vault && s.contains("eyJ") {
                                        crypto_tags.push("in_vault=false");
                                    }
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
            "application/vnd.holmes.code-slice+json" => {
                let compact = serde_json::to_string(&val).unwrap_or_default();
                Some(serde_json::json!({
                    "artifact_hash": hash,
                    "media_type": mt,
                    "repo_target_id": val.get("repo_target_id"),
                    "span_count": val.get("trace_spans").and_then(|v| v.as_array()).map(|a| a.len() + 1).unwrap_or(1),
                    "preview": clip_str_utf8(&compact, 2_048),
                }))
            }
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
            VerificationSpec::HttpRace { .. } => "http_race",
            VerificationSpec::AsyncOob { .. } => "async_oob",
            VerificationSpec::AsyncStatePoll { .. } => "async_state_poll",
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

        let is_pure_whitebox = self
            .store
            .read_arc()
            .ok()
            .is_some_and(|st| st.is_pure_whitebox());
        let command_poc_audit = (spec_kind == "command_poc").then(|| {
            serde_json::json!({
                "poc_script_source": raw_report.get("poc_script_source"),
                "proxy_wire_exchanges": raw_report.get("proxy_wire_exchanges"),
                "is_pure_whitebox": is_pure_whitebox,
            })
        });
        let static_code_audit = (spec_kind == "static_code_proof").then(|| {
            let claim_summary = raw_report
                .get("dataflow_summary")
                .and_then(serde_json::Value::as_str)
                .map(|s| clip_str_utf8(s, 1_536))
                .unwrap_or_default();
            let mut obj = serde_json::json!({
                "is_pure_whitebox": is_pure_whitebox,
                "primary_span": raw_report.get("primary_span"),
                "trace_spans": raw_report.get("trace_spans"),
                "dataflow_summary_unverified_claim": claim_summary,
                "preconditions": raw_report.get("preconditions"),
                "harness_passed": raw_report.get("harness_passed"),
            });
            if let Some(h) = raw_report.get("harness")
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("harness".into(), h.clone());
            }
            // `v4.6.8`: Pre-inline same-file `__construct` (up to 35 lines) for PHP classes so
            // Blind Judge sees middleware/RBAC declarations without burning an extra `fs_read` turn.
            if let VerificationSpec::StaticCodeProof {
                repo_target_id,
                file_path,
                start_line,
                end_line,
                ..
            } = target_spec
                && file_path.to_ascii_lowercase().ends_with(".php")
                && let Some(ctor_snippet) = self.extract_same_file_php_constructor_slice(
                    repo_target_id,
                    file_path,
                    *start_line,
                    *end_line,
                )
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("enclosing_constructor".into(), ctor_snippet);
            }
            obj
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
        let tier1_witness_audit = Some(build_tier1_witness_audit(
            finding,
            target_spec,
            raw_report,
            &needles,
        ));
        let origin_auth_transport =
            Some(self.compute_origin_auth_transport_audit(finding, target_spec, &eff_target));

        BlindJudgePacket {
            finding_id: finding.id.clone(),
            instance_id: instance_id.map(ToOwned::to_owned),
            class: finding.class,
            severity_candidate: eff_sev,
            claim_kind: finding.claim_kind,
            target: eff_target,
            spec_kind,
            tier1_passed,
            tier1_summary: clip_str_utf8(tier1_summary, 800),
            role_identity_anchors: self.build_sanitized_role_identity_anchors(),
            tier1_wire_evidence,
            original_wire_artifacts,
            command_poc_audit,
            origin_fault_baselines,
            tier1_witness_audit,
            origin_auth_transport,
            static_code_audit,
        }
    }

    /// `v4.6.8`: Extract a bounded (`<= 35` lines), sanitized same-file PHP `__construct` block
    /// when `primary_span` does not already cover the constructor, saving Blind Judge a round-trip.
    fn extract_same_file_php_constructor_slice(
        &self,
        repo_target_id: &str,
        file_path: &str,
        primary_start: u32,
        primary_end: u32,
    ) -> Option<serde_json::Value> {
        let state = self.store.read_arc().ok()?;
        let clean_rid = repo_target_id.trim().trim_start_matches("repo:");
        let repo_key = format!("repo:{clean_rid}");
        let holmes_kernel::TargetSpec::RepoPath { path, .. } = state.targets.get(&repo_key)? else {
            return None;
        };
        let canon_root = std::fs::canonicalize(path).ok()?;
        let norm_rel = file_path
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if norm_rel.is_empty() || norm_rel.contains("..") {
            return None;
        }
        let full = canon_root.join(&norm_rel);
        let meta = std::fs::symlink_metadata(&full).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let canon_file = std::fs::canonicalize(&full).ok()?;
        if !canon_file.starts_with(&canon_root) {
            return None;
        }
        let mut f = crate::sandbox::open_nofollow_read(&canon_file).ok()?;
        let mut buf = Vec::new();
        use std::io::Read as _;
        f.by_ref().take(256 * 1024).read_to_end(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf);
        let lines: Vec<&str> = text.lines().collect();
        let ctor_idx = lines.iter().position(|l| {
            let lc = l.to_ascii_lowercase();
            lc.contains("function __construct") && !l.trim_start().starts_with("//")
        })?;
        let ctor_start_1 = (ctor_idx as u32) + 1;
        if ctor_start_1 >= primary_start && ctor_start_1 <= primary_end {
            return None;
        }
        let mut depth: i32 = 0;
        let mut saw_open = false;
        let mut end_idx = ctor_idx;
        for (off, line) in lines.iter().enumerate().skip(ctor_idx).take(35) {
            end_idx = off;
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                    saw_open = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            if saw_open && depth <= 0 {
                break;
            }
        }
        let mut excerpt = String::new();
        for idx in ctor_idx..=end_idx {
            excerpt.push_str(&format!("{}: {}\n", idx + 1, lines[idx]));
        }
        let sanitized = clip_str_utf8(
            &crate::code_graph::sanitize_untrusted_repo_slice(&excerpt),
            3_072,
        );
        Some(serde_json::json!({
            "file_path": norm_rel,
            "start_line": ctor_start_1,
            "end_line": (end_idx as u32) + 1,
            "excerpt": sanitized,
        }))
    }

    pub(crate) fn compute_origin_auth_transport_audit(
        &self,
        finding: &holmes_kernel::Finding,
        target_spec: &VerificationSpec,
        eff_target: &str,
    ) -> serde_json::Value {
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
                    let clean = holmes_kernel::sanitize_sequence_template_url(&s.url);
                    if let Some(o) = holmes_kernel::normalize_web_origin_url(&clean) {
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
        if origins.is_empty() {
            return serde_json::json!({
                "origins": [],
                "uses_cookie_auth": false,
                "proven_cookie_free_header_auth": false,
                "auth_transport": "unknown",
            });
        }

        let mut uses_cookie_auth = false;
        let mut saw_header_auth_2xx = false;
        let mut saw_auth_issuance_without_cookie = false;
        let mut set_cookie_count = 0usize;

        if let Ok(entries) = self.ensure_vault_synced() {
            for item in &entries {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let scope_matches = obj
                    .get("origin")
                    .or_else(|| obj.get("target"))
                    .and_then(serde_json::Value::as_str)
                    .and_then(holmes_kernel::normalize_web_origin_url)
                    .is_none_or(|o| origins.contains(&o));
                if !scope_matches {
                    continue;
                }
                if let Some(hdr_name) = obj
                    .get("header")
                    .or_else(|| obj.get("header_name"))
                    .and_then(serde_json::Value::as_str)
                {
                    if hdr_name.trim().eq_ignore_ascii_case("cookie") {
                        uses_cookie_auth = true;
                    } else if !hdr_name.trim().is_empty() {
                        saw_header_auth_2xx = true;
                    }
                }
                if let Some(hmap) = obj.get("headers").and_then(serde_json::Value::as_object) {
                    for hk in hmap.keys() {
                        if hk.trim().eq_ignore_ascii_case("cookie") {
                            uses_cookie_auth = true;
                        } else if is_credential_header_name(hk) {
                            saw_header_auth_2xx = true;
                        }
                    }
                }
            }
        }

        if let Ok(st) = self.store.read_arc() {
            for (hash, obs) in &st.obs_by_artifact {
                let obs_orig = holmes_kernel::normalize_web_origin_url(&obs.origin)
                    .unwrap_or_else(|| obs.origin.trim().to_string());
                if !origins.contains(&obs_orig) || !obs.on_wire {
                    continue;
                }
                let is_2xx = obs.status.is_some_and(|s| (200..300).contains(&s));
                if is_2xx
                    && obs
                        .req_header_names
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case("cookie"))
                {
                    uses_cookie_auth = true;
                }
                if is_2xx
                    && obs
                        .req_header_names
                        .iter()
                        .any(|h| !h.eq_ignore_ascii_case("cookie") && is_credential_header_name(h))
                {
                    saw_header_auth_2xx = true;
                }
                let Ok(raw) = self.store.read_artifact(hash) else {
                    continue;
                };
                let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
                    continue;
                };
                let resp_has_set_cookie = val
                    .pointer("/response/set_cookies")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
                    })
                    || val
                        .pointer("/response/headers")
                        .and_then(serde_json::Value::as_object)
                        .is_some_and(|m| {
                            m.iter().any(|(k, v)| {
                                k.eq_ignore_ascii_case("set-cookie")
                                    && v.as_str().is_some_and(|s| !s.trim().is_empty())
                            })
                        });
                if resp_has_set_cookie {
                    set_cookie_count += 1;
                    uses_cookie_auth = true;
                }
                if is_2xx && !resp_has_set_cookie {
                    let path_lc = obs.path.to_ascii_lowercase();
                    let is_auth_route = [
                        "/login",
                        "/signin",
                        "/sign-in",
                        "/signup",
                        "/sign-up",
                        "/register",
                        "/token",
                        "/auth/",
                        "/session",
                    ]
                    .iter()
                    .any(|kw| path_lc.contains(kw));
                    if is_auth_route
                        && let Some(body_str) = val
                            .pointer("/response/body")
                            .and_then(serde_json::Value::as_str)
                        && (body_str.contains("\"token\"")
                            || body_str.contains("\"access_token\"")
                            || body_str.contains("\"accessToken\"")
                            || body_str.contains("\"jwt\"")
                            || body_str.contains("eyJ"))
                    {
                        saw_auth_issuance_without_cookie = true;
                    }
                }
            }
        }

        let proven_cookie_free_header_auth = !uses_cookie_auth
            && set_cookie_count == 0
            && (saw_auth_issuance_without_cookie || saw_header_auth_2xx);
        let auth_transport = if uses_cookie_auth {
            "cookie"
        } else if proven_cookie_free_header_auth {
            "header_only"
        } else {
            "unknown"
        };

        serde_json::json!({
            "origins": origins,
            "uses_cookie_auth": uses_cookie_auth,
            "set_cookie_count": set_cookie_count,
            "saw_header_auth_2xx": saw_header_auth_2xx,
            "saw_auth_issuance_without_cookie": saw_auth_issuance_without_cookie,
            "proven_cookie_free_header_auth": proven_cookie_free_header_auth,
            "auth_transport": auth_transport,
        })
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
        VerificationSpec::StaticCodeProof {
            expect_harness_stdout_contains,
            ..
        } => {
            push_clean(expect_harness_stdout_contains.as_deref());
        }
        VerificationSpec::HttpRace {
            setup_steps,
            race_requests,
            verify_steps,
            ..
        } => {
            for step in setup_steps
                .iter()
                .chain(race_requests.iter())
                .chain(verify_steps.iter())
            {
                push_clean(step.expect_body_contains.as_deref());
                push_clean(step.expect_header_contains.as_deref());
            }
        }
        VerificationSpec::AsyncOob {
            token,
            trigger_spec,
            ..
        } => {
            push_clean(Some(token.as_str()));
            for n in extract_verification_needles(trigger_spec) {
                push_clean(Some(n.as_str()));
            }
        }
        VerificationSpec::AsyncStatePoll {
            trigger_steps,
            witness_steps,
            negative_control_step,
            ..
        } => {
            for step in trigger_steps
                .iter()
                .chain(witness_steps.iter())
                .chain(negative_control_step.iter().map(AsRef::as_ref))
            {
                push_clean(step.expect_body_contains.as_deref());
                push_clean(step.expect_header_contains.as_deref());
            }
        }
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

pub(crate) fn build_tier1_witness_audit(
    finding: &holmes_kernel::Finding,
    target_spec: &VerificationSpec,
    raw_report: &serde_json::Value,
    needles: &[String],
) -> serde_json::Value {
    let write_sentinel_indistinguishable = raw_report
        .get("write_sentinel_indistinguishable_without_readback")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    match target_spec {
        VerificationSpec::HttpReplay {
            method,
            url,
            body,
            expect_body_contains,
            ..
        } => {
            let m_up = method.trim().to_ascii_uppercase();
            let has_mutating_step = matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let witness_matches_mutation_input = expect_body_contains
                .as_deref()
                .map(str::trim)
                .filter(|n| n.len() >= 4 && !holmes_kernel::is_weak_structural_bac_needle(n))
                .is_some_and(|n| {
                    url.contains(n)
                        || body.as_deref().is_some_and(|b| b.contains(n))
                        || n.contains("{{random_slug}}")
                        || n.contains("{{random_uuid}}")
                });
            serde_json::json!({
                "claim_kind": finding.claim_kind,
                "executed_methods": [m_up],
                "has_mutating_step": has_mutating_step,
                "has_before_baseline": false,
                "asserted_needles": needles,
                "witness_matches_mutation_input": witness_matches_mutation_input,
                "write_sentinel_indistinguishable_without_readback": write_sentinel_indistinguishable,
            })
        }
        VerificationSpec::HttpSequence { steps } => {
            let executed_methods: Vec<String> = steps
                .iter()
                .map(|s| s.method.trim().to_ascii_uppercase())
                .collect();
            let first_write_idx = executed_methods
                .iter()
                .position(|m| matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"));
            let has_mutating_step = first_write_idx.is_some();
            let has_before_baseline = first_write_idx.is_some_and(|w_idx| {
                steps[..w_idx].iter().any(|st| {
                    !st.extract_json_pointers.is_empty()
                        || !st.expect_json_pointer_equals.is_empty()
                        || st
                            .expect_body_contains
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty())
                })
            });
            let has_json_pointer_equals = steps
                .iter()
                .any(|s| !s.expect_json_pointer_equals.is_empty());
            let has_json_pointer_ne_var = steps
                .iter()
                .any(|s| !s.expect_json_pointer_ne_var.is_empty());
            let witness_matches_mutation_input = has_json_pointer_ne_var
                || (has_json_pointer_equals && has_mutating_step)
                || steps.iter().enumerate().any(|(idx, st)| {
                    first_write_idx.is_some_and(|w| idx >= w)
                        && st
                            .expect_body_contains
                            .as_deref()
                            .map(str::trim)
                            .filter(|n| {
                                n.len() >= 4 && !holmes_kernel::is_weak_structural_bac_needle(n)
                            })
                            .is_some_and(|n| {
                                n.contains("{{")
                                    || steps.iter().any(|ws| {
                                        matches!(
                                            ws.method.trim().to_ascii_uppercase().as_str(),
                                            "POST" | "PUT" | "PATCH" | "DELETE"
                                        ) && (ws.url.contains(n)
                                            || ws.body.as_deref().is_some_and(|b| b.contains(n)))
                                    })
                            })
                });
            serde_json::json!({
                "claim_kind": finding.claim_kind,
                "executed_methods": executed_methods,
                "has_mutating_step": has_mutating_step,
                "has_before_baseline": has_before_baseline,
                "has_json_pointer_equals": has_json_pointer_equals,
                "has_json_pointer_ne_var": has_json_pointer_ne_var,
                "asserted_needles": needles,
                "witness_matches_mutation_input": witness_matches_mutation_input,
                "write_sentinel_indistinguishable_without_readback": write_sentinel_indistinguishable,
            })
        }
        _ => serde_json::json!({
            "claim_kind": finding.claim_kind,
            "asserted_needles": needles,
            "write_sentinel_indistinguishable_without_readback": write_sentinel_indistinguishable,
        }),
    }
}
