use crate::tools::clip_utf8_bytes;
use holmes_kernel::{
    ActorRole, CaseState, CaseStore, Finding, FindingCurationPatch, FindingStatus,
    HttpSequenceStep, SeverityCandidate, VerificationSpec, endpoint_path_template,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent, inspect_credential_header_crypto_facts};
use serde_json::Value;
use std::collections::BTreeSet;

fn select_sequence_primary_step<'a>(
    target: &str,
    steps: &'a [HttpSequenceStep],
) -> Option<&'a HttpSequenceStep> {
    if (target.starts_with("http://") || target.starts_with("https://"))
        && let Ok(parsed_target) = reqwest::Url::parse(target)
    {
        let tp = parsed_target.path().trim_end_matches('/');
        if !tp.is_empty() {
            let target_tpl = endpoint_path_template(tp);
            if let Some(matched) = steps.iter().find(|s| {
                let san = holmes_kernel::sanitize_sequence_template_url(&s.url);
                reqwest::Url::parse(&san).ok().is_some_and(|u| {
                    let sp = u.path().trim_end_matches('/');
                    !sp.is_empty() && endpoint_path_template(sp) == target_tpl
                })
            }) {
                return Some(matched);
            }
        }
    }
    steps.get(1).or_else(|| steps.first())
}

fn primary_url_and_method_from_spec<'a>(
    target: &str,
    spec: &'a VerificationSpec,
) -> (Option<&'a str>, Option<String>) {
    match spec {
        VerificationSpec::HttpReplay { method, url, .. } => {
            (Some(method.as_str()), Some(url.clone()))
        }
        VerificationSpec::HttpSequence { steps } => select_sequence_primary_step(target, steps)
            .map(|s| {
                (
                    Some(s.method.as_str()),
                    Some(holmes_kernel::sanitize_sequence_template_url(&s.url)),
                )
            })
            .unwrap_or((None, None)),
        VerificationSpec::HttpRace { race_requests, .. } => {
            select_sequence_primary_step(target, race_requests)
                .map(|s| {
                    (
                        Some(s.method.as_str()),
                        Some(holmes_kernel::sanitize_sequence_template_url(&s.url)),
                    )
                })
                .unwrap_or((None, None))
        }
        VerificationSpec::AsyncOob { trigger_spec, .. } => {
            primary_url_and_method_from_spec(target, trigger_spec)
        }
        VerificationSpec::AsyncStatePoll {
            trigger_steps,
            witness_steps,
            ..
        } => select_sequence_primary_step(target, trigger_steps)
            .or_else(|| select_sequence_primary_step(target, witness_steps))
            .map(|s| {
                (
                    Some(s.method.as_str()),
                    Some(holmes_kernel::sanitize_sequence_template_url(&s.url)),
                )
            })
            .unwrap_or((None, None)),
        VerificationSpec::BrowserCheck { start_url, .. } => (Some("GET"), Some(start_url.clone())),
        _ => (None, None),
    }
}

pub(super) fn instance_location_for_finding(f: &Finding) -> String {
    if let Some((repo_id, rel_path, _)) = holmes_kernel::extract_finding_code_location(f) {
        return clip_utf8_bytes(&format!("repo:{repo_id}/{rel_path}"), 250);
    }
    let (_, spec_url) = primary_url_and_method_from_spec(&f.target, &f.verification);
    if let Some(ref u) = spec_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        if !parsed.path().trim_matches('/').is_empty() || parsed.query().is_some() {
            return clip_utf8_bytes(u, 250);
        }
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(u) {
            return clip_utf8_bytes(&norm, 250);
        }
    }
    clip_utf8_bytes(&f.target, 250)
}

pub(super) fn normalize_agent_root_cause_key(
    raw: &str,
    granularity: holmes_kernel::FindingGranularity,
    single_origin: Option<&str>,
) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("repo://") {
        let Some((raw_path_part, raw_slug)) = rest.split_once('#') else {
            return Err("root_cause_key must end with `#<slug>`".into());
        };
        let slug: String = raw_slug
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(96)
            .collect();
        if slug.is_empty() {
            return Err("root_cause_key `#<slug>` cannot be empty".into());
        }
        let cleaned = raw_path_part
            .trim()
            .trim_start_matches("repo:")
            .replace('\\', "/");
        let segs: Vec<&str> = cleaned
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if segs.is_empty() || segs.contains(&"..") {
            return Err(
                "repo:// root_cause_key requires `<repo_id>[/rel_path]#<slug>` without `..`".into(),
            );
        }
        let canonical = format!("repo://{}#{slug}", segs.join("/"));
        holmes_kernel::validate_root_cause_key(&canonical, Some(granularity), None)
            .map_err(|e| e.to_string())?;
        return Ok(canonical);
    }
    let (prefix, rest) = if let Some(r) = trimmed.strip_prefix("origin://") {
        ("origin://", r)
    } else if let Some(r) = trimmed.strip_prefix("ns://") {
        ("ns://", r)
    } else if let Some(r) = trimmed.strip_prefix("asset://") {
        ("asset://", r)
    } else {
        return Err(
            "root_cause_key must start with `origin://`, `ns://`, `asset://`, or `repo://` followed by `<target>#<slug>`"
                .into(),
        );
    };
    let Some((raw_url_part, raw_slug)) = rest.split_once('#') else {
        return Err("root_cause_key must end with `#<slug>`".into());
    };
    let slug: String = raw_slug
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(96)
        .collect();
    if slug.is_empty() {
        return Err("root_cause_key `#<slug>` cannot be empty".into());
    }

    let url_candidate = if raw_url_part.starts_with("http://")
        || raw_url_part.starts_with("https://")
        || raw_url_part.to_ascii_lowercase().starts_with("http://")
        || raw_url_part.to_ascii_lowercase().starts_with("https://")
    {
        raw_url_part.to_string()
    } else if let Some(exp_orig) = single_origin {
        let exp_parsed =
            reqwest::Url::parse(exp_orig).map_err(|e| format!("invalid origin: {e}"))?;
        format!("{}://{}", exp_parsed.scheme(), raw_url_part)
    } else {
        raw_url_part.to_string()
    };

    let parsed = reqwest::Url::parse(&url_candidate)
        .map_err(|_| "root_cause_key must contain a valid http(s) origin before `#`".to_string())?;
    let Some(norm_orig) = holmes_kernel::normalize_web_origin_url(&url_candidate) else {
        return Err("root_cause_key origin failed canonical Web Origin normalization".into());
    };
    let canonical_url_part = if prefix == "origin://" {
        norm_orig
    } else {
        let raw_path = parsed.path().trim_end_matches('/');
        let clean_path = endpoint_path_template(raw_path);
        if clean_path.is_empty() || clean_path == "/" {
            return Err(format!(
                "`{prefix}` root_cause_key requires a non-empty `/path_prefix` before `#`"
            ));
        }
        format!("{norm_orig}{clean_path}")
    };

    let candidate_key = format!("{prefix}{canonical_url_part}#{slug}");
    holmes_kernel::validate_root_cause_key(&candidate_key, Some(granularity), single_origin)
        .map_err(|e| e.to_string())?;
    Ok(candidate_key)
}

pub(super) fn extract_finding_surface_signature(
    f: &Finding,
) -> Option<(String, String, String, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(f)?;
    let (spec_method, spec_url) = primary_url_and_method_from_spec(&f.target, &f.verification);
    let (method_raw, raw_url) = match (spec_method, spec_url.as_deref()) {
        (Some(m), u) => (m, u),
        (None, Some(u)) => ("GET", Some(u)),
        (None, None) => (
            "GET",
            (f.target.starts_with("http://") || f.target.starts_with("https://"))
                .then_some(f.target.as_str()),
        ),
    };
    let method = {
        let m = method_raw.trim().to_ascii_uppercase();
        if m.is_empty() { "GET".to_string() } else { m }
    };
    for candidate_url in [
        raw_url,
        (f.target.starts_with("http://") || f.target.starts_with("https://"))
            .then_some(f.target.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(parsed) = reqwest::Url::parse(candidate_url) {
            let trimmed_path = parsed.path().trim_end_matches('/');
            if !trimmed_path.is_empty() {
                let exact = trimmed_path.to_string();
                let tpl = endpoint_path_template(&exact);
                return Some((origin, method, exact, tpl));
            } else if holmes_kernel::url_has_explicit_non_empty_path(candidate_url).is_some() {
                return Some((origin, method, "/".to_string(), "/".to_string()));
            }
        }
    }
    None
}

fn is_single_purpose_config_or_secret_file(rel_path: &str) -> bool {
    let lc = rel_path.trim().to_ascii_lowercase();
    let file_name = lc.rsplit('/').next().unwrap_or(&lc);
    file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".p12")
        || matches!(
            file_name,
            "composer.lock" | "package.json" | "yarn.lock" | "package-lock.json"
        )
}

fn findings_share_cwe_or_compatible_class(a: &Finding, b: &Finding) -> bool {
    if holmes_kernel::finding_classes_compatible_for_consolidation(a.class, b.class) {
        return true;
    }
    if let (Some(ca), Some(cb)) = (a.cwe.as_deref(), b.cwe.as_deref()) {
        let ca_n = ca.trim().to_ascii_uppercase();
        let cb_n = cb.trim().to_ascii_uppercase();
        if !ca_n.is_empty() && ca_n == cb_n {
            return true;
        }
        // Hardcoded credentials / crypto key CWEs frequently drift between CWE-798, CWE-321,
        // CWE-323, CWE-329, and CWE-327 across concurrent workers auditing the same file.
        let is_hardcoded_crypto_cwe = |c: &str| {
            matches!(
                c,
                "CWE-798" | "CWE-321" | "CWE-323" | "CWE-327" | "CWE-329" | "CWE-330" | "CWE-259"
            )
        };
        if is_hardcoded_crypto_cwe(&ca_n) && is_hardcoded_crypto_cwe(&cb_n) {
            return true;
        }
    }
    false
}

/// Detect white-box source-code collisions for `propose_finding`:
/// - Same repository + same normalized file path with overlapping/nearby lines (`±8`), or same
///   single-purpose config/secret file (`.env`, `*.pem`, `*.key`, dependency lockfile);
/// - Sibling repositories containing an identical non-generic copied relative file path (e.g.
///   copied service/helper files shared across microservices) with overlapping lines or compatible
///   class/CWE.
pub(super) fn findings_collide_on_code_surface(
    existing: &Finding,
    candidate: &Finding,
) -> Option<&'static str> {
    let (repo_a, path_a, range_a) = holmes_kernel::extract_finding_code_location(existing)?;
    let (repo_b, path_b, range_b) = holmes_kernel::extract_finding_code_location(candidate)?;
    if !path_a.eq_ignore_ascii_case(&path_b) {
        return None;
    }
    let lines_overlap_or_near = match (range_a, range_b) {
        (Some((sa, ea)), Some((sb, eb))) => {
            sa <= eb.saturating_add(8) && sb <= ea.saturating_add(8)
        }
        _ => true,
    };
    if repo_a == repo_b {
        if lines_overlap_or_near {
            return Some("same_repo_same_file_overlap");
        }
        if is_single_purpose_config_or_secret_file(&path_a)
            && findings_share_cwe_or_compatible_class(existing, candidate)
        {
            return Some("same_repo_same_config_file");
        }
        return None;
    }
    if !holmes_kernel::is_generic_framework_code_path(&path_a)
        && (lines_overlap_or_near || findings_share_cwe_or_compatible_class(existing, candidate))
    {
        return Some("cross_repo_copied_file");
    }
    None
}

/// Strict same-repo exact-slice overlap detector used to silently deduplicate byte-equivalent
/// white-box re-submissions without blocking distinct bugs in the same file.
pub(super) fn is_exact_same_repo_code_slice_clone(existing: &Finding, candidate: &Finding) -> bool {
    let (Some((repo_a, path_a, range_a)), Some((repo_b, path_b, range_b))) = (
        holmes_kernel::extract_finding_code_location(existing),
        holmes_kernel::extract_finding_code_location(candidate),
    ) else {
        return false;
    };
    if repo_a != repo_b || !path_a.eq_ignore_ascii_case(&path_b) {
        return false;
    }
    if !findings_share_cwe_or_compatible_class(existing, candidate) {
        return false;
    }
    match (range_a, range_b) {
        (Some((sa, ea)), Some((sb, eb))) => sa == sb && ea == eb,
        (None, None) => is_single_purpose_config_or_secret_file(&path_a),
        _ => false,
    }
}

/// Deterministic semantic CORS equivalence key (`v4.2.3` `P1.7` / `R4`):
/// Computes `Some("origin://<norm_origin>#cwe-942-cors-reflection")` dynamically for BOTH existing
/// ledger findings and newly proposed findings whenever `f` targets a single concrete Web Origin and
/// exhibits `CWE-942`, pure CORS header-reflection verification, or an `origin://<orig>#cors*` key,
/// completely independent of custom `#slug` wording or `root_cause_key == None` on older entries.
pub(crate) fn canonical_origin_cors_equivalence_key(f: &Finding) -> Option<String> {
    let norm_orig = holmes_kernel::extract_single_finding_origin(f)?;
    let cond_cwe = f
        .cwe
        .as_deref()
        .is_some_and(|c| c.trim().eq_ignore_ascii_case("CWE-942"));
    let cond_spec = match &f.verification {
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
    };
    let cors_prefix = format!("origin://{norm_orig}#cors").to_ascii_lowercase();
    let cwe_prefix = format!("origin://{norm_orig}#cwe-942").to_ascii_lowercase();
    let cond_rck = f.root_cause_key.as_deref().is_some_and(|k| {
        let k_lc = k.trim().to_ascii_lowercase();
        k_lc.starts_with(&cors_prefix) || k_lc.starts_with(&cwe_prefix)
    });
    if cond_cwe || cond_spec || cond_rck {
        Some(format!("origin://{norm_orig}#cwe-942-cors-reflection"))
    } else {
        None
    }
}

fn header_value_has_forged_jwt(val: &str, empty_vault: &BTreeSet<String>) -> bool {
    inspect_credential_header_crypto_facts(val, empty_vault)
        .is_some_and(|facts| facts.alg_none_unsigned || facts.empty_secret_hs256_forged)
}

/// Wire-grounded cryptographic token forgery check (`alg:none` or empty-key `HS256` JWT) over
/// `VerificationSpec` headers and cited `application/vnd.holmes.http+json` artifacts (zero prose keywords).
pub(super) fn finding_has_wire_crypto_token_forgery(
    store: &CaseStore,
    state: &CaseState,
    f: &Finding,
) -> bool {
    let empty_vault = BTreeSet::new();
    let spec_forged = match &f.verification {
        VerificationSpec::HttpReplay { headers, .. } => headers
            .values()
            .any(|v| header_value_has_forged_jwt(v, &empty_vault)),
        VerificationSpec::HttpSequence { steps } => steps.iter().any(|s| {
            s.headers
                .values()
                .any(|v| header_value_has_forged_jwt(v, &empty_vault))
        }),
        _ => false,
    };
    if spec_forged {
        return true;
    }
    for h in &f.artifact_hashes {
        let is_http_art = state
            .artifacts
            .get(h)
            .is_some_and(|m| m.media_type == "application/vnd.holmes.http+json");
        if !is_http_art {
            continue;
        }
        let Ok(bytes) = store.read_artifact(h) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if let Some(headers_obj) = val
            .get("request")
            .and_then(|r| r.get("headers"))
            .and_then(Value::as_object)
            && headers_obj.values().any(|hv| {
                hv.as_str()
                    .is_some_and(|s| header_value_has_forged_jwt(s, &empty_vault))
            })
        {
            return true;
        }
    }
    false
}

pub(super) fn finding_primary_rank(f: &Finding) -> (u8, u8, u8, usize, usize) {
    let status_rank = match f.status {
        FindingStatus::Signed => 3,
        FindingStatus::Verified => 2,
        FindingStatus::Candidate => 1,
        FindingStatus::Rejected => 0,
    };
    let ver_rank = match f.verifications.last().map(|r| r.outcome) {
        Some(holmes_kernel::VerificationOutcome::Verified) => 3,
        Some(holmes_kernel::VerificationOutcome::NeedsRepair) => 2,
        Some(holmes_kernel::VerificationOutcome::Falsified) => 0,
        _ => 1,
    };
    let sev_rank = match f.severity_candidate {
        SeverityCandidate::Critical => 5,
        SeverityCandidate::High => 4,
        SeverityCandidate::Medium => 3,
        SeverityCandidate::Low => 2,
        SeverityCandidate::Info => 1,
    };
    (
        status_rank,
        ver_rank,
        sev_rank,
        f.artifact_hashes.len(),
        f.summary.len(),
    )
}

pub(super) fn is_byte_exact_replay_clone(prim: &Finding, cand: &Finding) -> bool {
    prim.class == cand.class
        && prim.root_cause_key == cand.root_cause_key
        && instance_location_for_finding(prim) == instance_location_for_finding(cand)
        && prim.verification.canonical_hash() == cand.verification.canonical_hash()
}

/// Phase-1 deterministic pre-deduplication (`< 20ms`, 0 LLM tokens): merges ONLY byte-exact
/// replay clones (`cand.status == Candidate` into `prim.status != Signed`) via snapshot-aware CAS,
/// ensuring distinct endpoints, parameters, and free `root_cause_key`s are never silently swallowed
/// before Layer-2 `Curator` inspection.
pub(crate) fn auto_merge_duplicate_findings_in_ledger(broker: &RuntimeBroker) -> usize {
    let Ok(state0) = broker.store().read_arc() else {
        return 0;
    };
    let mut active: Vec<Finding> = state0
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .cloned()
        .collect();
    if active.len() < 2 {
        return 0;
    }
    active.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut primaries: Vec<Finding> = Vec::with_capacity(active.len());
    let mut merged = 0usize;

    for cand in active {
        if cand.status != FindingStatus::Candidate || cand.appends_to.is_some() {
            primaries.push(cand);
            continue;
        }
        if let Some(prim) = primaries.iter().find(|p| {
            p.status != FindingStatus::Signed
                && p.appends_to.is_none()
                && is_byte_exact_replay_clone(p, &cand)
        }) {
            let expected_rev = broker
                .store()
                .read_arc()
                .map(|s| s.revision)
                .unwrap_or(state0.revision);
            let patch = FindingCurationPatch {
                finding_id: cand.id.clone(),
                merged_into: Some(prim.id.clone()),
                archive_reason: Some(format!(
                    "Curator 规则预去重：字节级重放完全一致的重复克隆已自动归并至主漏洞 `{}`（证据已无损保留）",
                    prim.id
                )),
                ..FindingCurationPatch::default()
            };
            if let Ok(new_st) = broker.store().curate_finding_cas(
                expected_rev,
                ActorRole::Curator,
                "curator-1",
                patch,
            ) {
                let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: new_st.case_id.clone(),
                    revision: new_st.revision,
                });
                merged += 1;
                continue;
            }
        }
        primaries.push(cand);
    }
    merged
}
