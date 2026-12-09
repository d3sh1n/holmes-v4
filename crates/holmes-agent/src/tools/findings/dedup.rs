use crate::tools::clip_utf8_bytes;
use holmes_kernel::{
    ActorRole, Finding, FindingClass, FindingCurationPatch, FindingStatus, SeverityCandidate,
    VerificationSpec, endpoint_path_template,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use std::collections::BTreeSet;

pub(super) fn instance_location_for_finding(f: &Finding) -> String {
    let seq_sanitized = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps
            .get(1)
            .or_else(|| steps.first())
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url)),
        _ => None,
    };
    let ver_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::HttpSequence { .. } => seq_sanitized.as_deref(),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    };
    if let Some(u) = ver_url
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
    let (prefix, rest) = if let Some(r) = trimmed.strip_prefix("origin://") {
        ("origin://", r)
    } else if let Some(r) = trimmed.strip_prefix("ns://") {
        ("ns://", r)
    } else if let Some(r) = trimmed.strip_prefix("asset://") {
        ("asset://", r)
    } else {
        return Err(
            "root_cause_key must start with `origin://`, `ns://`, or `asset://` followed by `<normalized_origin>[/path_prefix]#<slug>`"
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

    // Canonicalize the URL/origin portion (supporting explicit `http(s)://...` or expanding bare
    // matching `host[:port][/path]` against `single_origin`).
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
        // `#94` Item 6: automatically strip any `/sub/path` on `origin://` keys down to canonical `origin://https://host#slug`.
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

pub(super) fn find_matching_root_cause_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    if cand.granularity == holmes_kernel::FindingGranularity::EndpointLogic
        || cand.root_cause_key.is_none()
    {
        return None;
    }
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| {
            if ex.status == FindingStatus::Signed {
                ex.instances.len() < holmes_kernel::MAX_FINDING_INSTANCES
                    && holmes_kernel::matches_same_root_cause_in_state(Some(state), ex, cand)
            } else {
                holmes_kernel::can_auto_append_to_primary_in_state(Some(state), ex, cand)
                    && ex.instances.len() < holmes_kernel::MAX_FINDING_INSTANCES
            }
        })
        .collect();
    matches.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

pub(super) fn extract_finding_surface_signature(
    f: &Finding,
) -> Option<(String, String, String, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(f)?;
    let seq_step = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps.get(1).or_else(|| steps.first()),
        _ => None,
    };
    let seq_sanitized = seq_step.map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url));
    let (method_raw, raw_url) = match &f.verification {
        VerificationSpec::HttpReplay { method, url, .. } => (method.as_str(), Some(url.as_str())),
        VerificationSpec::HttpSequence { .. } => (
            seq_step.map(|s| s.method.as_str()).unwrap_or("GET"),
            seq_sanitized.as_deref(),
        ),
        VerificationSpec::BrowserCheck { start_url, .. } => ("GET", Some(start_url.as_str())),
        _ => (
            "GET",
            (f.target.starts_with("http://") || f.target.starts_with("https://"))
                .then_some(f.target.as_str()),
        ),
    };
    let method = {
        let m = method_raw.trim().to_ascii_uppercase();
        if m.is_empty() { "GET".to_string() } else { m }
    };
    if let Some(u) = raw_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        let trimmed_path = parsed.path().trim_end_matches('/');
        if !trimmed_path.is_empty() {
            let exact = trimmed_path.to_string();
            let tpl = endpoint_path_template(&exact);
            return Some((origin, method, exact, tpl));
        } else if parsed.query().is_some() {
            return Some((origin, method, "/".to_string(), "/".to_string()));
        }
    }
    if let Some(route) =
        extract_route_from_text(&f.title).or_else(|| extract_route_from_text(&f.summary))
    {
        let tpl = endpoint_path_template(&route);
        return Some((origin, method, route, tpl));
    }
    None
}

fn is_crypto_token_forgery_finding(f: &Finding) -> bool {
    let hay = format!("{} {} {}", f.id, f.title, f.summary).to_ascii_lowercase();
    const FORGERY_MARKERS: &[&str] = &[
        "empty-secret",
        "empty secret",
        "empty hs256",
        "weak-secret",
        "weak secret",
        "alg:none",
        "alg\":\"none",
        "token forgery",
        "forged token",
        "forged jwt",
        "signature forgery",
        "signature bypass",
        "unsigned jwt",
        "空密钥",
        "空字符串",
        "签名伪造",
        "伪造令牌",
        "离线伪造",
    ];
    FORGERY_MARKERS.iter().any(|kw| hay.contains(kw))
}

pub(super) fn matches_surface_consolidation(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
) -> bool {
    if primary.status == FindingStatus::Rejected
        || primary.appends_to.is_some()
        || primary.instances.len() >= holmes_kernel::MAX_FINDING_INSTANCES
    {
        return false;
    }
    if is_crypto_token_forgery_finding(primary) != is_crypto_token_forgery_finding(cand) {
        return false;
    }
    let Some((orig_p, meth_p, exact_p, tpl_p)) = extract_finding_surface_signature(primary) else {
        return false;
    };
    let Some((orig_c, meth_c, exact_c, tpl_c)) = extract_finding_surface_signature(cand) else {
        return false;
    };
    if meth_p != meth_c || tpl_p != tpl_c || tpl_p.is_empty() {
        return false;
    }
    if orig_p == orig_c {
        if exact_p == exact_c {
            return shares_vuln_concept(primary, cand);
        }
        // Parameterized path IDs sharing the same template (e.g. `/api/v1/items/101` vs `/api/v1/items/202`):
        return (primary.class == cand.class
            && !matches!(primary.class, FindingClass::Custom | FindingClass::WebApi))
            || shares_concept_keyword_group(primary, cand);
    }
    // Cross-host-alias consolidation within the same app family (e.g. `https://app-a.corp.test/login`
    // and `https://app-b.corp.test/login`, or `/api/v1/version` across host aliases, #98):
    if tpl_p != "/"
        && holmes_kernel::hosts_belong_to_same_app_family(Some(state), &orig_p, &orig_c)
        && holmes_kernel::finding_classes_compatible_for_consolidation(primary.class, cand.class)
    {
        return (primary.class == cand.class && !matches!(primary.class, FindingClass::Custom))
            || shares_concept_keyword_group(primary, cand);
    }
    false
}

pub(super) fn find_matching_surface_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| ex.id != cand.id && matches_surface_consolidation(state, ex, cand))
        .collect();
    matches.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

pub(super) fn extract_route_from_text(text: &str) -> Option<String> {
    for tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';' | '：' | ':'
            )
    }) {
        if let Some(u) = tok
            .strip_prefix("https://")
            .or_else(|| tok.strip_prefix("http://"))
            && let Some((_, rest)) = u.split_once('/')
        {
            let p = format!("/{}", rest.split('?').next().unwrap_or(rest))
                .trim_end_matches('/')
                .to_string();
            if p.len() > 1 {
                return Some(p);
            }
        }
        if (tok.starts_with("/api/")
            || tok.starts_with("/sso/")
            || tok.starts_with("/k/")
            || tok.starts_with("/ajax/")
            || tok.starts_with("/custom/")
            || tok.starts_with("/v1/")
            || tok.starts_with("/v2/"))
            && !tok.contains('*')
        {
            let p = tok
                .split('?')
                .next()
                .unwrap_or(tok)
                .trim_end_matches('/')
                .to_string();
            if p.len() > 1 {
                return Some(p);
            }
        }
    }
    None
}

pub(super) fn extract_specific_finding_endpoint(f: &Finding) -> Option<(String, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(f)?;
    let seq_sanitized = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps
            .get(1)
            .or_else(|| steps.first())
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url)),
        _ => None,
    };
    let raw_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::HttpSequence { .. } => seq_sanitized.as_deref(),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    }
    .or_else(|| {
        (f.target.starts_with("http://") || f.target.starts_with("https://"))
            .then_some(f.target.as_str())
    });
    if let Some(u) = raw_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        let path = parsed.path().trim_end_matches('/').to_string();
        if !path.is_empty() {
            return Some((origin, path));
        }
    }
    if let Some(route) =
        extract_route_from_text(&f.title).or_else(|| extract_route_from_text(&f.summary))
    {
        return Some((origin, route));
    }
    None
}

pub(super) fn shares_concept_keyword_group(a: &Finding, b: &Finding) -> bool {
    let hay_a = format!("{} {}", a.id, a.title).to_ascii_lowercase();
    let hay_b = format!("{} {}", b.id, b.title).to_ascii_lowercase();
    const CONCEPTS: &[&[&str]] = &[
        &["captcha", "验证码"],
        &["phone", "手机号", "sms", "短信"],
        &["tenant", "租户"],
        &["redirect", "重定向"],
        &["aes", "key", "硬编码", "密钥", "httpencrypt"],
        &[
            "alg:none",
            "hmac",
            "empty-secret",
            "empty secret",
            "weak-secret",
            "weak secret",
            "token forgery",
            "forged jwt",
            "空密钥",
            "空字符串",
            "签名伪造",
        ],
        &["cors", "跨域"],
        &["idor", "越权", "bola", "unauthorized", "未授权"],
        &["xss", "跨站脚本"],
        &["sqli", "sql", "注入"],
        &["ssrf", "服务端请求伪造"],
        &["sourcemap", ".js.map", "源码映射"],
        &["swagger", "openapi", "actuator", "graphql"],
        &[
            "postgres",
            "postgresql",
            "prisma",
            "typeorm",
            "stack trace",
            "堆栈",
        ],
        &["confluence", "192.168.", "internal", "内网"],
    ];
    CONCEPTS.iter().any(|group| {
        group.iter().any(|kw| hay_a.contains(kw)) && group.iter().any(|kw| hay_b.contains(kw))
    })
}

pub(super) fn shares_high_specificity_origin_mechanism(a: &Finding, b: &Finding) -> bool {
    let hay_a = format!("{} {} {}", a.id, a.title, a.summary).to_ascii_lowercase();
    let hay_b = format!("{} {} {}", b.id, b.title, b.summary).to_ascii_lowercase();
    const MECHANISMS: &[&[&str]] = &[
        &[
            "alg:none",
            "alg\":\"none",
            "empty-secret",
            "empty secret",
            "weak-secret",
            "weak secret",
            "jwt_secret",
            "forged jwt",
            "forged token",
            "token forgery",
            "signature bypass",
            "unsigned jwt",
            "空密钥",
            "空字符串",
            "签名伪造",
            "伪造令牌",
        ],
        &["cors", "access-control-allow-origin", "跨域"],
        &["sourcemap", "source map", ".js.map", "源码映射"],
        &[
            "postgreserror",
            "postgresql",
            "prismaclient",
            "异常过滤器",
            "驱动报错",
            "driver error",
        ],
    ];
    MECHANISMS.iter().any(|group| {
        group.iter().any(|kw| hay_a.contains(kw)) && group.iter().any(|kw| hay_b.contains(kw))
    })
}

pub(super) fn is_forged_or_bypass_primitive(
    state: &holmes_kernel::CaseState,
    prim_id: &str,
) -> bool {
    let lc = prim_id.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "prim-auth-user_a"
            | "prim-auth-user_b"
            | "prim-auth-user_c"
            | "prim-auth-admin"
            | "prim-auth-owner"
    ) {
        return false;
    }
    if lc.contains("forge")
        || lc.contains("bypass")
        || lc.contains("empty-secret")
        || lc.contains("weak-secret")
        || lc.contains("weaksecret")
        || lc.contains("unsigned")
        || lc.contains("alg-none")
    {
        return true;
    }
    state.primitives.get(prim_id).is_some_and(|p| {
        let s = format!("{} {}", p.kind, p.summary).to_ascii_lowercase();
        s.contains("forge")
            || s.contains("empty-secret")
            || s.contains("empty secret")
            || s.contains("unsigned")
            || s.contains("伪造")
            || s.contains("空密钥")
    })
}

pub(super) fn finding_uses_forged_credential_or_jws(
    state: &holmes_kernel::CaseState,
    cand: &Finding,
) -> bool {
    let spec_uses_forged = match &cand.verification {
        VerificationSpec::HttpReplay {
            url, headers, body, ..
        } => {
            url.contains("eyJ")
                || headers
                    .values()
                    .any(|v| v.contains("eyJ") || v.to_ascii_lowercase().contains("forge"))
                || body.as_deref().is_some_and(|b| b.contains("eyJ"))
        }
        VerificationSpec::HttpSequence { steps } => steps.iter().any(|s| {
            s.auth_profile
                .as_deref()
                .is_some_and(|r| r.to_ascii_lowercase().contains("forge"))
                || s.url.contains("eyJ")
                || s.headers
                    .values()
                    .any(|v| v.contains("eyJ") || v.to_ascii_lowercase().contains("forge"))
                || s.body.as_deref().is_some_and(|b| b.contains("eyJ"))
        }),
        _ => false,
    };
    if spec_uses_forged {
        return true;
    }
    cand.artifact_hashes.iter().any(|h| {
        state.resolve_observation_by_artifact(h).is_some_and(|obs| {
            obs.role.to_ascii_lowercase().contains("forge") || obs.path.contains("eyJ")
        })
    })
}

/// Layer 3 (#108): Cross-granularity & forged-primitive-lineage absorption onto an existing
/// same-origin primary when a downstream Worker proposes a default `EndpointLogic` (`root_cause_key == None`)
/// finding that merely demonstrates another blast-radius symptom of the same single-fix root cause.
///
/// Enforces 4 strict recall-safety invariants:
/// 1. Same Web Origin / same-app-family host alias (plus namespace prefix match for `NamespacePolicy`).
/// 2. Exact `FindingClass` equality (`Injection`, `Ssrf`, `BrokenAccessControl` are NEVER absorbed into `AuthenticationBypass`).
/// 3. High-specificity origin mechanism match OR direct forged-credential / auth-bypass `Primitive` lineage.
/// 4. Escape hatch: bypassed whenever the caller provides a distinct `root_cause_key` or `distinct_root_cause_rationale`.
pub(super) fn matches_origin_wide_mechanism_consolidation(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
    active_intent_id: Option<&str>,
    distinct_root_cause_rationale: Option<&str>,
) -> bool {
    if distinct_root_cause_rationale.is_some_and(|r| !r.trim().is_empty()) {
        return false;
    }
    if primary.id == cand.id
        || primary.status == FindingStatus::Rejected
        || primary.appends_to.is_some()
        || primary.instances.len() >= holmes_kernel::MAX_FINDING_INSTANCES
    {
        return false;
    }
    if cand.granularity != holmes_kernel::FindingGranularity::EndpointLogic
        || cand.root_cause_key.is_some()
    {
        return false;
    }
    // Guard 2: Hard red line — never absorb across distinct vulnerability classes!
    if primary.class != cand.class {
        return false;
    }
    if is_crypto_token_forgery_finding(primary) != is_crypto_token_forgery_finding(cand) {
        return false;
    }
    // Guard 1: Same Web Origin / same-app-family host alias.
    let (Some(orig_p), Some(orig_c)) = (
        holmes_kernel::extract_single_finding_origin(primary),
        holmes_kernel::extract_single_finding_origin(cand),
    ) else {
        return false;
    };
    if !holmes_kernel::hosts_belong_to_same_app_family(Some(state), &orig_p, &orig_c) {
        return false;
    }
    if primary.granularity == holmes_kernel::FindingGranularity::NamespacePolicy
        && let Some(ref rck) = primary.root_cause_key
        && let Some(hash_idx) = rck.find('#')
        && let Some(ns_after_scheme) = rck[..hash_idx].strip_prefix("ns://")
        && let Some(slash_idx) = ns_after_scheme.find('/')
    {
        let ns_path = &ns_after_scheme[slash_idx..];
        if ns_path.len() > 1
            && let Some((_, cand_path)) = extract_specific_finding_endpoint(cand)
            && cand_path != ns_path
            && !cand_path.starts_with(&format!("{}/", ns_path.trim_end_matches('/')))
        {
            return false;
        }
    }

    let primary_is_broad = primary.granularity != holmes_kernel::FindingGranularity::EndpointLogic;
    // Guard 3(a): High-specificity origin-wide mechanism match against a broad-granularity primary.
    if primary_is_broad && shares_high_specificity_origin_mechanism(primary, cand) {
        return true;
    }

    // Guard 3(b): Forged-credential / auth-bypass primitive lineage (`AuthenticationBypass` only).
    if primary.class == FindingClass::AuthenticationBypass {
        let mut prim_forged_ids: BTreeSet<&str> = primary
            .primitive_ids
            .iter()
            .map(String::as_str)
            .filter(|pid| is_forged_or_bypass_primitive(state, pid))
            .collect();
        if primary_is_broad && prim_forged_ids.is_empty() {
            for (pid, p) in &state.primitives {
                if !p.invalidated
                    && is_forged_or_bypass_primitive(state, pid)
                    && holmes_kernel::normalize_web_origin_url(&p.target)
                        .is_some_and(|po| po.eq_ignore_ascii_case(&orig_p))
                    && p.artifact_hashes
                        .iter()
                        .any(|h| primary.artifact_hashes.contains(h))
                {
                    prim_forged_ids.insert(pid.as_str());
                }
            }
        }
        if !prim_forged_ids.is_empty() {
            let cand_cites_forged_prim = cand
                .primitive_ids
                .iter()
                .any(|pid| prim_forged_ids.contains(pid.as_str()));
            if cand_cites_forged_prim {
                return true;
            }
            let intent_cites_forged_prim = active_intent_id
                .and_then(|iid| state.intents.get(iid))
                .is_some_and(|it| {
                    it.source_primitive_ids
                        .iter()
                        .any(|pid| prim_forged_ids.contains(pid.as_str()))
                });
            if intent_cites_forged_prim
                && (finding_uses_forged_credential_or_jws(state, cand)
                    || shares_high_specificity_origin_mechanism(primary, cand))
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn find_matching_origin_wide_mechanism_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
    active_intent_id: Option<&str>,
    distinct_root_cause_rationale: Option<&str>,
) -> Option<&'a Finding> {
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| {
            matches_origin_wide_mechanism_consolidation(
                state,
                ex,
                cand,
                active_intent_id,
                distinct_root_cause_rationale,
            )
        })
        .collect();
    matches.sort_by(|a, b| {
        let broad_a = u8::from(a.granularity != holmes_kernel::FindingGranularity::EndpointLogic);
        let broad_b = u8::from(b.granularity != holmes_kernel::FindingGranularity::EndpointLogic);
        broad_b
            .cmp(&broad_a)
            .then_with(|| finding_primary_rank(b).cmp(&finding_primary_rank(a)))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

pub(super) fn shares_vuln_concept(a: &Finding, b: &Finding) -> bool {
    if a.class == b.class {
        return true;
    }
    shares_concept_keyword_group(a, b)
}

pub(super) fn find_equivalent_existing_finding<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    if let Some(exact) = state.findings.get(&cand.id) {
        return Some(exact);
    }
    let cand_ep = extract_specific_finding_endpoint(cand);
    state.findings.values().find(|ex| {
        if ex.status == FindingStatus::Rejected {
            return false;
        }
        if is_crypto_token_forgery_finding(ex) != is_crypto_token_forgery_finding(cand) {
            return false;
        }
        if ex.root_cause_key.is_some()
            && cand.root_cause_key.is_some()
            && ex.root_cause_key != cand.root_cause_key
        {
            return false;
        }
        if let Some(ref ep) = cand_ep
            && extract_specific_finding_endpoint(ex).as_ref() == Some(ep)
            && shares_vuln_concept(ex, cand)
        {
            return true;
        }
        false
    })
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

pub(super) fn is_deterministic_duplicate_finding_in_state(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
) -> bool {
    if is_crypto_token_forgery_finding(primary) != is_crypto_token_forgery_finding(cand) {
        return false;
    }
    if holmes_kernel::matches_same_root_cause_in_state(Some(state), primary, cand) {
        return true;
    }
    if primary.root_cause_key.is_some()
        && cand.root_cause_key.is_some()
        && primary.root_cause_key != cand.root_cause_key
    {
        return false;
    }
    if matches_surface_consolidation(state, primary, cand) {
        return true;
    }
    if matches_origin_wide_mechanism_consolidation(state, primary, cand, None, None) {
        return true;
    }
    if primary.root_cause_key.is_some() != cand.root_cause_key.is_some() {
        return false;
    }
    let Some(ep_a) = extract_specific_finding_endpoint(primary) else {
        return false;
    };
    let Some(ep_b) = extract_specific_finding_endpoint(cand) else {
        return false;
    };
    if ep_a != ep_b {
        return false;
    }
    if shares_concept_keyword_group(primary, cand) {
        return true;
    }
    primary.class == cand.class
        && !matches!(
            primary.class,
            FindingClass::WebApi
                | FindingClass::Custom
                | FindingClass::BusinessLogicFlaw
                | FindingClass::SensitiveDataExposure
        )
}

/// Phase-1 deterministic pre-deduplication (`< 20ms`, 0 LLM tokens): consolidates obvious
/// same-root-cause / same-endpoint duplicate findings onto `Candidate` or `Verified` primaries
/// via snapshot-aware CAS, while preserving `Signed` immutability (`appends_to` instead of merge).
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
        if cand.status == FindingStatus::Signed || cand.appends_to.is_some() {
            primaries.push(cand);
            continue;
        }
        if let Some(prim) = primaries
            .iter()
            .find(|p| is_deterministic_duplicate_finding_in_state(&state0, p, &cand))
        {
            if matches!(cand.status, FindingStatus::Verified | FindingStatus::Signed)
                && prim.status == FindingStatus::Candidate
            {
                primaries.push(cand);
                continue;
            }
            let expected_rev = broker
                .store()
                .read_arc()
                .map(|s| s.revision)
                .unwrap_or(state0.revision);
            if prim.status == FindingStatus::Signed {
                // Never mutate an Operator-Signed primary: link via `appends_to` for Operator review.
                let patch = FindingCurationPatch {
                    finding_id: cand.id.clone(),
                    appends_to: Some(prim.id.clone()),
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
                }
                primaries.push(cand);
                continue;
            }
            let patch = FindingCurationPatch {
                finding_id: cand.id.clone(),
                merged_into: Some(prim.id.clone()),
                archive_reason: Some(format!(
                    "Curator 规则预去重：同源/同根因重复项已自动归并至主漏洞 `{}`（子实例与证据已无损保留）",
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

pub(super) fn is_negative_non_vulnerability_finding(id: &str, title: &str) -> bool {
    let id_lc = id.to_ascii_lowercase();
    let title_lc = title.to_ascii_lowercase();
    id_lc.ends_with("-negative")
        || id_lc.contains("bounded-negative")
        || title_lc.contains("无 ato")
        || title_lc.contains("（无 ato）")
        || title_lc.contains("(no ato)")
        || title_lc.contains("确实被强校验")
        || title_lc.contains("not vulnerable")
        || title_lc.contains("不存在漏洞")
}
