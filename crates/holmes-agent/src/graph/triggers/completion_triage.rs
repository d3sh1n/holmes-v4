use super::verify_curate::evaluate_e3_pending_verification;
use super::{
    CompletionGateDecision, MAX_AUTO_DEEP_STRIKES_PER_CASE, TopologyInflight, TriageSynthesisPlan,
};
use crate::graph::cursors::GraphCursors;
use holmes_kernel::{
    CaseOperationalState, CaseState, FindingStatus, Intent, IntentKind, IntentStatus,
};
use std::collections::{BTreeMap, BTreeSet};

fn is_valid_64_hex_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn stable_hex_hash(input: &str, hex_len: usize) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for &b in input.as_bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 = h2
            .wrapping_add(u64::from(b))
            .wrapping_mul(0x9e3779b97f4a7c15);
        h2 ^= h2 >> 30;
    }
    let full = format!("{h1:016x}{h2:016x}");
    full[..hex_len.min(full.len())].to_string()
}

fn extract_lead_origin_and_module(surface_key: &str) -> (Option<String>, String) {
    let origin = holmes_kernel::extract_target_web_origins(surface_key)
        .into_iter()
        .next()
        .or_else(|| extract_first_audit_origin(surface_key));
    let mut module_prefix = String::new();
    if let Some(ref orig) = origin {
        for tok in surface_key.split_whitespace() {
            if let Some(rest) = tok.strip_prefix(orig.as_str()) {
                let path = rest.split(['?', '#', '[']).next().unwrap_or(rest).trim();
                let segs: Vec<&str> = path
                    .split('/')
                    .filter(|s| {
                        !s.is_empty()
                            && !s.starts_with('{')
                            && !s.starts_with(':')
                            && !s.bytes().all(|b| b.is_ascii_digit())
                    })
                    .collect();
                module_prefix = match segs.as_slice() {
                    [a, b, c, ..]
                        if a.eq_ignore_ascii_case("api")
                            && (b.starts_with('v')
                                && b[1..].bytes().all(|ch| ch.is_ascii_digit())) =>
                    {
                        format!("/{a}/{b}/{c}")
                    }
                    [a, b, ..] if a.eq_ignore_ascii_case("api") => format!("/{a}/{b}"),
                    [a, ..] => format!("/{a}"),
                    [] => String::new(),
                };
                break;
            }
        }
    }
    (origin, module_prefix)
}

fn extract_concrete_target_from_surface_key(
    state: &CaseState,
    surface_key: &str,
) -> Option<String> {
    for tok in surface_key.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ',' | ';'));
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            return Some(cleaned.to_string());
        }
    }
    extract_first_audit_origin(surface_key)
        .or_else(|| state.focus_targets.first().cloned())
        .or_else(|| state.targets.keys().next().cloned())
}

pub(crate) fn sanitize_intent_risk_area(raw: Option<&str>, fallback: &str) -> String {
    let valid_slug = |s: &str| -> bool {
        !s.is_empty()
            && s.len() <= 96
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
    };
    if let Some(r) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(norm) = holmes_kernel::normalize_risk_area(r) {
            return norm.to_string();
        }
        if valid_slug(r) {
            return r.to_string();
        }
        let lc = r.to_ascii_lowercase();
        for (needles, canonical) in [
            (&["idor", "bola", "bac", "access_control"][..], "idor_bac"),
            (&["authn", "auth", "session", "login", "jwt", "token"][..], "authn_session"),
            (&["sqli", "sql"][..], "sqli"),
            (&["xss"][..], "xss"),
            (&["ssrf"][..], "ssrf"),
            (&["cmdi", "rce", "command"][..], "cmdi"),
            (&["traversal", "lfi", "path"][..], "path_traversal"),
            (&["mass_assign", "privilege"][..], "mass_assignment"),
            (&["upload"][..], "file_upload"),
            (&["cors"][..], "cors_misconfig"),
            (&["oracle", "leak", "stack", "disclosure", "expose"][..], "info_leak"),
            (&["crypto", "cipher", "signature"][..], "crypto_protocol"),
            (&["logic", "race", "workflow"][..], "business_logic"),
        ] {
            if needles.iter().any(|n| lc.contains(n)) {
                return canonical.to_string();
            }
        }
        let mut slug = String::with_capacity(r.len().min(64));
        let mut prev_sep = true;
        for ch in r.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.') {
                slug.push(ch.to_ascii_lowercase());
                prev_sep = false;
            } else if !prev_sep {
                slug.push('_');
                prev_sep = true;
            }
            if slug.len() >= 64 {
                break;
            }
        }
        let trimmed = slug.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if valid_slug(trimmed) {
            return trimmed.to_string();
        }
    }
    if let Some(norm_fb) = holmes_kernel::normalize_risk_area(fallback) {
        return norm_fb.to_string();
    }
    let fb_trim = fallback.trim();
    if valid_slug(fb_trim) {
        return fb_trim.to_string();
    }
    "business_logic".to_string()
}

pub(crate) fn infer_lead_risk_area(lead: &holmes_kernel::AnomalyLead) -> &'static str {
    use holmes_kernel::AnomalyLeadKind;
    if let Some(ra) = lead
        .risk_area
        .as_deref()
        .and_then(holmes_kernel::normalize_risk_area)
    {
        return ra;
    }
    let rcp = lead.root_cause_prefix.to_ascii_lowercase();
    for canonical in [
        "idor_bac",
        "authn_session",
        "sqli",
        "xss",
        "ssrf",
        "cmdi",
        "path_traversal",
        "mass_assignment",
        "business_logic",
        "file_upload",
        "cors_misconfig",
        "info_leak",
        "crypto_protocol",
    ] {
        if rcp.contains(canonical) {
            return canonical;
        }
    }
    match lead.kind {
        AnomalyLeadKind::CrossRoleBusinessLeak => "idor_bac",
        AnomalyLeadKind::CapabilityUnlock => "authn_session",
        AnomalyLeadKind::CrossModuleDataflow => "ssrf",
        AnomalyLeadKind::Auth5xxVsAnon4xx => "business_logic",
        AnomalyLeadKind::StateTransitionAnomaly | AnomalyLeadKind::HypothesisDriven => {
            "business_logic"
        }
        AnomalyLeadKind::ErrorOracleFastVerify => {
            holmes_kernel::classify_error_oracle(&lead.summary, Some(&lead.surface_key)).risk_area
        }
    }
}

/// Deterministic 0-Token post-intent anomaly triage & anti-storm synthesis (`v4.1` Wave 4):
/// 1. Converts unfiled `footprint.error_oracles` into at most 1 lean `IntentKind::Verify` (`4`-turn)
///    intent per `(origin, matched_signature)`;
/// 2. Promotes unresolved `state.anomaly_leads` into `IntentKind::DeepStrike` (or `Verify`) while
///    enforcing Valve 1 (`SchemaRejected` `delta` gate), Valve 2 (`(response_skeleton_hash, root_cause_prefix)`
///    mechanism dedup), Valve 3 (`origin_degraded` / `module_degraded` `5xx` coalescing),
///    Valve 4 (`<= 16` total auto `DeepStrike`s per Case), and Valve 6 (Anti-CAPTCHA -> `BlockedEdge`).
pub fn plan_post_worker_anomaly_triage(
    state: &CaseState,
    footprint: Option<&holmes_runtime::SessionWireFootprint>,
) -> TriageSynthesisPlan {
    let mut plan = TriageSynthesisPlan::default();
    if state.is_pure_whitebox() {
        // `v4.6.4`: Black-box auto `DeepStrike` (`int-strike-*` / `int-cap-strike-*`) and
        // error-oracle fast-verify intents are disabled in pure white-box Cases to prevent
        // placeholder `https://<host>` URLs and cross-repository fallback attribution.
        return plan;
    }
    let mut planned_intent_ids: BTreeSet<String> = state.intents.keys().cloned().collect();

    let fallback_setup_chain: Vec<String> = footprint
        .map(|fp| {
            fp.setup_chain
                .iter()
                .filter(|s| !s.trim().is_empty())
                .take(16)
                .map(|s| clip_utf8_bytes(s, 120))
                .collect()
        })
        .unwrap_or_default();

    // 1. Error-Oracle 1-Step Fast Verify (`IntentKind::Verify`, `v4.5.1` `C3` & `R4` two-tier stratification).
    if let Some(fp) = footprint {
        for eo in &fp.error_oracles {
            let sig_lc = eo.matched_signature.trim().to_ascii_lowercase();
            if sig_lc.is_empty() {
                continue;
            }
            let origin = holmes_kernel::normalize_web_origin_url(&eo.url)
                .or_else(|| {
                    holmes_kernel::extract_target_web_origins(&eo.surface_key)
                        .into_iter()
                        .next()
                })
                .unwrap_or_else(|| eo.surface_key.trim().to_string());
            let oracle_cls =
                holmes_kernel::classify_error_oracle(&eo.matched_signature, Some(&eo.url));
            let is_passive_leak =
                oracle_cls.tier == holmes_kernel::ErrorOracleTier::PassiveVerboseLeak;
            let already_filed = state.findings.values().any(|f| {
                if f.status == FindingStatus::Rejected {
                    return false;
                }
                if f.artifact_hashes.contains(&eo.artifact_hash) {
                    return true;
                }
                let shares_origin = holmes_kernel::extract_finding_origins(f).contains(&origin)
                    || f.target.contains(&origin);
                if !shares_origin {
                    return false;
                }
                if f.title.to_ascii_lowercase().contains(&sig_lc)
                    || f.summary.to_ascii_lowercase().contains(&sig_lc)
                {
                    return true;
                }
                is_passive_leak
                    && matches!(
                        f.class,
                        holmes_kernel::FindingClass::SensitiveDataExposure
                            | holmes_kernel::FindingClass::CloudInfraMisconfig
                            | holmes_kernel::FindingClass::WebApi
                    )
                    && holmes_kernel::classify_error_oracle(
                        &format!("{} {}", f.title, f.summary),
                        None,
                    )
                    .family_key
                        == oracle_cls.family_key
            });
            if already_filed {
                continue;
            }
            let active_verify_exists = state.intents.values().any(|i| {
                i.kind == IntentKind::Verify
                    && matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                    && i.target.as_deref().is_some_and(|t| t.contains(&origin))
                    && (i.title.to_ascii_lowercase().contains(&sig_lc)
                        || i.description.to_ascii_lowercase().contains(&sig_lc)
                        || (is_passive_leak && i.description.contains(oracle_cls.family_key)))
            });
            if active_verify_exists {
                continue;
            }
            let hash_seed = if is_passive_leak {
                format!("oracle-passive:{origin}:{}", oracle_cls.family_key)
            } else {
                format!("oracle:{origin}:{sig_lc}")
            };
            let hash12 = stable_hex_hash(&hash_seed, 12);
            let verify_id = non_squatted_system1_id(state, format!("int-oracle-verify-{hash12}"));
            if state.intents.contains_key(&verify_id)
                || !planned_intent_ids.insert(verify_id.clone())
            {
                continue;
            }
            let mut ev_hashes = BTreeSet::new();
            if is_valid_64_hex_hash(&eo.artifact_hash)
                && (state.artifacts.is_empty() || state.artifacts.contains_key(&eo.artifact_hash))
            {
                ev_hashes.insert(eo.artifact_hash.clone());
            }
            let title = clip_utf8_bytes(
                &format!(
                    "Fast-verify error oracle ({}) on {} {}",
                    eo.matched_signature, eo.method, eo.url
                ),
                180,
            );
            let description = clip_utf8_bytes(
                &format!(
                    "0-Token WireFootprintExtractor detected backend error oracle `{}` [family=`{}`] (HTTP {}, role=`{}`, artifact `{}`) on `{} {}`. Confirm deterministic 1-step reproduction (vs baseline control), file via `propose_finding`, and settle via `complete_intent`.",
                    eo.matched_signature,
                    oracle_cls.family_key,
                    eo.status,
                    eo.role,
                    eo.artifact_hash,
                    eo.method,
                    eo.url
                ),
                480,
            );
            let (prio, esc_tier, tac_phase) = if is_passive_leak {
                (96, 0, holmes_kernel::TacticalPhase::Phase3PerimeterHygiene)
            } else {
                (152, 2, holmes_kernel::TacticalPhase::Phase2CoreImpact)
            };
            plan.intents_to_upsert.push(Intent {
                id: verify_id,
                title,
                description,
                kind: IntentKind::Verify,
                target: Some(clip_utf8_bytes(&eo.url, 250)),
                priority: prio,
                status: IntentStatus::Open,
                escalation_tier: esc_tier,
                risk_area: Some(sanitize_intent_risk_area(None, oracle_cls.risk_area)),
                tactical_phase: tac_phase,
                surface_profile: holmes_kernel::SurfaceProfile::HttpCore,
                evidence_artifact_hashes: ev_hashes,
                setup_chain: fallback_setup_chain.clone(),
                system1_origin: Some(holmes_kernel::System1IntentOrigin::ErrorOracleFastVerify),
                ..Intent::default()
            });
        }
    }

    // 2. Promote unresolved `state.anomaly_leads` under the 6 Anti-Storm Valves.
    let mut total_auto_strikes = state
        .intents
        .values()
        .filter(|i| {
            i.kind == IntentKind::DeepStrike
                && (matches!(
                    i.system1_origin,
                    Some(
                        holmes_kernel::System1IntentOrigin::AnomalyDeepStrike
                            | holmes_kernel::System1IntentOrigin::CapabilityUnlockStrike
                    )
                ) || (i.created_by_role != Some(holmes_kernel::ActorRole::Strategist)
                    && i.created_by_role != Some(holmes_kernel::ActorRole::Lead)
                    && i.created_by_role != Some(holmes_kernel::ActorRole::Worker)
                    && (i.id.starts_with("int-strike-") || i.id.starts_with("int-cap-strike-"))))
        })
        .count();
    let mut clusters: BTreeMap<String, Vec<holmes_kernel::AnomalyLead>> = BTreeMap::new();

    let is_deterministic_strike = |i: &Intent| {
        matches!(
            i.system1_origin,
            Some(
                holmes_kernel::System1IntentOrigin::AnomalyDeepStrike
                    | holmes_kernel::System1IntentOrigin::CapabilityUnlockStrike
                    | holmes_kernel::System1IntentOrigin::ErrorOracleFastVerify
            )
        )
    };

    for orig_lead in state.anomaly_leads.values().filter(|l| !l.resolved) {
        let mut lead = orig_lead.clone();
        if let Some(sid) = lead.spawned_intent_id.clone() {
            match state.intents.get(&sid) {
                Some(ex_int) => match ex_int.status {
                    IntentStatus::Completed | IntentStatus::Exhausted => {
                        lead.resolved = true;
                        plan.resolved_leads.push(lead);
                        continue;
                    }
                    IntentStatus::Merged => match state.resolve_merged_intent_chain(&sid) {
                        Some(primary)
                            if matches!(
                                primary.status,
                                IntentStatus::Completed | IntentStatus::Exhausted
                            ) || (primary.status == IntentStatus::Pruned
                                && is_deterministic_strike(primary)) =>
                        {
                            lead.spawned_intent_id = Some(primary.id.clone());
                            lead.resolved = true;
                            plan.resolved_leads.push(lead);
                            continue;
                        }
                        Some(primary)
                            if !matches!(
                                primary.status,
                                IntentStatus::Pruned | IntentStatus::Merged
                            ) =>
                        {
                            if lead.spawned_intent_id.as_deref() != Some(primary.id.as_str()) {
                                lead.spawned_intent_id = Some(primary.id.clone());
                                lead.resolved = false;
                                plan.resolved_leads.push(lead);
                            }
                            continue;
                        }
                        _ => {
                            lead.spawned_intent_id = None;
                            lead.resolved = false;
                            plan.resolved_leads.push(lead.clone());
                        }
                    },
                    IntentStatus::Pruned if is_deterministic_strike(ex_int) => {
                        lead.resolved = true;
                        plan.resolved_leads.push(lead);
                        continue;
                    }
                    IntentStatus::Pruned => {
                        lead.spawned_intent_id = None;
                        lead.resolved = false;
                        plan.resolved_leads.push(lead.clone());
                    }
                    _ => {
                        continue;
                    }
                },
                None => {
                    lead.spawned_intent_id = None;
                    lead.resolved = false;
                    plan.resolved_leads.push(lead.clone());
                }
            }
        }
        // Valve 6: Platform Anti-CAPTCHA Hard Gate (planning layer checks concrete solver libraries).
        if crate::tools::contains_hard_captcha_solver_library(&lead.summary)
            || crate::tools::contains_hard_captcha_solver_library(&lead.surface_key)
            || crate::tools::contains_hard_captcha_solver_library(&lead.root_cause_prefix)
        {
            plan.blocked_edges_to_upsert
                .push(holmes_kernel::BlockedEdge {
                    surface_key: clip_utf8_bytes(&lead.surface_key, 512),
                    required_capability: "auth_session".into(),
                    reason:
                        "CAPTCHA/bot-challenge anomaly lead blocked by Valve 6 Anti-CAPTCHA gate."
                            .into(),
                    credential_epoch: state.credential_epoch,
                    waived: false,
                });
            let mut resolved = lead.clone();
            resolved.resolved = true;
            plan.resolved_leads.push(resolved);
            continue;
        }

        // Valve 1: `SchemaRejected` / blocked-surface `delta` gate.
        if state.is_surface_blocked_without_delta(
            &lead.surface_key,
            false,
            false,
            state.credential_epoch,
        ) {
            let mut resolved = lead.clone();
            resolved.resolved = true;
            plan.resolved_leads.push(resolved);
            continue;
        }

        // Skip duplicate escalation if a non-rejected Finding already cites this lead's wire proof.
        if !lead.evidence_artifact_hashes.is_empty()
            && state.findings.values().any(|f| {
                f.status != FindingStatus::Rejected
                    && !f
                        .artifact_hashes
                        .is_disjoint(&lead.evidence_artifact_hashes)
            })
        {
            let mut resolved = lead.clone();
            resolved.resolved = true;
            plan.resolved_leads.push(resolved);
            continue;
        }

        if lead.kind == holmes_kernel::AnomalyLeadKind::ErrorOracleFastVerify {
            let lead_origin = holmes_kernel::extract_target_web_origins(&lead.surface_key)
                .into_iter()
                .next()
                .or_else(|| holmes_kernel::normalize_web_origin_url(&lead.surface_key))
                .unwrap_or_else(|| lead.surface_key.trim().to_string());
            let oracle_cls = holmes_kernel::classify_error_oracle(
                &format!("{} {}", lead.summary, lead.root_cause_prefix),
                Some(&lead.surface_key),
            );
            let is_passive_leak =
                oracle_cls.tier == holmes_kernel::ErrorOracleTier::PassiveVerboseLeak;
            if is_passive_leak {
                let family_already_covered = state.findings.values().any(|f| {
                    f.status != FindingStatus::Rejected
                        && (holmes_kernel::extract_finding_origins(f).contains(&lead_origin)
                            || f.target.contains(&lead_origin))
                        && matches!(
                            f.class,
                            holmes_kernel::FindingClass::SensitiveDataExposure
                                | holmes_kernel::FindingClass::CloudInfraMisconfig
                                | holmes_kernel::FindingClass::WebApi
                        )
                        && holmes_kernel::classify_error_oracle(
                            &format!("{} {}", f.title, f.summary),
                            None,
                        )
                        .family_key
                            == oracle_cls.family_key
                });
                if family_already_covered {
                    let mut resolved = lead.clone();
                    resolved.resolved = true;
                    plan.resolved_leads.push(resolved);
                    continue;
                }
            }
            let hash_seed = if is_passive_leak {
                format!("oracle-passive:{lead_origin}:{}", oracle_cls.family_key)
            } else {
                lead.surface_key.trim().to_string()
            };
            let hash12 = stable_hex_hash(&hash_seed, 12);
            let verify_id = non_squatted_system1_id(state, format!("int-oracle-verify-{hash12}"));
            if let Some(ex_int) = state.intents.get(&verify_id) {
                match ex_int.status {
                    IntentStatus::Completed | IntentStatus::Exhausted => {
                        let mut resolved = lead.clone();
                        resolved.resolved = true;
                        resolved.spawned_intent_id = Some(verify_id);
                        plan.resolved_leads.push(resolved);
                    }
                    IntentStatus::Merged => {
                        if let Some(primary) = state.resolve_merged_intent_chain(&verify_id) {
                            let mut updated = lead.clone();
                            updated.spawned_intent_id = Some(primary.id.clone());
                            updated.resolved = matches!(
                                primary.status,
                                IntentStatus::Completed | IntentStatus::Exhausted
                            ) || (primary.status == IntentStatus::Pruned
                                && is_deterministic_strike(primary));
                            plan.resolved_leads.push(updated);
                        }
                    }
                    IntentStatus::Pruned => {
                        let mut resolved = lead.clone();
                        resolved.resolved = true;
                        resolved.spawned_intent_id = Some(verify_id);
                        plan.resolved_leads.push(resolved);
                    }
                    _ => {
                        if lead.spawned_intent_id.as_deref() != Some(verify_id.as_str()) {
                            let mut linked = lead.clone();
                            linked.resolved = false;
                            linked.spawned_intent_id = Some(verify_id);
                            plan.resolved_leads.push(linked);
                        }
                    }
                }
                continue;
            }
            if planned_intent_ids.insert(verify_id.clone()) {
                let mut ev_hashes = BTreeSet::new();
                for h in &lead.evidence_artifact_hashes {
                    if is_valid_64_hex_hash(h)
                        && (state.artifacts.is_empty() || state.artifacts.contains_key(h))
                    {
                        ev_hashes.insert(h.clone());
                    }
                }
                let setup_chain = if !lead.setup_chain.is_empty() {
                    lead.setup_chain
                        .iter()
                        .take(16)
                        .map(|s| clip_utf8_bytes(s, 120))
                        .collect()
                } else {
                    fallback_setup_chain.clone()
                };
                let (prio, esc_tier, tac_phase) = if is_passive_leak {
                    (96, 0, holmes_kernel::TacticalPhase::Phase3PerimeterHygiene)
                } else {
                    (152, 2, holmes_kernel::TacticalPhase::Phase2CoreImpact)
                };
                let risk_area =
                    sanitize_intent_risk_area(lead.risk_area.as_deref(), oracle_cls.risk_area);
                plan.intents_to_upsert.push(Intent {
                    id: verify_id.clone(),
                    title: clip_utf8_bytes(
                        &format!("Fast-verify error oracle on {}", lead.surface_key),
                        180,
                    ),
                    description: clip_utf8_bytes(
                        &format!(
                            "Error-oracle fast verification [family=`{}`] on `{}`: {}. Confirm 1-step reproduction, file via `propose_finding`, and close via `complete_intent`.",
                            oracle_cls.family_key,
                            lead.surface_key,
                            if lead.summary.trim().is_empty() {
                                "backend error signature observed"
                            } else {
                                lead.summary.trim()
                            }
                        ),
                        480,
                    ),
                    kind: IntentKind::Verify,
                    target: extract_concrete_target_from_surface_key(state, &lead.surface_key),
                    priority: prio,
                    status: IntentStatus::Open,
                    escalation_tier: esc_tier,
                    risk_area: Some(risk_area),
                    tactical_phase: tac_phase,
                    surface_profile: lead.suggested_profile,
                    evidence_artifact_hashes: ev_hashes,
                    setup_chain,
                    system1_origin: Some(
                        holmes_kernel::System1IntentOrigin::ErrorOracleFastVerify,
                    ),
                    ..Intent::default()
                });
            }
            if lead.spawned_intent_id.as_deref() != Some(verify_id.as_str()) {
                let mut linked = lead.clone();
                linked.resolved = false;
                linked.spawned_intent_id = Some(verify_id);
                plan.resolved_leads.push(linked);
            }
            continue;
        }

        // Valve 3 (`5xx` `origin_degraded` / `module_degraded` coalescing) + Valve 2 (Mechanism dedup).
        let (origin_opt, module_prefix) = extract_lead_origin_and_module(&lead.surface_key);
        let is_5xx_lead = lead
            .observed_status
            .is_some_and(|st| (500..600).contains(&st))
            || lead.kind == holmes_kernel::AnomalyLeadKind::Auth5xxVsAnon4xx
            || lead.root_cause_prefix.to_ascii_lowercase().contains("5xx");
        let strike_id = if is_5xx_lead
            && let Some(ref orig) = origin_opt
            && state.is_origin_degraded(orig)
        {
            format!("int-strike-5xxdiag-{}", stable_hex_hash(orig, 10))
        } else if is_5xx_lead
            && let Some(ref orig) = origin_opt
            && !module_prefix.is_empty()
            && state.is_module_degraded(orig, &module_prefix)
        {
            format!(
                "int-strike-5xxdiag-{}",
                stable_hex_hash(&format!("{orig}{module_prefix}"), 10)
            )
        } else {
            let cluster_sig = match lead.dedup_key() {
                Some((skel, rcp)) => format!("mech:{skel}:{rcp}"),
                None => format!(
                    "surf:{}:{:?}",
                    lead.surface_key.trim().to_ascii_lowercase(),
                    lead.kind
                ),
            };
            if lead.kind == holmes_kernel::AnomalyLeadKind::CapabilityUnlock {
                format!("int-cap-strike-{}", stable_hex_hash(&cluster_sig, 12))
            } else {
                format!("int-strike-{}", stable_hex_hash(&cluster_sig, 12))
            }
        };
        clusters.entry(strike_id).or_default().push(lead.clone());
    }

    for (raw_strike_id, grouped) in clusters {
        let strike_id = non_squatted_system1_id(state, raw_strike_id);
        if let Some(ex_int) = state.intents.get(&strike_id) {
            match ex_int.status {
                IntentStatus::Completed | IntentStatus::Exhausted => {
                    for mut l in grouped {
                        l.resolved = true;
                        l.spawned_intent_id = Some(strike_id.clone());
                        plan.resolved_leads.push(l);
                    }
                }
                IntentStatus::Merged => match state.resolve_merged_intent_chain(&strike_id) {
                    Some(primary)
                        if matches!(
                            primary.status,
                            IntentStatus::Completed | IntentStatus::Exhausted
                        ) || (primary.status == IntentStatus::Pruned
                            && is_deterministic_strike(primary)) =>
                    {
                        for mut l in grouped {
                            l.resolved = true;
                            l.spawned_intent_id = Some(primary.id.clone());
                            plan.resolved_leads.push(l);
                        }
                    }
                    Some(primary)
                        if !matches!(
                            primary.status,
                            IntentStatus::Pruned | IntentStatus::Merged
                        ) =>
                    {
                        for mut l in grouped {
                            if l.spawned_intent_id.as_deref() != Some(primary.id.as_str()) {
                                l.resolved = false;
                                l.spawned_intent_id = Some(primary.id.clone());
                                plan.resolved_leads.push(l);
                            }
                        }
                    }
                    _ => {
                        for mut l in grouped {
                            if l.spawned_intent_id.is_some() {
                                l.resolved = false;
                                l.spawned_intent_id = None;
                                plan.resolved_leads.push(l);
                            }
                        }
                    }
                },
                IntentStatus::Pruned => {
                    for mut l in grouped {
                        if !l.resolved || l.spawned_intent_id.as_deref() != Some(strike_id.as_str())
                        {
                            l.resolved = true;
                            l.spawned_intent_id = Some(strike_id.clone());
                            plan.resolved_leads.push(l);
                        }
                    }
                }
                _ => {
                    for mut l in grouped {
                        if l.spawned_intent_id.as_deref() != Some(strike_id.as_str()) {
                            l.resolved = false;
                            l.spawned_intent_id = Some(strike_id.clone());
                            plan.resolved_leads.push(l);
                        }
                    }
                }
            }
            continue;
        }
        if planned_intent_ids.contains(&strike_id) {
            for mut l in grouped {
                if l.spawned_intent_id.as_deref() != Some(strike_id.as_str()) {
                    l.resolved = false;
                    l.spawned_intent_id = Some(strike_id.clone());
                    plan.resolved_leads.push(l);
                }
            }
            continue;
        }
        // Valve 4: Total auto-synthesized `DeepStrike` quota cap (`<= 16` per Case).
        if total_auto_strikes >= MAX_AUTO_DEEP_STRIKES_PER_CASE {
            break;
        }
        planned_intent_ids.insert(strike_id.clone());
        total_auto_strikes += 1;

        let primary = &grouped[0];
        let profile = grouped
            .iter()
            .map(|l| l.suggested_profile)
            .max()
            .unwrap_or(primary.suggested_profile);
        let mut setup_chain: Vec<String> = Vec::new();
        for l in &grouped {
            for step in &l.setup_chain {
                let cleaned = clip_utf8_bytes(step, 120);
                if !cleaned.is_empty() && !setup_chain.contains(&cleaned) && setup_chain.len() < 16
                {
                    setup_chain.push(cleaned);
                }
            }
        }
        if setup_chain.is_empty() {
            setup_chain = fallback_setup_chain.clone();
        }
        let mut ev_hashes = BTreeSet::new();
        for l in &grouped {
            for h in &l.evidence_artifact_hashes {
                if ev_hashes.len() < 16
                    && is_valid_64_hex_hash(h)
                    && (state.artifacts.is_empty() || state.artifacts.contains_key(h))
                {
                    ev_hashes.insert(h.clone());
                }
            }
        }
        let surfaces: Vec<String> = grouped
            .iter()
            .map(|l| clip_utf8_bytes(&l.surface_key, 96))
            .take(3)
            .collect();
        let role_note = primary
            .active_role
            .as_deref()
            .map(|r| format!(" (active_role=`{r}`)"))
            .unwrap_or_default();
        let summary_text = if primary.summary.trim().is_empty() {
            format!("{:?} anomaly escalated from Stage-1 mapping", primary.kind)
        } else {
            clip_utf8_bytes(&primary.summary, 220)
        };
        let is_cap_unlock = grouped
            .iter()
            .any(|l| l.kind == holmes_kernel::AnomalyLeadKind::CapabilityUnlock);
        let title = clip_utf8_bytes(
            &format!(
                "DeepStrike {:?} on {} ({} lead{})",
                primary.kind,
                clip_utf8_bytes(&primary.surface_key, 84),
                grouped.len(),
                if grouped.len() == 1 { "" } else { "s" }
            ),
            180,
        );
        let description = clip_utf8_bytes(
            &format!(
                "Focused Stage-2 DeepStrike{role_note} across [{}]: {}. Replay prerequisite `setup_chain` if present, verify exploitability or symmetric guard enforcement, file confirmed flaw via `propose_finding`, and settle via `complete_intent`.",
                surfaces.join(", "),
                summary_text
            ),
            480,
        );
        plan.intents_to_upsert.push(Intent {
            id: strike_id.clone(),
            title,
            description,
            kind: IntentKind::DeepStrike,
            target: extract_concrete_target_from_surface_key(state, &primary.surface_key),
            priority: if is_cap_unlock { 215 } else { 155 },
            status: IntentStatus::Open,
            escalation_tier: 2,
            risk_area: Some(sanitize_intent_risk_area(
                primary.risk_area.as_deref(),
                infer_lead_risk_area(primary),
            )),
            tactical_phase: if is_cap_unlock {
                holmes_kernel::TacticalPhase::Phase1ReconAndKeyUnlock
            } else {
                holmes_kernel::TacticalPhase::Phase2CoreImpact
            },
            surface_profile: profile,
            evidence_artifact_hashes: ev_hashes,
            setup_chain,
            system1_origin: Some(if is_cap_unlock {
                holmes_kernel::System1IntentOrigin::CapabilityUnlockStrike
            } else {
                holmes_kernel::System1IntentOrigin::AnomalyDeepStrike
            }),
            ..Intent::default()
        });
        for mut l in grouped {
            l.resolved = false;
            l.spawned_intent_id = Some(strike_id.clone());
            plan.resolved_leads.push(l);
        }
    }

    // Final invariant pass:
    // 1. Validate all synthesized intents (and skip out-of-focus auto-intents so they don't strand
    //    unclaimable items or fail `Intent::validate()` in `apply_triage_plan`).
    // 2. Collapse multiple mutations of the same `lead.id` in `plan.resolved_leads` down to the
    //    single final state, and drop no-op lead writes that match `state.anomaly_leads`.
    let mut dropped_intent_ids: BTreeSet<String> = BTreeSet::new();
    plan.intents_to_upsert.retain(|intent| {
        let out_of_focus = state.is_intent_out_of_focus(intent);
        let valid = intent.validate().is_ok();
        if out_of_focus || !valid {
            dropped_intent_ids.insert(intent.id.clone());
            false
        } else {
            true
        }
    });

    let mut deduped_leads: Vec<holmes_kernel::AnomalyLead> =
        Vec::with_capacity(plan.resolved_leads.len());
    let mut lead_pos: BTreeMap<String, usize> = BTreeMap::new();
    for mut lead in plan.resolved_leads {
        if lead
            .spawned_intent_id
            .as_ref()
            .is_some_and(|sid| dropped_intent_ids.contains(sid))
        {
            lead.spawned_intent_id = None;
            lead.resolved = true;
        }
        if let Some(&idx) = lead_pos.get(&lead.id) {
            deduped_leads[idx] = lead;
        } else {
            lead_pos.insert(lead.id.clone(), deduped_leads.len());
            deduped_leads.push(lead);
        }
    }
    plan.resolved_leads = deduped_leads
        .into_iter()
        .filter(|lead| {
            state.anomaly_leads.get(&lead.id).is_none_or(|cur| {
                cur.resolved != lead.resolved || cur.spawned_intent_id != lead.spawned_intent_id
            })
        })
        .collect();

    plan
}

fn non_squatted_system1_id(state: &CaseState, candidate_id: String) -> String {
    if state.intents.get(&candidate_id).is_some_and(|ex| {
        ex.created_by_role
            .is_some_and(|r| r != holmes_kernel::ActorRole::Runtime)
    }) {
        format!("{candidate_id}-s1")
    } else {
        candidate_id
    }
}

fn clip_utf8_bytes(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

fn extract_first_audit_origin(entry: &str) -> Option<String> {
    if let Some(orig) = holmes_kernel::extract_target_web_origins(entry)
        .into_iter()
        .next()
    {
        return Some(orig);
    }
    for tok in entry.split([' ', '\t', ',', ';', '|', '(', ')', '[', ']', '`', '\'', '"']) {
        let cleaned = tok.trim();
        if (cleaned.starts_with("http://") || cleaned.starts_with("https://"))
            && let Some(orig) = holmes_kernel::normalize_web_origin_url(cleaned)
        {
            return Some(orig);
        }
    }
    None
}

fn sample_falsification_critic_intents(state: &CaseState, max_samples: usize) -> Vec<String> {
    if max_samples == 0 {
        return Vec::new();
    }
    let mut ranked: Vec<(u8, std::cmp::Reverse<u64>, String)> = state
        .intents
        .values()
        .filter(|i| {
            matches!(
                i.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Parked
            )
        })
        .filter_map(|i| {
            let sv = i.settlement_verdict.as_ref()?;
            let tier = match sv {
                holmes_kernel::SettlementVerdict::Narrowed { .. } => {
                    let high_risk = i.risk_area.as_deref().is_some_and(|ra| {
                        matches!(
                            ra,
                            "idor_bac" | "business_logic" | "authn_session" | "ssrf" | "sqli"
                        )
                    });
                    if high_risk { 0 } else { 1 }
                }
                holmes_kernel::SettlementVerdict::Opaque { raw_hashes, .. } => {
                    if !raw_hashes.is_empty() || !i.evidence_artifact_hashes.is_empty() {
                        2
                    } else {
                        3
                    }
                }
                holmes_kernel::SettlementVerdict::GateBlocked { .. } => 4,
                holmes_kernel::SettlementVerdict::ReconMapped { .. }
                | holmes_kernel::SettlementVerdict::Broken { .. } => return None,
            };
            Some((tier, std::cmp::Reverse(i.updated_at_revision), i.id.clone()))
        })
        .collect();
    ranked.sort();
    ranked
        .into_iter()
        .take(max_samples)
        .map(|(_, _, id)| id)
        .collect()
}

/// `E8 (CompletionGate)`: pure coverage-backed completion gate evaluated once all active actors,
/// verifications, approvals, and wakeup timers have settled (`#105`, `#106`).
pub fn evaluate_e8_completion_gate(
    state: &CaseState,
    enable_strategist: bool,
    endpoint_or_risk_ledger_enabled: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    has_pending_wakeup_timer: bool,
) -> Option<CompletionGateDecision> {
    evaluate_e8_completion_gate_with_options(
        state,
        enable_strategist,
        false,
        endpoint_or_risk_ledger_enabled,
        false,
        false,
        &holmes_kernel::EvolutionTuning::default(),
        inflight,
        cursors,
        has_pending_wakeup_timer,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_e8_completion_gate_with_options(
    state: &CaseState,
    e8_enabled: bool,
    directed_mode: bool,
    endpoint_or_risk_ledger_enabled: bool,
    falsification_gate: bool,
    falsification_critic: bool,
    tuning: &holmes_kernel::EvolutionTuning,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    has_pending_wakeup_timer: bool,
) -> Option<CompletionGateDecision> {
    if !e8_enabled
        || state.operational_state != CaseOperationalState::Active
        || !inflight.all_idle()
        || inflight.estate_busy
        || has_pending_wakeup_timer
    {
        return None;
    }

    let audit = state.completion_audit();
    if matches!(
        audit.phase,
        holmes_kernel::CaseExecutionPhase::NeedsOperatorReview
            | holmes_kernel::CaseExecutionPhase::WaitingAsyncOob
    ) {
        return None;
    }
    let v45_honest_gate = falsification_gate || falsification_critic;
    if audit.active_or_claimed_intents != 0
        || audit.guard_parked_intents_count != 0
        || audit.pending_verifications_count != 0
        || state.pending_approvals_count() != 0
        || !evaluate_e3_pending_verification(state, true, inflight, cursors).is_empty()
    {
        return None;
    }
    let has_exhausted_intent = state
        .intents
        .values()
        .any(|i| i.status == IntentStatus::Exhausted);
    let verdictless_exhausted_count = state
        .intents
        .values()
        .filter(|i| {
            !state.is_intent_out_of_focus(i)
                && i.status == IntentStatus::Exhausted
                && i.settlement_verdict.is_none()
        })
        .count();

    // Materialize open `AnomalyLead`s before closing if under the Case `DeepStrike` quota cap
    // (or when unresolved leads require Valve 1 / Valve 6 / dedup resolution).
    let auto_strikes_count = state
        .intents
        .values()
        .filter(|i| {
            i.kind == IntentKind::DeepStrike
                && (matches!(
                    i.system1_origin,
                    Some(
                        holmes_kernel::System1IntentOrigin::AnomalyDeepStrike
                            | holmes_kernel::System1IntentOrigin::CapabilityUnlockStrike
                    )
                ) || (i.created_by_role != Some(holmes_kernel::ActorRole::Strategist)
                    && i.created_by_role != Some(holmes_kernel::ActorRole::Lead)
                    && i.created_by_role != Some(holmes_kernel::ActorRole::Worker)
                    && (i.id.starts_with("int-strike-") || i.id.starts_with("int-cap-strike-"))))
        })
        .count();
    if audit.open_anomaly_leads_count > 0 {
        let preview_plan = plan_post_worker_anomaly_triage(state, None);
        if (!preview_plan.intents_to_upsert.is_empty()
            && auto_strikes_count < MAX_AUTO_DEEP_STRIKES_PER_CASE)
            || !preview_plan.blocked_edges_to_upsert.is_empty()
            || !preview_plan.resolved_leads.is_empty()
        {
            return Some(CompletionGateDecision::MaterializeAnomalyLeads);
        }
    }

    if !v45_honest_gate {
        if (audit.settled_intents_count == 0
            && !has_exhausted_intent
            && audit.explicit_blocked_edges.is_empty()
            && audit.hold_deferred_intents_count == 0)
            || audit.parked_intents_count != 0
        {
            return None;
        }
    } else if audit.settled_intents_count == 0
        && !has_exhausted_intent
        && audit.gate_blocked_intents.is_empty()
        && audit.explicit_blocked_edges.is_empty()
        && audit.parked_intents_count == 0
        && audit.hold_deferred_intents_count == 0
    {
        return None;
    }

    let unblocked_unprobed_writes: Vec<&String> = audit
        .unprobed_write_endpoints
        .iter()
        .filter(|s| {
            !state.is_surface_blocked_without_delta(s, false, false, state.credential_epoch)
        })
        .collect();
    let unblocked_static_write_candidates: Vec<&String> = audit
        .untested_static_candidates
        .iter()
        .filter(|s| {
            s.split_whitespace()
                .next()
                .is_some_and(|m| matches!(m, "POST" | "PUT" | "PATCH" | "DELETE"))
                && !state.is_surface_blocked_without_delta(s, false, false, state.credential_epoch)
        })
        .collect();
    let unblocked_auth_gaps: Vec<&String> = audit
        .single_role_auth_gaps
        .iter()
        .filter(|s| {
            !state.is_surface_blocked_without_delta(s, false, false, state.credential_epoch)
        })
        .collect();
    let unblocked_incomplete_ops: Vec<&String> = audit
        .incomplete_non_wildcard_ops
        .iter()
        .filter(|s| {
            !state.is_surface_blocked_without_delta(s, false, false, state.credential_epoch)
        })
        .collect();
    let is_pure_whitebox = state.is_pure_whitebox();
    let has_sweepable_gaps = if is_pure_whitebox {
        false
    } else if directed_mode {
        !audit.open_risk_follow_ups.is_empty()
    } else {
        !v45_honest_gate
            || !unblocked_unprobed_writes.is_empty()
            || !unblocked_auth_gaps.is_empty()
            || !unblocked_incomplete_ops.is_empty()
            || !audit.open_risk_follow_ups.is_empty()
            || audit.unprobed_read_endpoints_count > 0
            || audit.unprobed_operations_count > 0
            || (state.endpoints.is_empty()
                && (audit.settled_intents_count > 0 || has_exhausted_intent)
                && audit.opaque_surfaces.is_empty()
                && audit.gate_blocked_intents.is_empty()
                && audit.explicit_blocked_edges.is_empty())
    };
    let epoch_changed = cursors
        .last_completion_sweep_epoch
        .is_some_and(|prev_epoch| state.credential_epoch > prev_epoch);
    let runs_in_epoch = if epoch_changed {
        0
    } else {
        cursors.completion_sweep_runs
    };
    let rev_progressed = epoch_changed
        || cursors
            .last_completion_sweep_rev
            .is_none_or(|prev_rev| state.revision > prev_rev);
    let prior_sweep_died_without_verdict = runs_in_epoch > 0
        && state.intents.values().any(|i| {
            i.id.starts_with("int-completion-sweep-")
                && i.status == IntentStatus::Exhausted
                && i.settlement_verdict.is_none()
                && cursors
                    .last_completion_sweep_rev
                    .is_none_or(|prev_rev| i.updated_at_revision >= prev_rev)
        });
    let sweep_allowed_for_epoch = runs_in_epoch == 0
        || (runs_in_epoch < 3 && rev_progressed && !prior_sweep_died_without_verdict);

    let needs_nonblocking_static_write_sweep =
        !directed_mode && !unblocked_static_write_candidates.is_empty();
    if (!audit.is_coverage_satisfied || needs_nonblocking_static_write_sweep)
        && endpoint_or_risk_ledger_enabled
        && sweep_allowed_for_epoch
        && (audit.settled_intents_count > 0 || has_exhausted_intent)
        && (has_sweepable_gaps || needs_nonblocking_static_write_sweep)
    {
        let target = if directed_mode {
            audit
                .open_risk_follow_ups
                .iter()
                .find_map(|s| extract_first_audit_origin(s))
                .filter(|orig| state.focus_targets.is_empty() || state.matches_focus_targets(orig))
                .or_else(|| state.focus_targets.first().cloned())
                .or_else(|| state.targets.keys().next().cloned())
        } else {
            unblocked_unprobed_writes
                .iter()
                .copied()
                .chain(unblocked_static_write_candidates.iter().copied())
                .chain(unblocked_auth_gaps.iter().copied())
                .chain(unblocked_incomplete_ops.iter().copied())
                .chain(audit.open_risk_follow_ups.iter())
                .find_map(|s| extract_first_audit_origin(s))
                .filter(|orig| state.focus_targets.is_empty() || state.matches_focus_targets(orig))
                .or_else(|| state.focus_targets.first().cloned())
                .or_else(|| state.targets.keys().next().cloned())
        };

        let mut facts_parts = Vec::new();
        if !directed_mode && !unblocked_unprobed_writes.is_empty() {
            let items: Vec<String> = unblocked_unprobed_writes
                .iter()
                .take(6)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "unprobed_write({}): [{}]",
                unblocked_unprobed_writes.len(),
                items.join(", ")
            ));
        }
        if !directed_mode && !unblocked_static_write_candidates.is_empty() {
            let items: Vec<String> = unblocked_static_write_candidates
                .iter()
                .take(6)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "untested_static_write_candidates({}): [{}]",
                unblocked_static_write_candidates.len(),
                items.join(", ")
            ));
        }
        if !directed_mode && !unblocked_auth_gaps.is_empty() {
            let items: Vec<String> = unblocked_auth_gaps
                .iter()
                .take(4)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "single_role_auth_gaps({}): [{}]",
                unblocked_auth_gaps.len(),
                items.join(", ")
            ));
        }
        if !directed_mode && !unblocked_incomplete_ops.is_empty() {
            let items: Vec<String> = unblocked_incomplete_ops
                .iter()
                .take(4)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "incomplete_ops({}): [{}]",
                unblocked_incomplete_ops.len(),
                items.join(", ")
            ));
        }
        if !audit.open_risk_follow_ups.is_empty() {
            let items: Vec<String> = audit
                .open_risk_follow_ups
                .iter()
                .take(4)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "open_risk_follow_ups({}): [{}]",
                audit.open_risk_follow_ups.len(),
                items.join(", ")
            ));
        }
        let raw_facts = if facts_parts.is_empty() {
            format!(
                "Coverage gate gaps remain (endpoints={}, unprobed_read={}, unprobed_ops={}, epoch={}); inspect RECON_STATE.md & auth_profiles.json",
                state.endpoints.len(),
                audit.unprobed_read_endpoints_count,
                audit.unprobed_operations_count,
                state.credential_epoch,
            )
        } else {
            format!(
                "{}; inspect RECON_STATE.md & auth_profiles.json",
                facts_parts.join("; ")
            )
        };
        let facts_clipped = clip_utf8_bytes(&raw_facts, 400);
        let scope_label = target
            .as_deref()
            .map(|t| clip_utf8_bytes(t, 64))
            .unwrap_or_else(|| "in-scope targets".into());
        let deliverable = if falsification_gate {
            "Propose reproducible flaws via `propose_finding`, update `RECON_STATE.md`, and settle via `complete_intent(disposition=..., evidence_hashes=[...])`."
        } else {
            "Propose reproducible flaws via `propose_finding` and update `RECON_STATE.md`."
        };
        let single_mandate = if directed_mode {
            "Resolve remaining `needs_follow_up` risk cells on the directed target scope without site-wide blind crawling."
        } else {
            "Exercise remaining discovered write endpoints (within non-destructive read/validation bounds), run cross-role `auth_diff_probe` on single-role authenticated routes, and resolve `needs_follow_up` risk cells."
        };
        let raw_desc = format!(
            "[Known Facts & Tool/Session] {facts_clipped}. | \
             [Single Mandate] {single_mandate} | \
             [Scope] {scope_label}. | \
             [Deliverable] {deliverable}"
        );
        let description = clip_utf8_bytes(&raw_desc, 900);
        return Some(CompletionGateDecision::SeedCoverageSweep {
            target,
            title: "Final coverage-gate verification sweep".into(),
            description,
        });
    }

    if falsification_critic && cursors.e8_critic_rounds_in_cycle < tuning.max_e8_critic_rounds {
        let sampled_ids = sample_falsification_critic_intents(state, tuning.max_critic_samples);
        if !sampled_ids.is_empty() {
            return Some(CompletionGateDecision::RunFalsificationCritic {
                intent_ids: sampled_ids,
            });
        }
    }

    let has_explicit_blocked_set = !audit.explicit_blocked_edges.is_empty()
        || !audit.gate_blocked_intents.is_empty()
        || !audit.opaque_surfaces.is_empty()
        || audit.hold_deferred_intents_count > 0
        || audit.unresolved_deep_hypotheses_count > 0
        || (v45_honest_gate && verdictless_exhausted_count > 0);

    if v45_honest_gate || has_explicit_blocked_set {
        let directed_satisfied = audit.settled_intents_count > 0
            && audit.active_or_claimed_intents == 0
            && audit.parked_intents_count == 0
            && audit.guard_parked_intents_count == 0
            && audit.open_risk_follow_ups.is_empty()
            && audit.unresolved_deep_hypotheses_count == 0
            && !audit.critic_inconclusive
            && !has_explicit_blocked_set;
        let gate_satisfied = if directed_mode {
            directed_satisfied
        } else {
            audit.is_coverage_satisfied
                && !audit.critic_inconclusive
                && audit.parked_intents_count == 0
                && !has_explicit_blocked_set
        };
        if gate_satisfied {
            if !cursors.completion_announced_in_cycle {
                let active_findings_count = state
                    .findings
                    .values()
                    .filter(|f| f.status != FindingStatus::Rejected)
                    .count();
                let verified_findings_count = state
                    .findings
                    .values()
                    .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
                    .count();
                let summary_banner = format!(
                    "✅ **[案件自动完测结案审计]** 所有可达攻击面与独立复现已收敛结案（显式受阻边 `0` 项）：已收敛意图 `{}` 项 | 已评估操作 `{}` 处 | 已追踪端点 `{}` 处 | 风险覆盖矩阵 `{}` 格 | 有效漏洞 `{}` 个（已验证/签发 `{}` 个）| 未闭环目标 `{}` 项。",
                    audit.settled_intents_count,
                    audit.handler_evaluated_operations_count,
                    state.endpoints.len(),
                    state.risk_coverage.len(),
                    active_findings_count,
                    verified_findings_count,
                    audit.unclosed_goals_count,
                );
                return Some(CompletionGateDecision::MarkCompleted { summary_banner });
            }
        } else {
            if audit.phase == holmes_kernel::CaseExecutionPhase::WaitingAsyncOob
                || (!state.policy.accept_pending_async_oob_risk
                    && audit.pending_async_oob_findings_count > 0
                    && audit.expired_async_oob_findings_count == 0)
            {
                return None;
            }
            let max_intent_updated_rev = state
                .intents
                .values()
                .map(|i| i.updated_at_revision)
                .max()
                .unwrap_or(0);
            let partial_note_stale_or_missing = match state
                .notes
                .get(holmes_kernel::PARTIAL_COMPLETION_GATE_NOTE_ID)
            {
                None => true,
                Some(note) => note.recorded_at_revision < max_intent_updated_rev,
            };
            if !cursors.completion_announced_in_cycle && partial_note_stale_or_missing {
                let header =
                    if audit.phase == holmes_kernel::CaseExecutionPhase::BlockedOnPrerequisites {
                        "⏸️ **[案件阶段性收敛 · 外部前置受阻]**"
                    } else {
                        "⚠️ **[案件阶段性收敛 · 待人工复核 (NeedsOperatorReview)]**"
                    };
                let blocked_edges_summary = if audit.explicit_blocked_edges.is_empty() {
                    "无".to_string()
                } else {
                    let preview: Vec<String> = audit
                        .explicit_blocked_edges
                        .iter()
                        .take(6)
                        .map(|e| clip_utf8_bytes(e, 96))
                        .collect();
                    preview.join("; ")
                };
                let static_cand_note = if audit.untested_static_candidates_count == 0 {
                    "0 处".to_string()
                } else {
                    let preview: Vec<String> = audit
                        .untested_static_candidates
                        .iter()
                        .take(4)
                        .map(|s| clip_utf8_bytes(s, 72))
                        .collect();
                    format!(
                        "{} 处 [`{}`]",
                        audit.untested_static_candidates_count,
                        preview.join("; ")
                    )
                };
                let summary_banner = format!(
                    "{header} 活跃队列已排空，按「可达完测集 vs 显式受阻集」二分审计转入人工复核（未标记完测结案）：可达已评估操作 `{}` 处 | 显式受阻边(`explicit_blocked_edges`) `{}` 处 [`{}`] | 未测写端点(`unprobed_write_endpoints`) `{}` 处 | 未测静态候选(非阻塞, `untested_static_candidates_count`) {} | 单角色鉴权缺口(`single_role_auth_gaps`) `{}` 处 | 未闭环操作(`incomplete_non_wildcard_ops`) `{}` 处 | 待跟进风险格(`open_risk_follow_ups`) `{}` 格 | 未收敛核心假设(`unresolved_deep_hypotheses`) `{}` 项 | 不透明受阻面(`opaque_surfaces`) `{}` 处 | 前置受阻意图(`gate_blocked_intents`) `{}` 项 | 聚焦挂起意图(`hold_deferred_intents`) `{}` 项 | 无裁决耗尽意图 `{}` 项 | 审计存疑(`critic_inconclusive`) `{}`。",
                    audit.handler_evaluated_operations_count,
                    audit.explicit_blocked_edges.len(),
                    blocked_edges_summary,
                    audit.unprobed_write_endpoints.len(),
                    static_cand_note,
                    audit.single_role_auth_gaps.len(),
                    audit.incomplete_non_wildcard_ops.len(),
                    audit.open_risk_follow_ups.len(),
                    audit.unresolved_deep_hypotheses_count,
                    audit.opaque_surfaces.len(),
                    audit.gate_blocked_intents.len(),
                    audit.hold_deferred_intents_count,
                    verdictless_exhausted_count,
                    audit.critic_inconclusive,
                );
                return Some(CompletionGateDecision::MarkPartialConvergence { summary_banner });
            }
        }
        return None;
    }

    if !cursors.completion_announced_in_cycle {
        let active_findings_count = state
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .count();
        let verified_findings_count = state
            .findings
            .values()
            .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
            .count();
        let static_cand_tail = if audit.untested_static_candidates_count == 0 {
            " | 未测静态候选(非阻塞) `0` 处".to_string()
        } else {
            let preview: Vec<String> = audit
                .untested_static_candidates
                .iter()
                .take(4)
                .map(|s| clip_utf8_bytes(s, 72))
                .collect();
            format!(
                " | 未测静态候选(非阻塞) `{}` 处 [`{}`]",
                audit.untested_static_candidates_count,
                preview.join("; ")
            )
        };
        let summary_banner = format!(
            "✅ **[案件自动完测结案审计]** 所有活跃任务与独立复现已收敛结案：已收敛意图 `{}` 项 | 已追踪端点 `{}` 处 | 可达已评估操作 `{}` 处{} | 风险覆盖矩阵 `{}` 格 | 有效漏洞 `{}` 个（已验证/签发 `{}` 个）| 未闭环目标 `{}` 项。",
            audit.settled_intents_count,
            state.endpoints.len(),
            audit.handler_evaluated_operations_count,
            static_cand_tail,
            state.risk_coverage.len(),
            active_findings_count,
            verified_findings_count,
            audit.unclosed_goals_count,
        );
        return Some(CompletionGateDecision::MarkCompleted { summary_banner });
    }

    None
}
