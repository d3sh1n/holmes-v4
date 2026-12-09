use crate::tools::CANONICAL_RISK_AREAS;
use holmes_kernel::{
    CaseState, EndpointCoverageNode, EndpointSignal, IntentKind, RiskCoverageOutcome,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(super) fn resolve_or_canonicalize_risk_surface_key(
    state: &CaseState,
    raw_surface_key: &str,
    artifact_hashes: &BTreeSet<String>,
) -> std::result::Result<String, String> {
    let trimmed = raw_surface_key.trim();
    if trimmed.is_empty() {
        return Err("record_risk_coverage requires a non-empty `surface_key`".into());
    }
    if let Some(canon) = state.canonicalize_surface_spec(trimmed, None) {
        return Ok(canon);
    }
    // Auto-snap from cited wire observation(s) when all cited artifacts point to one endpoint!
    let mut obs_surfaces: BTreeSet<String> = BTreeSet::new();
    for h in artifact_hashes {
        if let Some(obs) = state.obs_by_artifact.get(h) {
            obs_surfaces.insert(format!("{}{}", obs.origin, obs.path_template));
        }
    }
    if obs_surfaces.len() == 1 {
        return Ok(obs_surfaces.pop_first().unwrap());
    }
    // Support explicit origin-wide scope slugs (`cors`, `jwt`, `headers`, `graphql`, `tls`, `bundle`).
    let lc = trimmed.to_ascii_lowercase();
    let is_origin_scope_slug = [
        "cors",
        "jwt",
        "authn",
        "session",
        "tls",
        "header",
        "csp",
        "graphql",
        "bundle",
        "sourcemap",
        "origin",
        "global",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if is_origin_scope_slug {
        let slug: String = lc
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(48)
            .collect();
        if let Some(orig) = state
            .focus_targets
            .iter()
            .find_map(|ft| holmes_kernel::normalize_web_origin_url(ft))
            .or_else(|| state.endpoints.values().next().map(|n| n.origin.clone()))
        {
            return Ok(format!("{orig}::{}", slug.trim_matches('_')));
        }
    }
    // Preserve compatibility when no endpoint ledger routes exist yet on the Case (e.g. cold unit tests),
    // provided the key is a clean slug/identifier without whitespace prose.
    if state.endpoints.is_empty() || !trimmed.contains(char::is_whitespace) {
        return Ok(trimmed.to_string());
    }
    let suggestions: Vec<String> = state
        .endpoints
        .values()
        .take(6)
        .map(|n| format!("{}{}", n.origin, n.path_template))
        .collect();
    Err(format!(
        "record_risk_coverage `surface_key` '{}' could not be resolved to an endpoint template (`[METHOD ]http(s)://origin/path_template`) or origin scope (`http(s)://origin::scope`). Known endpoints include: [{}]",
        trimmed,
        suggestions.join(", ")
    ))
}

pub(super) fn canonical_route_atoms_for_intent(
    state: &CaseState,
    target: Option<&str>,
) -> BTreeSet<String> {
    let Some(raw) = target.map(str::trim).filter(|s| !s.is_empty() && *s != "*") else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for atom in holmes_kernel::projection::split_target_spec_atoms(raw) {
        if let Some(canon) = state.canonicalize_surface_spec(atom, None) {
            // Only treat atoms containing a concrete route path (beyond bare `scheme://host[:port]`)
            // as route-level keys so broad origin-wide Explore/Chain intents are not falsely merged.
            let has_route_path = if let Some(idx) = canon.find("://") {
                canon[idx + 3..].contains('/')
            } else {
                canon.contains('/')
            };
            if has_route_path {
                out.insert(canon);
            }
        }
    }
    out
}

pub(super) fn infer_intent_risk_area<'a>(
    explicit_risk_area: Option<&'a str>,
    title: &str,
) -> Option<&'a str> {
    if let Some(ra) = explicit_risk_area {
        return Some(ra);
    }
    let t = title.to_ascii_lowercase();
    if t.contains("idor") || t.contains("bola") || t.contains("bac") || t.contains("cross-tenant") {
        Some("idor_bac")
    } else if t.contains("sqli") || t.contains("sql injection") {
        Some("sqli")
    } else if t.contains("xss") {
        Some("xss")
    } else if t.contains("ssrf") {
        Some("ssrf")
    } else if t.contains("mass assignment") {
        Some("mass_assignment")
    } else if t.contains("cors") {
        Some("cors_misconfig")
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_closed_surface_intent_guard(
    state: &CaseState,
    kind: IntentKind,
    target: Option<&str>,
    explicit_risk_area: Option<&str>,
    title: &str,
    source_primitive_ids: &BTreeSet<String>,
    explicit_delta: Option<&str>,
    explicit_delta_reason: Option<&str>,
) -> Option<String> {
    if matches!(kind, IntentKind::Explore | IntentKind::Verify) {
        return None;
    }
    if matches!(
        explicit_delta,
        Some(
            "new_role"
                | "new_primitive"
                | "new_mechanism"
                | "state_change"
                | "transient"
                | "operator"
                | "verification"
        )
    ) {
        // Require `new_primitive` to actually reference at least one active verified primitive;
        // other non-initial deltas (`new_mechanism`, `new_role`, `state_change`, `transient`, `operator`) pass.
        if explicit_delta != Some("new_primitive")
            || source_primitive_ids.iter().any(|pid| {
                state
                    .primitives
                    .get(pid)
                    .is_some_and(|p| !p.invalidated && p.verified)
            })
            || explicit_delta_reason.is_some()
        {
            return None;
        }
    }
    let area = infer_intent_risk_area(explicit_risk_area, title)?;
    let cand_atoms = canonical_route_atoms_for_intent(state, target);
    if cand_atoms.is_empty() {
        return None;
    }

    let mut max_closed_rev = 0u64;
    let mut closing_evidence: BTreeSet<String> = BTreeSet::new();
    let mut closing_keys: Vec<String> = Vec::new();

    for atom in &cand_atoms {
        let stripped_atom = atom
            .split_once(char::is_whitespace)
            .map(|(_, rest)| rest)
            .unwrap_or(atom.as_str());
        let matched_rc = state.risk_coverage.values().find(|rc| {
            if !rc.risk_area.eq_ignore_ascii_case(area)
                || !matches!(
                    rc.outcome,
                    RiskCoverageOutcome::NoIssueObserved
                        | RiskCoverageOutcome::RuledOut
                        | RiskCoverageOutcome::NotApplicable
                        | RiskCoverageOutcome::Reported
                )
                || (rc.artifact_hashes.is_empty() && rc.finding_id.is_none())
            {
                return false;
            }
            let rc_canon = state
                .canonicalize_surface_spec(&rc.surface_key, None)
                .unwrap_or_else(|| rc.surface_key.trim().to_string());
            let rc_stripped = rc_canon
                .split_once(char::is_whitespace)
                .map(|(_, rest)| rest)
                .unwrap_or(rc_canon.as_str());
            rc_canon.eq_ignore_ascii_case(atom) || rc_stripped.eq_ignore_ascii_case(stripped_atom)
        })?;
        max_closed_rev = max_closed_rev.max(matched_rc.updated_at_revision);
        closing_keys.push(matched_rc.canonical_key());
        for h in matched_rc.artifact_hashes.iter().take(2) {
            closing_evidence.insert(h.chars().take(12).collect());
        }
        if let Some(ref fid) = matched_rc.finding_id {
            closing_evidence.insert(format!("finding:{fid}"));
        }
    }

    // Kernel auto-delta check: did any verified Primitive or new authenticated wire role appear AFTER `max_closed_rev`?
    let has_newer_verified_prim = state.primitives.values().any(|p| {
        !p.invalidated
            && p.verified
            && (p.recorded_at_revision > max_closed_rev
                || source_primitive_ids.contains(&p.id) && p.recorded_at_revision >= max_closed_rev)
    });
    if has_newer_verified_prim {
        return None;
    }
    let has_newer_auth_role = state.endpoints.values().any(|n| {
        n.methods.values().any(|m| {
            m.vectors.values().any(|v| {
                v.roles.iter().any(|(r, out)| {
                    !holmes_kernel::is_synthetic_role(r)
                        && out.on_wire
                        && out.first_seen_revision > max_closed_rev
                })
            })
        })
    });
    if has_newer_auth_role {
        return None;
    }

    let ev_list: Vec<String> = closing_evidence.into_iter().collect();
    Some(format!(
        "Closed-surface duplicate blocked: target surface(s) [{}] are already closed with evidenced conclusions (rev r{}, evidence=[{}]) and no newer verified Primitive or new role appeared since closure. Supply `delta` (`new_mechanism | state_change | new_role | new_primitive`) only if testing a distinct mechanism or state mutation.",
        closing_keys.join(", "),
        max_closed_rev,
        ev_list.join(", ")
    ))
}

pub(super) fn normalize_risk_area(raw: &str) -> std::result::Result<String, String> {
    holmes_kernel::normalize_risk_area(raw)
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            format!(
                "invalid `risk_area` '{raw}'; allowed values: {}",
                CANONICAL_RISK_AREAS.join(", ")
            )
        })
}

pub(super) fn infer_priority_risk_areas(
    path_template: &str,
    on_wire_methods: &[&str],
) -> Vec<&'static str> {
    let lc = path_template.to_ascii_lowercase();
    let has_write = on_wire_methods
        .iter()
        .any(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"));
    let has_id = path_template.contains("{id}")
        || path_template.contains("{uuid}")
        || lc.contains("/:")
        || lc.ends_with("/id");
    let mut areas = Vec::new();
    let mut push_unique = |a: &'static str| {
        if !areas.contains(&a) {
            areas.push(a);
        }
    };
    if has_id || has_write {
        push_unique("idor_bac");
    }
    if on_wire_methods
        .iter()
        .any(|m| matches!(*m, "POST" | "PUT" | "PATCH"))
    {
        push_unique("mass_assignment");
    }
    if lc.contains("login")
        || lc.contains("auth")
        || lc.contains("token")
        || lc.contains("session")
        || lc.contains("sso")
        || lc.contains("signup")
        || lc.contains("register")
        || lc.contains("reset")
        || lc.contains("invite")
    {
        push_unique("authn_session");
        push_unique("business_logic");
    } else if has_write {
        push_unique("business_logic");
    }
    if lc.contains("url")
        || lc.contains("webhook")
        || lc.contains("avatar")
        || lc.contains("fetch")
        || lc.contains("import")
        || lc.contains("callback")
    {
        push_unique("ssrf");
    }
    if lc.contains("file")
        || lc.contains("download")
        || lc.contains("export")
        || lc.contains("template")
    {
        push_unique("path_traversal");
    }
    if lc.contains("search")
        || lc.contains("query")
        || lc.contains("filter")
        || lc.contains("graphql")
    {
        push_unique("sqli");
    }
    areas
}

pub(super) fn surface_has_recorded_risk_area(
    state: &CaseState,
    origin: &str,
    path_template: &str,
    methods: &[&str],
    risk_area: &str,
) -> bool {
    let full_endpoint = format!("{origin}{path_template}");
    for entry in state.risk_coverage.values() {
        if !entry.risk_area.eq_ignore_ascii_case(risk_area) {
            continue;
        }
        let sk = entry.surface_key.trim();
        if sk.eq_ignore_ascii_case(&full_endpoint)
            || sk.eq_ignore_ascii_case(path_template)
            || methods.iter().any(|m| {
                sk.eq_ignore_ascii_case(&format!("{m} {full_endpoint}"))
                    || sk.eq_ignore_ascii_case(&format!("{m} {path_template}"))
            })
        {
            return true;
        }
    }
    false
}

/// Build a structured 2D empirical risk coverage summary (`#95` Step 2) for `read_endpoint_coverage(risk_gaps=true)`,
/// `GET /api/cases/{id}/risk-coverage`, and the Strategist planning digest.
pub fn build_risk_coverage_summary_json(state: &CaseState, origin_filter: Option<&str>) -> Value {
    let clean_orig = origin_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            holmes_kernel::normalize_web_origin_url(s).unwrap_or_else(|| s.to_ascii_lowercase())
        });
    let matches_origin = |candidate: &str| -> bool {
        let Some(ref want) = clean_orig else {
            return true;
        };
        candidate
            .to_ascii_lowercase()
            .contains(&want.to_ascii_lowercase())
    };

    let mut reported = 0usize;
    let mut needs_follow_up_cnt = 0usize;
    let mut no_issue_observed = 0usize;
    let mut ruled_out = 0usize;
    let mut not_applicable = 0usize;
    let mut follow_ups = Vec::new();

    for entry in state.risk_coverage.values() {
        if !matches_origin(&entry.surface_key) {
            continue;
        }
        match entry.outcome {
            RiskCoverageOutcome::Reported => reported += 1,
            RiskCoverageOutcome::NeedsFollowUp => {
                needs_follow_up_cnt += 1;
                if follow_ups.len() < 32 {
                    follow_ups.push(json!({
                        "surface_key": entry.surface_key,
                        "risk_area": entry.risk_area,
                        "reason": entry.reason,
                        "artifact_hashes": entry.artifact_hashes,
                        "recorded_by": entry.recorded_by,
                    }));
                }
            }
            RiskCoverageOutcome::NoIssueObserved => no_issue_observed += 1,
            RiskCoverageOutcome::RuledOut => ruled_out += 1,
            RiskCoverageOutcome::NotApplicable => not_applicable += 1,
        }
    }

    let mut high_value_unexamined = Vec::new();
    for node in state.endpoints.values() {
        if !matches_origin(&node.origin) {
            continue;
        }
        let mut wire_methods: Vec<&str> = Vec::new();
        for (method, cov) in &node.methods {
            if method == EndpointCoverageNode::DISCOVERED_METHOD {
                continue;
            }
            let has_substantive_wire = cov.vectors.values().any(|vec_cov| {
                vec_cov.roles.values().any(|ro| {
                    ro.on_wire
                        && !matches!(
                            ro.signal,
                            EndpointSignal::Denied
                                | EndpointSignal::NotFound
                                | EndpointSignal::Soft404
                                | EndpointSignal::TransportError
                        )
                })
            });
            if has_substantive_wire {
                wire_methods.push(method.as_str());
            }
        }
        if wire_methods.is_empty() {
            continue;
        }
        let is_high_value = wire_methods
            .iter()
            .any(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"))
            || node.path_template.contains("{id}")
            || node.path_template.contains("{uuid}");
        if !is_high_value {
            continue;
        }
        let priority_areas = infer_priority_risk_areas(&node.path_template, &wire_methods);
        let unexamined: Vec<&str> = priority_areas
            .into_iter()
            .filter(|area| {
                !surface_has_recorded_risk_area(
                    state,
                    &node.origin,
                    &node.path_template,
                    &wire_methods,
                    area,
                )
            })
            .collect();
        if !unexamined.is_empty() && high_value_unexamined.len() < 24 {
            high_value_unexamined.push(json!({
                "surface_key": format!("{}{}", node.origin, node.path_template),
                "origin": node.origin,
                "path_template": node.path_template,
                "methods": wire_methods,
                "unexamined_risk_areas": unexamined,
            }));
        }
    }

    json!({
        "total_recorded": reported + needs_follow_up_cnt + no_issue_observed + ruled_out + not_applicable,
        "counts_by_outcome": {
            "reported": reported,
            "needs_follow_up": needs_follow_up_cnt,
            "no_issue_observed": no_issue_observed,
            "ruled_out": ruled_out,
            "not_applicable": not_applicable,
        },
        "needs_follow_up": follow_ups,
        "high_value_unexamined": high_value_unexamined,
    })
}
