use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::completion_audit::looks_like_api_or_data_route;
use super::events_view::clip_utf8;
use super::lens::{normalize_target_spec_atom, split_target_spec_atoms, targets_match};
use crate::cognition::{Intent, IntentStatus};
use crate::model::{EndpointCoverageNode, EndpointSignal, FindingStatus, RiskCoverageOutcome};
use crate::state::CaseState;

/// Filter parameters for `CaseState::endpoint_coverage_view`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointCoverageFilter {
    /// Restrict to one target (same matching rules as `ScopedContextLens` focus).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default)]
    pub unprobed_only: bool,
    #[serde(default)]
    pub unprobed_methods_only: bool,
    #[serde(default)]
    pub single_role_only: bool,
    #[serde(default)]
    pub self_reported_only: bool,
    /// Page size (0 = 100, hard cap 500).
    #[serde(default)]
    pub limit: usize,
}

/// One page of the endpoint coverage ledger with Case-wide totals.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointCoverageView {
    pub case_id: String,
    pub revision: u64,
    pub total: usize,
    #[serde(default)]
    pub matched_total: usize,
    #[serde(default)]
    pub dropped_nodes: u64,
    pub unprobed: usize,
    #[serde(default)]
    pub unprobed_methods: usize,
    pub single_role: usize,
    pub self_reported_only: usize,
    pub denied_attempts: u32,
    pub endpoints: Vec<EndpointCoverageNode>,
}

impl CaseState {
    /// Aggregate sibling `EndpointCoverageNode`s sharing `path_template` across origins (`#87`),
    /// merging method/vector/role outcomes so a contract probed on a companion API origin clears
    /// static `Discovered` ghost duplicates on the frontend origin while surfacing all `origins`.
    fn node_has_live_wire_route(node: &EndpointCoverageNode) -> bool {
        node.methods.iter().any(|(m, cov)| {
            m != EndpointCoverageNode::DISCOVERED_METHOD
                && cov.vectors.values().any(|vc| {
                    vc.roles.values().any(|out| {
                        out.on_wire
                            && out.status.is_some_and(|s| s != 404)
                            && !matches!(
                                out.signal,
                                crate::model::EndpointSignal::Denied
                                    | crate::model::EndpointSignal::NeedsApproval
                                    | crate::model::EndpointSignal::Discovered
                                    | crate::model::EndpointSignal::Soft404
                                    | crate::model::EndpointSignal::Soft500
                                    | crate::model::EndpointSignal::TransportError
                            )
                    })
                })
        })
    }

    fn merge_endpoint_group(group: &[&EndpointCoverageNode]) -> EndpointCoverageNode {
        let mut origins_set = BTreeSet::new();
        for n in group {
            if n.origins.is_empty() {
                origins_set.insert(n.origin.clone());
            } else {
                origins_set.extend(n.origins.iter().cloned());
            }
        }
        let primary = group
            .iter()
            .copied()
            .enumerate()
            .min_by_key(|(idx, n)| {
                let live_wire = Self::node_has_live_wire_route(n);
                (
                    std::cmp::Reverse((
                        live_wire && n.discovery_revisions.is_empty(),
                        live_wire,
                        n.probed_substantively(),
                        n.probed(),
                    )),
                    *idx,
                )
            })
            .map(|(_, n)| n)
            .unwrap_or(group[0]);
        let mut merged = primary.clone();
        merged.origins = origins_set.into_iter().collect();
        for other in group {
            if std::ptr::eq(*other, primary) {
                continue;
            }
            merged.first_seen_revision = merged.first_seen_revision.min(other.first_seen_revision);
            merged.last_seen_revision = merged.last_seen_revision.max(other.last_seen_revision);
            merged.denied_attempts = merged.denied_attempts.saturating_add(other.denied_attempts);
            merged.provenance.extend(other.provenance.iter().cloned());
            for id in &other.intent_ids {
                if merged.intent_ids.len() >= crate::model::MAX_ENDPOINT_INTENTS {
                    break;
                }
                merged.intent_ids.insert(id.clone());
            }
            for (method, other_mc) in &other.methods {
                let dst_mc = merged.methods.entry(method.clone()).or_default();
                let had_real = dst_mc.request_count > 0;
                dst_mc.request_count = dst_mc.request_count.saturating_add(other_mc.request_count);
                dst_mc.static_confirmed |= other_mc.static_confirmed;
                if (!had_real && other_mc.last_status.is_some()) || dst_mc.last_status.is_none() {
                    dst_mc.last_status = other_mc.last_status;
                }
                for st in &other_mc.statuses {
                    if !dst_mc.statuses.contains(st)
                        && dst_mc.statuses.len() < crate::model::MAX_ENDPOINT_STATUSES
                    {
                        dst_mc.statuses.push(*st);
                    }
                }
                for (vec_name, other_vc) in &other_mc.vectors {
                    let target_vec_key = if vec_name.starts_with("op:") {
                        if dst_mc.vectors.contains_key(vec_name)
                            || vec_name == crate::model::OPERATION_VECTOR_OVERFLOW_KEY
                        {
                            vec_name.clone()
                        } else {
                            let op_count = dst_mc
                                .vectors
                                .keys()
                                .filter(|k| {
                                    k.starts_with("op:")
                                        && k.as_str() != crate::model::OPERATION_VECTOR_OVERFLOW_KEY
                                })
                                .count();
                            if op_count < crate::model::MAX_OPERATION_VECTORS_PER_METHOD {
                                vec_name.clone()
                            } else {
                                crate::model::OPERATION_VECTOR_OVERFLOW_KEY.to_string()
                            }
                        }
                    } else {
                        let non_op_count = dst_mc
                            .vectors
                            .keys()
                            .filter(|k| !k.starts_with("op:"))
                            .count();
                        if non_op_count >= crate::model::MAX_ENDPOINT_VECTORS_PER_METHOD
                            && !dst_mc.vectors.contains_key(vec_name)
                        {
                            continue;
                        }
                        vec_name.clone()
                    };
                    let dst_vc = dst_mc.vectors.entry(target_vec_key).or_default();
                    for (role_name, other_out) in &other_vc.roles {
                        if dst_vc.roles.len() >= crate::model::MAX_ENDPOINT_ROLES_PER_VECTOR
                            && !dst_vc.roles.contains_key(role_name)
                        {
                            continue;
                        }
                        match dst_vc.roles.get_mut(role_name) {
                            None => {
                                dst_vc.roles.insert(role_name.clone(), other_out.clone());
                            }
                            Some(dst_out) => {
                                if dst_out.signal == crate::model::EndpointSignal::Discovered
                                    && other_out.signal != crate::model::EndpointSignal::Discovered
                                {
                                    *dst_out = other_out.clone();
                                } else if other_out.signal
                                    != crate::model::EndpointSignal::Discovered
                                {
                                    let other_is_newer =
                                        other_out.last_seen_revision >= dst_out.last_seen_revision;
                                    dst_out.request_count = dst_out
                                        .request_count
                                        .saturating_add(other_out.request_count);
                                    dst_out.on_wire |= other_out.on_wire;
                                    if other_out.signal == crate::model::EndpointSignal::Allowed
                                        || dst_out.status.is_none()
                                        || other_is_newer
                                    {
                                        dst_out.signal = other_out.signal;
                                        dst_out.status = other_out.status;
                                        if other_out.artifact_hash.is_some() {
                                            dst_out.artifact_hash = other_out.artifact_hash.clone();
                                        }
                                        if other_out.last_business_code.is_some() || other_is_newer
                                        {
                                            dst_out.last_business_code =
                                                other_out.last_business_code.clone();
                                        }
                                        if other_out.last_content_type.is_some() || other_is_newer {
                                            dst_out.last_content_type =
                                                other_out.last_content_type.clone();
                                        }
                                        if other_is_newer {
                                            dst_out.last_envelope_deny_hint =
                                                other_out.last_envelope_deny_hint;
                                            dst_out.last_physical_verdict =
                                                other_out.last_physical_verdict;
                                        }
                                    }
                                    dst_out.last_seen_revision = dst_out
                                        .last_seen_revision
                                        .max(other_out.last_seen_revision);
                                }
                            }
                        }
                    }
                }
            }
        }
        merged
    }

    /// True when two origins belong to the same host or same registrable domain family (`#89`).
    fn origins_can_pair_as_companion(orig_a: &str, orig_b: &str) -> bool {
        if orig_a.eq_ignore_ascii_case(orig_b) {
            return true;
        }
        let (Ok(ua), Ok(ub)) = (url::Url::parse(orig_a), url::Url::parse(orig_b)) else {
            return false;
        };
        let (Some(ha), Some(hb)) = (ua.host_str(), ub.host_str()) else {
            return false;
        };
        if ha.eq_ignore_ascii_case(hb) {
            return true;
        }
        if ha.parse::<std::net::IpAddr>().is_ok() || hb.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        let apex_a = crate::program::extract_apex_domain(ha);
        let apex_b = crate::program::extract_apex_domain(hb);
        !apex_a.is_empty() && apex_a == apex_b
    }

    /// Two `EndpointCoverageNode`s pair as frontend+API companions when they share the exact
    /// same `path_template`, belong to a compatible host family (`#89`), and EITHER:
    /// 1. were registered in the same discovery batch (`!a.discovery_revisions.is_disjoint(&b.discovery_revisions)`), OR
    /// 2. one side came from static frontend bundle discovery (`!discovery_revisions.is_empty()`) while the
    ///    companion side is a pure wire-observed API endpoint with no disjoint bundle discovery
    ///    (`discovery_revisions.is_empty()`) and substantive wire responses (`probed_substantively()`).
    ///
    /// Separate independent apps with disjoint non-empty `discovery_revisions` never merge.
    fn nodes_share_companion_discovery(a: &EndpointCoverageNode, b: &EndpointCoverageNode) -> bool {
        if a.key == b.key
            || a.path_template != b.path_template
            || !Self::origins_can_pair_as_companion(&a.origin, &b.origin)
        {
            return false;
        }
        if !a.discovery_revisions.is_disjoint(&b.discovery_revisions) {
            return true;
        }
        let a_static_b_wire = !a.discovery_revisions.is_empty()
            && b.discovery_revisions.is_empty()
            && b.probed_substantively();
        let b_static_a_wire = !b.discovery_revisions.is_empty()
            && a.discovery_revisions.is_empty()
            && a.probed_substantively();
        a_static_b_wire || b_static_a_wire
    }

    /// True when `method` (`"*"` or concrete HTTP verb) on `node` is purely static-discovered
    /// (`!method_probed`) from a frontend JS bundle that simultaneously emitted an API-prefixed
    /// sibling (`{prefix}{path_template}` in the same `discovery_revisions` batch), AND that
    /// prefixed API endpoint has already been substantively probed on the wire on `node.origin`
    /// or a compatible companion API origin.
    fn static_method_resolved_by_prefixed_companion(
        &self,
        node: &EndpointCoverageNode,
        method: &str,
    ) -> bool {
        const KNOWN_API_PREFIXES: [&str; 7] =
            ["/v1", "/v2", "/v3", "/api/v1", "/api/v2", "/api/v3", "/api"];

        if node.discovery_revisions.is_empty() || !node.path_template.starts_with('/') {
            return false;
        }
        if method == EndpointCoverageNode::DISCOVERED_METHOD {
            if node.probed() {
                return false;
            }
        } else if node.method_probed(method) {
            return false;
        }

        for prefix in KNOWN_API_PREFIXES {
            if node.path_template == prefix || node.path_template.starts_with(&format!("{prefix}/"))
            {
                continue;
            }
            let prefixed_template = if node.path_template == "/" {
                prefix.to_string()
            } else {
                format!("{prefix}{}", node.path_template)
            };
            let same_orig_key = format!("{}{prefixed_template}", node.origin);
            let Some(sib) = self
                .endpoints
                .get(&same_orig_key)
                .filter(|s| !node.discovery_revisions.is_disjoint(&s.discovery_revisions))
            else {
                continue;
            };
            let sib_carries_method = sib.methods.contains_key(method);
            let node_itself_live_on_wire = Self::node_has_live_wire_route(node);
            let realized_on_wire = self.endpoints.values().any(|cand| {
                if cand.path_template != prefixed_template {
                    return false;
                }
                let origin_compatible = cand.origin.eq_ignore_ascii_case(&node.origin)
                    || (Self::origins_can_pair_as_companion(&node.origin, &cand.origin)
                        && (cand.discovery_revisions.is_empty()
                            || !node
                                .discovery_revisions
                                .is_disjoint(&cand.discovery_revisions)));
                if !origin_compatible {
                    return false;
                }
                let method_already_probed = if method == EndpointCoverageNode::DISCOVERED_METHOD {
                    cand.probed_substantively()
                } else {
                    cand.method_probed_substantively(method)
                };
                method_already_probed
                    || (!node_itself_live_on_wire
                        && sib_carries_method
                        && Self::node_has_live_wire_route(cand))
            });
            if realized_on_wire {
                return true;
            }
        }
        false
    }

    fn prune_resolved_prefixed_shadow_methods(&self, node: &mut EndpointCoverageNode) {
        if node.discovery_revisions.is_empty() {
            return;
        }
        let resolved: Vec<String> = node
            .methods
            .keys()
            .filter(|m| self.static_method_resolved_by_prefixed_companion(node, m))
            .cloned()
            .collect();
        for m in resolved {
            node.methods.remove(&m);
        }
    }

    pub fn effective_endpoint_nodes(&self, focus: Option<&str>) -> Vec<EndpointCoverageNode> {
        let consolidated = self.consolidated_host_set();

        if let Some(f) = focus {
            let mut matched: Vec<EndpointCoverageNode> = Vec::new();
            for node in self
                .endpoints
                .values()
                .filter(|n| targets_match(&n.origin, f, &consolidated))
            {
                let peers: Vec<&EndpointCoverageNode> = self
                    .endpoints
                    .values()
                    .filter(|other| Self::nodes_share_companion_discovery(node, other))
                    .collect();
                let companion_probed_any = peers.iter().any(|p| p.probed_substantively());
                let companion_probed_method =
                    |m: &str| -> bool { peers.iter().any(|p| p.method_probed_substantively(m)) };

                let mut copy = node.clone();
                if copy.origins.is_empty() {
                    copy.origins.push(copy.origin.clone());
                }
                // Strip static `Discovered`-only methods ONLY when substantively probed (never `Soft404`!)
                // on a companion origin or same-batch API-prefixed realization (`#87`, `#89`).
                if !node.probed() {
                    copy.methods.retain(|m, _| {
                        if m == EndpointCoverageNode::DISCOVERED_METHOD {
                            !companion_probed_any
                        } else {
                            !companion_probed_method(m)
                        }
                    });
                    self.prune_resolved_prefixed_shadow_methods(&mut copy);
                    if copy.methods.is_empty() && copy.denied_attempts == 0 {
                        continue;
                    }
                } else {
                    copy.methods.retain(|m, _| {
                        node.method_probed(m)
                            || (m != EndpointCoverageNode::DISCOVERED_METHOD
                                && !companion_probed_method(m))
                    });
                    self.prune_resolved_prefixed_shadow_methods(&mut copy);
                }
                matched.push(copy);
            }
            matched
        } else {
            let all_nodes: Vec<&EndpointCoverageNode> = self.endpoints.values().collect();
            let mut visited = vec![false; all_nodes.len()];
            let mut out = Vec::with_capacity(all_nodes.len());

            for i in 0..all_nodes.len() {
                if visited[i] {
                    continue;
                }
                visited[i] = true;
                let mut component = vec![all_nodes[i]];
                let mut idx = 0usize;
                while idx < component.len() {
                    let cur = component[idx];
                    for j in (i + 1)..all_nodes.len() {
                        if !visited[j] && Self::nodes_share_companion_discovery(cur, all_nodes[j]) {
                            visited[j] = true;
                            component.push(all_nodes[j]);
                        }
                    }
                    idx += 1;
                }
                if component.len() == 1 {
                    let mut single = component[0].clone();
                    let was_probed = single.probed();
                    self.prune_resolved_prefixed_shadow_methods(&mut single);
                    if !was_probed && single.methods.is_empty() && single.denied_attempts == 0 {
                        continue;
                    }
                    out.push(single);
                    continue;
                }
                // Never let a `Soft404`-only probe on one companion origin collapse and hide
                // unprobed `Discovered` siblings when no origin has substantively probed it (`#89`)!
                let any_substantive = component.iter().any(|n| n.probed_substantively());
                let any_soft404_only = component
                    .iter()
                    .any(|n| n.probed() && !n.probed_substantively());
                let any_unprobed = component.iter().any(|n| !n.probed());
                if !any_substantive && any_soft404_only && any_unprobed {
                    for n in component {
                        out.push(n.clone());
                    }
                } else {
                    let primary_substantive =
                        component.iter().copied().find(|n| n.probed_substantively());
                    if let Some(prim) = primary_substantive {
                        component.sort_by_key(|n| !std::ptr::eq(*n, prim));
                    }
                    let mut merged = Self::merge_endpoint_group(&component);
                    let was_probed = merged.probed();
                    self.prune_resolved_prefixed_shadow_methods(&mut merged);
                    if !was_probed && merged.methods.is_empty() && merged.denied_attempts == 0 {
                        continue;
                    }
                    out.push(merged);
                }
            }
            out
        }
    }

    /// Compact coverage brief for planner prompts. Built with no tokens: what is
    /// known but never requested, and what has only ever been exercised under one
    /// identity (so a cross-role comparison was never made). Empty when nothing is
    /// tracked for `focus`.
    pub fn endpoint_coverage_brief(&self, focus: Option<&str>) -> String {
        let nodes = self.effective_endpoint_nodes(focus);
        if nodes.is_empty() {
            return String::new();
        }
        let mut unprobed_templates: Vec<String> = nodes
            .iter()
            .filter(|node| node.unprobed())
            .map(|node| node.path_template.clone())
            .collect();
        unprobed_templates.sort();
        unprobed_templates.dedup();
        let mut unprobed_methods: Vec<(u8, String)> = nodes
            .iter()
            .flat_map(|node| {
                node.unprobed_methods().into_iter().map(move |method| {
                    // Prioritize state-changing write/delete methods ahead of read verbs.
                    let rank = match method.as_str() {
                        "DELETE" => 0,
                        "PATCH" | "PUT" => 1,
                        "POST" => 2,
                        _ => 3,
                    };
                    (rank, format!("{method} {}", node.path_template))
                })
            })
            .collect();
        unprobed_methods.sort();
        unprobed_methods.dedup();
        let mut singles: Vec<(String, &EndpointCoverageNode)> = nodes
            .iter()
            .filter(|node| node.probed())
            .flat_map(|node| {
                node.single_role_vectors()
                    .into_iter()
                    .map(move |(method, vector, roles)| {
                        let label = if vector.is_empty() {
                            format!("{method} {}", node.path_template)
                        } else {
                            format!("{method} {} ({vector})", node.path_template)
                        };
                        (format!("{label} [{roles}]"), node)
                    })
            })
            .collect();
        singles.sort_by(|a, b| a.0.cmp(&b.0));
        let self_reported = nodes
            .iter()
            .filter(|node| node.self_reported_only())
            .count();
        let denied: u32 = nodes.iter().map(|node| node.denied_attempts).sum();

        let mut lines = vec![format!(
            "[ENDPOINT COVERAGE — {} endpoints tracked · {} never requested · {} single-identity only · {denied} refused attempt(s)]",
            nodes.len(),
            unprobed_templates.len(),
            singles.len()
        )];
        if !unprobed_methods.is_empty() {
            let listed: Vec<String> = unprobed_methods
                .iter()
                .take(16)
                .map(|(_, label)| label.clone())
                .collect();
            let extra = unprobed_methods.len().saturating_sub(listed.len());
            lines.push(format!(
                "Unprobed discovered methods (never let GET 404 hide write/delete methods): {}{}",
                listed.join(" · "),
                if extra > 0 {
                    format!(" · (+{extra} more)")
                } else {
                    String::new()
                }
            ));
        }
        if !unprobed_templates.is_empty() {
            let listed: Vec<String> = unprobed_templates.iter().take(16).cloned().collect();
            let extra = unprobed_templates.len().saturating_sub(listed.len());
            lines.push(format!(
                "Never requested (known from bundles/route lists): {}{}",
                listed.join(" · "),
                if extra > 0 {
                    format!(" · (+{extra} more)")
                } else {
                    String::new()
                }
            ));
        }
        if !singles.is_empty() {
            let listed: Vec<String> = singles
                .iter()
                .take(12)
                .map(|(label, _)| label.clone())
                .collect();
            let extra = singles.len().saturating_sub(listed.len());
            lines.push(format!(
                "Single identity only — a cross-role (IDOR/BOLA) comparison was never made: {}{}",
                listed.join(" · "),
                if extra > 0 {
                    format!(" · (+{extra} more)")
                } else {
                    String::new()
                }
            ));
        }
        if self_reported > 0 {
            lines.push(format!(
                "Self-reported only (a script claims these were requested; the runtime never saw them): {self_reported} endpoint(s)"
            ));
        }
        if self.endpoint_nodes_dropped > 0 {
            lines.push(format!(
                "Ledger capacity notice: {} endpoint observation(s) were dropped after hitting node cap.",
                self.endpoint_nodes_dropped
            ));
        }
        lines.join("\n")
    }

    /// Canonicalize a free-form `surface_key` or intent target atom into a deterministic
    /// endpoint-method, endpoint-template, or origin-scope key (`#108` follow-up R1.3 / R3.1).
    ///
    /// Supports both route surfaces (e.g. `"GET http://host:3333/v1/projects/550e8400-e29b-41d4-a716-446655440000"`
    /// -> `"GET http://host:3333/v1/projects/{id}"`, `"/api/orders/42"` -> `"http://host/api/orders/{id}"`)
    /// and origin-wide scopes (`"http://host:3333::cors"` or `"http://host:3333"`).
    pub fn canonicalize_surface_spec(
        &self,
        raw: &str,
        default_origin: Option<&str>,
    ) -> Option<String> {
        let mut s = raw.trim();
        if s.is_empty() || s == "*" {
            return None;
        }
        if let Some((before_hash, _)) = s.split_once('#') {
            let bh = before_hash.trim();
            if !bh.is_empty() {
                s = bh;
            }
        }
        let mut method_opt: Option<String> = None;
        if let Some((verb, rest)) = s.split_once(char::is_whitespace) {
            let v_up = verb.trim().to_ascii_uppercase();
            if matches!(
                v_up.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
                let rest_t = rest.trim();
                if !rest_t.is_empty() {
                    method_opt = Some(v_up);
                    s = rest_t;
                }
            }
        }
        // Origin-scoped syntax `http://host:port::scope` (e.g. `::cors`, `::jwt_authn`).
        if let Some((orig_part, scope_part)) = s.split_once("::") {
            let scope_clean: String = scope_part
                .trim()
                .to_ascii_lowercase()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .take(48)
                .collect();
            if let Some(norm_orig) = crate::model::normalize_web_origin_url(orig_part.trim()) {
                return if scope_clean.is_empty() {
                    Some(norm_orig)
                } else {
                    Some(format!("{norm_orig}::{scope_clean}"))
                };
            }
        }

        let fallback_origin = default_origin
            .and_then(crate::model::normalize_web_origin_url)
            .or_else(|| {
                self.focus_targets
                    .iter()
                    .find_map(|ft| crate::model::normalize_web_origin_url(ft))
            })
            .or_else(|| {
                let mut distinct_origins: BTreeSet<String> =
                    self.endpoints.values().map(|n| n.origin.clone()).collect();
                (distinct_origins.len() == 1).then(|| distinct_origins.pop_first().unwrap())
            });

        let (origin_opt, raw_path) = if s.starts_with("http://") || s.starts_with("https://") {
            let scheme_end = s.find("://")?;
            let after_scheme = &s[scheme_end + 3..];
            let path_start = after_scheme
                .find(['/', '?'])
                .map(|idx| scheme_end + 3 + idx);
            let authority = match path_start {
                Some(idx) => &s[..idx],
                None => s,
            };
            let norm_orig = crate::model::normalize_web_origin_url(authority)?;
            let rest = match path_start {
                Some(idx) => &s[idx..],
                None => "",
            };
            let path_no_q = rest.split('?').next().unwrap_or("");
            (Some(norm_orig), path_no_q.to_string())
        } else if s.starts_with('/') {
            let path_no_q = s.split('?').next().unwrap_or(s);
            (fallback_origin, path_no_q.to_string())
        } else {
            return None;
        };

        let trimmed_path = if raw_path.is_empty() {
            String::new()
        } else if raw_path == "/" {
            "/".to_string()
        } else {
            raw_path.trim_end_matches('/').to_string()
        };

        if trimmed_path.is_empty() || (trimmed_path == "/" && method_opt.is_none()) {
            return origin_opt;
        }

        // Protect verbatim registered static routes (e.g. `/v1/users/me`, `/v1/users/verify-email`)
        // before parameter template folding (`v4.2.2` `P2.1`).
        let mut tmpl = if !trimmed_path.contains('{')
            && let Some(ref orig) = origin_opt
            && let Some(verbatim_node) = self.endpoints.values().find(|n| {
                n.origin.eq_ignore_ascii_case(orig)
                    && n.path_template.eq_ignore_ascii_case(&trimmed_path)
            }) {
            verbatim_node.path_template.clone()
        } else {
            let mut t = crate::model::endpoint_path_template(&trimmed_path);
            if t.len() > 1 {
                t = t.trim_end_matches('/').to_string();
            }
            t
        };
        if let Some(ref orig) = origin_opt {
            let exact_key = format!("{orig}{tmpl}");
            if !self.endpoints.contains_key(&exact_key)
                && let Some(node) = self.endpoints.values().find(|n| {
                    n.origin.eq_ignore_ascii_case(orig)
                        && n.path_template.eq_ignore_ascii_case(&tmpl)
                })
            {
                tmpl = node.path_template.clone();
            }
        }

        Some(match (method_opt, origin_opt) {
            (Some(m), Some(orig)) => format!("{m} {orig}{tmpl}"),
            (Some(m), None) => format!("{m} {tmpl}"),
            (None, Some(orig)) => format!("{orig}{tmpl}"),
            (None, None) => tmpl,
        })
    }

    /// Worker-facing summary matrix of already-probed wire endpoints and recorded risk conclusions
    /// on `focus` / `target_seeds` (`R2.4`), preventing new Workers from re-probing `/v1/users/me`
    /// or repeating already-closed baseline checks across intents.
    pub fn tested_surface_matrix_brief(
        &self,
        focus: Option<&str>,
        target_seeds: &[String],
    ) -> String {
        let nodes = self.effective_endpoint_nodes(focus);
        if nodes.is_empty() {
            return String::new();
        }
        let seed_paths: Vec<String> = target_seeds
            .iter()
            .flat_map(|s| split_target_spec_atoms(s))
            .filter_map(|atom| {
                let norm = normalize_target_spec_atom(atom);
                if norm.starts_with("http://") || norm.starts_with("https://") {
                    let after = &norm[norm.find("://")? + 3..];
                    let idx = after.find('/')?;
                    let p = after[idx..].split('?').next().unwrap_or("");
                    let t = crate::model::endpoint_path_template(p.trim_end_matches('/'));
                    (!t.is_empty() && t != "/").then_some(t)
                } else if norm.starts_with('/') {
                    let p = norm.split('?').next().unwrap_or(norm);
                    let t = crate::model::endpoint_path_template(p.trim_end_matches('/'));
                    (!t.is_empty() && t != "/").then_some(t)
                } else {
                    None
                }
            })
            .collect();

        // Index risk coverage outcomes by normalized path template for O(1) annotation.
        let mut risk_by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for entry in self.risk_coverage.values() {
            let sk = entry.surface_key.trim();
            let path_hint = if let Some(idx) = sk.find("://") {
                let after = &sk[idx + 3..];
                after
                    .find('/')
                    .map(|i| crate::model::endpoint_path_template(after[i..].trim_end_matches('/')))
            } else {
                sk.find('/').map(|idx| {
                    crate::model::endpoint_path_template(sk[idx..].trim_end_matches('/'))
                })
            };
            if let Some(p) = path_hint.filter(|p| !p.is_empty()) {
                let tag = format!("{}={:?}", entry.risk_area, entry.outcome);
                let bucket = risk_by_path.entry(p).or_default();
                if bucket.len() < 4 && !bucket.contains(&tag) {
                    bucket.push(tag);
                }
            }
        }

        let mut rows: Vec<(bool, u64, String)> = Vec::new();
        for node in &nodes {
            let seed_hit = seed_paths.iter().any(|sp| {
                node.path_template == *sp
                    || node.path_template.starts_with(&format!("{sp}/"))
                    || sp.starts_with(&format!("{}/", node.path_template))
            });
            for (method, cov) in &node.methods {
                if method == EndpointCoverageNode::DISCOVERED_METHOD {
                    continue;
                }
                let mut role_map: BTreeMap<String, &crate::model::EndpointRoleOutcome> =
                    BTreeMap::new();
                for vc in cov.vectors.values() {
                    for (role, out) in &vc.roles {
                        if !out.on_wire
                            || matches!(
                                out.signal,
                                EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::Discovered
                            )
                        {
                            continue;
                        }
                        let replace = role_map
                            .get(role)
                            .is_none_or(|prev| out.last_seen_revision >= prev.last_seen_revision);
                        if replace {
                            role_map.insert(role.clone(), out);
                        }
                    }
                }
                if role_map.is_empty() {
                    continue;
                }
                let mut max_rev = 0u64;
                let mut role_parts: Vec<String> = Vec::new();
                for (role, out) in &role_map {
                    max_rev = max_rev.max(out.last_seen_revision);
                    let st_txt = out
                        .status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "ERR".into());
                    let art_txt = out
                        .artifact_hash
                        .as_deref()
                        .filter(|h| h.len() >= 12)
                        .map(|h| format!(" art:{}", &h[..12]))
                        .unwrap_or_default();
                    role_parts.push(format!(
                        "{role}:{st_txt} {:?} x{} r{}{art_txt}",
                        out.signal, out.request_count, out.last_seen_revision
                    ));
                }
                let risk_suffix = risk_by_path
                    .get(&node.path_template)
                    .filter(|v| !v.is_empty())
                    .map(|v| format!(" [risk: {}]", v.join(", ")))
                    .unwrap_or_default();
                rows.push((
                    seed_hit,
                    max_rev,
                    format!(
                        "- {method} {} -> {}{risk_suffix}",
                        node.path_template,
                        role_parts.join(" | ")
                    ),
                ));
            }
        }
        if rows.is_empty() {
            return String::new();
        }
        rows.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut out_lines = vec![
            "[ALREADY PROBED WIRE MATRIX — reuse `art:<12hex>` evidence directly; do not re-send unchanged baseline probes]".to_string(),
        ];
        let mut total_chars = out_lines[0].len();
        let mut shown = 0usize;
        for (_, _, line) in &rows {
            if shown >= 14 || total_chars + line.len() + 1 > 1_800 {
                break;
            }
            total_chars += line.len() + 1;
            out_lines.push(line.clone());
            shown += 1;
        }
        if rows.len() > shown {
            out_lines.push(format!(
                "  (+{} more probed method row(s); call `read_endpoint_coverage(unprobed=false)` if needed)",
                rows.len() - shown
            ));
        }
        out_lines.join("\n")
    }

    /// Return concrete unclosed coverage items (`UNPROBED`, `SINGLE-ROLE`, `FOLLOW-UP`) remaining
    /// on `target_spec`, or `None` when `target_spec` is wildcard/origin-level with no matched
    /// route nodes yet (`R3.5` continuation gate).
    pub fn unclosed_surface_items_for_target(
        &self,
        target_spec: Option<&str>,
    ) -> Option<Vec<String>> {
        let raw = target_spec?.trim();
        if raw.is_empty() || raw == "*" {
            return None;
        }
        let atoms = split_target_spec_atoms(raw);
        if atoms.is_empty() {
            return None;
        }
        let effective_nodes = self.effective_endpoint_nodes(None);
        let has_multi_role = self.live_2xx_auth_roles().len() >= 2
            || self
                .primitives
                .values()
                .filter(|p| {
                    !p.invalidated && p.verified && p.kind.eq_ignore_ascii_case("auth_session")
                })
                .count()
                >= 2;

        let mut matched_any_route = false;
        let mut remaining: Vec<String> = Vec::new();

        for atom in atoms {
            let mut explicit_method: Option<String> = None;
            let trimmed_atom = atom.trim();
            if let Some((verb, _)) = trimmed_atom.split_once(char::is_whitespace) {
                let v_up = verb.to_ascii_uppercase();
                if matches!(
                    v_up.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                ) {
                    explicit_method = Some(v_up);
                }
            }
            let norm = normalize_target_spec_atom(trimmed_atom);
            let (orig_opt, path_opt) = if norm.starts_with("http://")
                || norm.starts_with("https://")
            {
                let Some(scheme_end) = norm.find("://") else {
                    continue;
                };
                let after = &norm[scheme_end + 3..];
                if let Some(slash_idx) = after.find('/') {
                    let orig =
                        crate::model::normalize_web_origin_url(&norm[..scheme_end + 3 + slash_idx]);
                    let p = after[slash_idx..].split('?').next().unwrap_or("");
                    let t = crate::model::endpoint_path_template(p.trim_end_matches('/'));
                    (orig, (!t.is_empty() && t != "/").then_some(t))
                } else {
                    (crate::model::normalize_web_origin_url(norm), None)
                }
            } else if norm.starts_with('/') {
                let p = norm.split('?').next().unwrap_or(norm);
                let t = crate::model::endpoint_path_template(p.trim_end_matches('/'));
                (None, (!t.is_empty() && t != "/").then_some(t))
            } else {
                continue;
            };

            let Some(target_tmpl) = path_opt else {
                // Origin-wide intent target without a specific route template: leave open-ended.
                return None;
            };

            for node in &effective_nodes {
                if let Some(ref orig) = orig_opt
                    && !node.origin.eq_ignore_ascii_case(orig)
                    && !node.origins.iter().any(|o| o.eq_ignore_ascii_case(orig))
                    && !Self::origins_can_pair_as_companion(&node.origin, orig)
                {
                    continue;
                }
                let path_matches = node.path_template == target_tmpl
                    || node.path_template.starts_with(&format!("{target_tmpl}/"));
                if !path_matches {
                    continue;
                }
                matched_any_route = true;
                if let Some(ref m_req) = explicit_method {
                    if !node.method_probed(m_req) {
                        let item = format!("UNPROBED {m_req} {}", node.path_template);
                        if !remaining.contains(&item) {
                            remaining.push(item);
                        }
                    }
                } else {
                    if node.unprobed() {
                        let item = format!("UNPROBED {}", node.path_template);
                        if !remaining.contains(&item) {
                            remaining.push(item);
                        }
                    }
                    for um in node.unprobed_methods() {
                        let item = format!("UNPROBED {um} {}", node.path_template);
                        if !remaining.contains(&item) {
                            remaining.push(item);
                        }
                    }
                }
                if has_multi_role {
                    for (m, _vec, roles) in node.single_role_vectors() {
                        if explicit_method.as_deref().is_some_and(|em| em != m) {
                            continue;
                        }
                        if looks_like_api_or_data_route(&node.path_template, &m, &node.methods[&m])
                            && !self.surface_has_settled_idor_bac(node, &node.origin, &m)
                        {
                            let item = format!("SINGLE-ROLE {m} {} [{roles}]", node.path_template);
                            if !remaining.contains(&item) {
                                remaining.push(item);
                            }
                        }
                    }
                }
                for rc in self.risk_coverage.values() {
                    if rc.outcome == RiskCoverageOutcome::NeedsFollowUp
                        && rc.surface_key.contains(&node.path_template)
                    {
                        let item = format!("FOLLOW-UP {} on {}", rc.risk_area, node.path_template);
                        if !remaining.contains(&item) {
                            remaining.push(item);
                        }
                    }
                }
            }
        }

        matched_any_route.then_some(remaining)
    }

    /// Paged, filtered view of the endpoint coverage ledger for the console and
    /// `read_endpoint_coverage`.
    pub fn endpoint_coverage_view(&self, filter: &EndpointCoverageFilter) -> EndpointCoverageView {
        let base_nodes = self.effective_endpoint_nodes(filter.origin.as_deref());
        let all_effective = if filter.origin.is_none() {
            base_nodes.clone()
        } else {
            self.effective_endpoint_nodes(None)
        };
        let mut nodes: Vec<EndpointCoverageNode> = base_nodes
            .into_iter()
            .filter(|node| !filter.unprobed_only || node.unprobed())
            .filter(|node| !filter.unprobed_methods_only || !node.unprobed_methods().is_empty())
            .filter(|node| !filter.single_role_only || (!node.single_role_vectors().is_empty()))
            .filter(|node| !filter.self_reported_only || node.self_reported_only())
            .collect();
        let matched_total = nodes.len();
        nodes.sort_by(|a, b| {
            a.path_template
                .cmp(&b.path_template)
                .then_with(|| a.origin.cmp(&b.origin))
        });
        nodes.truncate(if filter.limit == 0 {
            100
        } else {
            filter.limit.min(500)
        });
        EndpointCoverageView {
            case_id: self.case_id.clone(),
            revision: self.revision,
            total: all_effective.len(),
            matched_total,
            dropped_nodes: self.endpoint_nodes_dropped,
            unprobed: all_effective.iter().filter(|node| node.unprobed()).count(),
            unprobed_methods: all_effective
                .iter()
                .filter(|node| !node.unprobed_methods().is_empty())
                .count(),
            single_role: all_effective
                .iter()
                .filter(|node| !node.single_role_vectors().is_empty())
                .count(),
            self_reported_only: all_effective
                .iter()
                .filter(|node| node.self_reported_only())
                .count(),
            denied_attempts: all_effective.iter().map(|node| node.denied_attempts).sum(),
            endpoints: nodes,
        }
    }

    /// Compact `< 50`-line 3-tier War-Board summary injected into Lead & Strategist deltas:
    /// displays DAG-ready vs Blocked/Parked Intents (with live Best-First Search scores),
    /// Open/Bridged Gaps, Primitives, and 1-sentence worker `outcome_summary` + `artifact:<hash>` pointers.
    pub fn war_board_summary(&self) -> String {
        let mut lines = Vec::new();
        let mut active: Vec<&Intent> = self
            .intents
            .values()
            .filter(|i| {
                matches!(
                    i.status,
                    IntentStatus::Open
                        | IntentStatus::Claimed
                        | IntentStatus::Parked
                        | IntentStatus::HoldDeferred
                )
            })
            .collect();
        active.sort_by(|a, b| {
            self.intent_search_score(b)
                .cmp(&self.intent_search_score(a))
                .then_with(|| a.id.cmp(&b.id))
        });

        let exhausted_recent: Vec<&Intent> = {
            let mut v: Vec<&Intent> = self
                .intents
                .values()
                .filter(|i| i.status == IntentStatus::Exhausted)
                .collect();
            v.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
            v.truncate(8);
            v
        };

        let completed_recent: Vec<&Intent> = {
            let mut v: Vec<&Intent> = self
                .intents
                .values()
                .filter(|i| i.status == IntentStatus::Completed && i.outcome_summary.is_some())
                .collect();
            v.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
            v.truncate(8);
            v
        };

        lines.push(format!(
            "[LIVE ATTACK GRAPH WAR-BOARD · r{} · Findings={} · Primitives={} · Gaps={} · Active/Parked={} · Exhausted={}]",
            self.revision,
            self.findings.len(),
            self.primitives.len(),
            self.gaps.len(),
            active.len(),
            exhausted_recent.len()
        ));

        let active_findings: Vec<&crate::Finding> = self
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .collect();
        if !active_findings.is_empty() {
            lines.push(
                "Registered Findings (ALREADY ON LEDGER — do NOT re-propose duplicates under a new ID!):"
                    .into(),
            );
            for f in active_findings.into_iter().take(24) {
                let mut meta_parts = Vec::new();
                if let Some(ref rck) = f.root_cause_key {
                    meta_parts.push(format!("rck={rck}"));
                }
                if !f.primitive_ids.is_empty() {
                    let p_list: Vec<&str> =
                        f.primitive_ids.iter().take(3).map(String::as_str).collect();
                    meta_parts.push(format!("prims=[{}]", p_list.join(",")));
                }
                if !f.instances.is_empty() {
                    meta_parts.push(format!("+{} instances", f.instances.len()));
                }
                let meta_suffix = if meta_parts.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", meta_parts.join(", "))
                };
                lines.push(format!(
                    "- [{:?} | {:?} | {:?} | {:?}] `{}` on `{}`{}: {}",
                    f.status,
                    f.severity_candidate,
                    f.class,
                    f.granularity,
                    f.id,
                    f.target,
                    meta_suffix,
                    clip_utf8(&f.title, 90)
                ));
            }
        }

        let unresolved_deferrals: Vec<&crate::model::DeferredDirection> = self
            .deferred_directions
            .values()
            .filter(|d| !d.resolved)
            .collect();
        if !unresolved_deferrals.is_empty() {
            lines.push(
                "Deferred / Stalled Directions (MUST be disclosed in Lead sitreps; confirm with Operator to resume or drop):"
                    .into(),
            );
            for d in unresolved_deferrals.into_iter().take(12) {
                lines.push(format!(
                    "- [{}] `{}` — {}: {} (scope: {})",
                    d.kind.as_str(),
                    d.id,
                    clip_utf8(&d.workstream, 80),
                    clip_utf8(&d.reason, 100),
                    clip_utf8(&d.affected_scope, 80),
                ));
            }
        }

        if !active.is_empty() {
            lines.push("Frontier Intents (ranked by Best-First Graph Search score):".into());
            for i in active.iter().take(12) {
                let ready = self.is_intent_dag_ready(i);
                let state_tag = match i.status {
                    IntentStatus::Claimed => {
                        format!("CLAIMED({})", i.claimed_by.as_deref().unwrap_or("?"))
                    }
                    IntentStatus::Parked => format!("PARKED(needs={:?})", i.required_capabilities),
                    IntentStatus::HoldDeferred => match i.hold_reason.as_deref() {
                        Some(reason) if !reason.trim().is_empty() => {
                            format!("HOLD_DEFERRED({})", clip_utf8(reason.trim(), 60))
                        }
                        _ if i.deferred_by_focus => "HOLD_DEFERRED(focus)".to_string(),
                        _ => "HOLD_DEFERRED".to_string(),
                    },
                    IntentStatus::Open if self.is_intent_out_of_focus(i) => {
                        "OUT_OF_FOCUS".to_string()
                    }
                    IntentStatus::Open if !ready => format!(
                        "DAG_BLOCKED(deps={:?}, caps={:?})",
                        i.depends_on_intent_ids, i.required_capabilities
                    ),
                    _ => "READY".to_string(),
                };
                lines.push(format!(
                    "- [score={} | T{} | {}] `{}` ({:?} on {:?}): {}",
                    self.intent_search_score(i),
                    if i.escalation_tier >= 2 { 2 } else { 1 },
                    state_tag,
                    i.id,
                    i.kind,
                    i.target,
                    clip_utf8(&i.title, 90)
                ));
            }
        }

        if !exhausted_recent.is_empty() {
            lines.push(
                "Exhausted Intents (cut off by turn budget — ONLY dispatch a continuation intent when `[UNCLOSED: ...]` items remain or a new Primitive/mechanism unlocked):"
                    .into(),
            );
            for ex in exhausted_recent {
                let coverage_tag = match self.unclosed_surface_items_for_target(ex.target.as_deref())
                {
                    Some(rem) if rem.is_empty() => {
                        " [SURFACE COVERED — 0 unprobed methods/follow-ups remain; DO NOT re-dispatch without new Primitive/mechanism]"
                            .to_string()
                    }
                    Some(rem) => {
                        let preview: Vec<String> = rem.iter().take(4).cloned().collect();
                        let extra = rem.len().saturating_sub(preview.len());
                        let suffix = if extra > 0 {
                            format!(" (+{extra} more)")
                        } else {
                            String::new()
                        };
                        format!(" [UNCLOSED: {}{suffix}]", preview.join("; "))
                    }
                    None => String::new(),
                };
                lines.push(format!(
                    "- [EXHAUSTED] `{}` (on {:?}){}: {} -> checkpoint: {}",
                    ex.id,
                    ex.target,
                    coverage_tag,
                    clip_utf8(&ex.title, 70),
                    clip_utf8(
                        ex.outcome_summary
                            .as_deref()
                            .unwrap_or("partial progress saved"),
                        160
                    )
                ));
            }
        }

        if !self.gaps.is_empty() {
            lines.push("Capability Gaps:".into());
            for g in self.gaps.values().take(8) {
                lines.push(format!(
                    "- [{:?}] `{}` on `{}` needs `{}` (bridged_by={:?})",
                    g.status, g.id, g.target, g.required_capability, g.bridged_by_primitive_ids
                ));
            }
        }

        if !completed_recent.is_empty() {
            lines.push(
                "Recent Completed Intent Takeaways (drill down via fs_read(\"artifact:<hash>\")):"
                    .into(),
            );
            for c in completed_recent {
                let arts: Vec<&str> = c
                    .evidence_artifact_hashes
                    .iter()
                    .take(2)
                    .map(|s| s.as_str())
                    .collect();
                lines.push(format!(
                    "- `{}`: {} (artifacts={:?})",
                    c.id,
                    clip_utf8(c.outcome_summary.as_deref().unwrap_or(""), 160),
                    arts
                ));
            }
        }

        lines.join("\n")
    }
}
