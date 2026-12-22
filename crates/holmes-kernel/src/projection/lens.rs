use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::events_view::clip_utf8;
use crate::cognition::{
    CognitionNote, DeadEnd, Gap, GapStatus, Goal, Hypothesis, HypothesisStatus,
    ImplementationAssumption, Intent, IntentStatus, Invariant, NoteKind, Primitive, ProductModel,
    SettlementVerdict, StaleReference,
};
use crate::model::{
    CaseOperationalState, CrystallizedTool, DiscoveredAsset, FindingStatus, TargetSpec,
    host_matches_domain_rule,
};
use crate::state::CaseState;

const MAX_BB_GOALS: usize = 20;
const MAX_BB_MODELS: usize = 15;
const MAX_BB_INVARIANTS: usize = 30;
const MAX_BB_ASSUMPTIONS: usize = 30;
const MAX_BB_HYPOTHESES: usize = 30;
const MAX_BB_INTENTS: usize = 40;
const MAX_BB_PRIMITIVES: usize = 40;
const MAX_BB_GAPS: usize = 30;
const MAX_BB_DEAD_ENDS: usize = 40;
const MAX_BB_TOOLS: usize = 25;
const MAX_BB_HINTS: usize = 20;
const MAX_BB_STALE: usize = 30;

fn push_repo_plus_atoms<'a>(raw: &'a str, out: &mut Vec<&'a str>) {
    let t = raw.trim();
    if t.is_empty() {
        return;
    }
    let starts_repo = t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("repo:"));
    if !starts_repo || !t.contains('+') {
        out.push(t);
        return;
    }
    let bytes = t.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'+'
            && t.get(i + 1..i + 6)
                .is_some_and(|p| p.eq_ignore_ascii_case("repo:"))
        {
            let seg = t[start..i].trim();
            if !seg.is_empty() {
                out.push(seg);
            }
            start = i + 1;
            i += 6;
            continue;
        }
        i += 1;
    }
    let tail = t[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
}

/// Split a potentially composite target expression (e.g. `"http://127.0.0.1:3333, http://127.0.0.1:18080"`,
/// `"https://fe.acme.test | https://api.acme.test"`, or `"repo:a/x.php + repo:b/y.php"`) into
/// non-empty trimmed target atoms.
pub fn split_target_spec_atoms(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for part in raw.split([',', ';']) {
        for pipe_sub in part.split(" | ") {
            for plus_sub in pipe_sub.split(" + ") {
                push_repo_plus_atoms(plus_sub, &mut out);
            }
        }
    }
    out
}

/// Parse a `repo:<repo_id>[/rel_path[:line[-line]]]` target atom, stripping optional trailing prose
/// annotations (such as whitespace, parenthesized file lists, or `+` suffixes).
/// Returns `(repo_id, rel_path)` where `rel_path` is empty for whole-repository targets.
pub fn parse_repo_target_atom(raw: &str) -> Option<(&str, &str)> {
    let s = raw.trim();
    let rest = if s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("repo:")) {
        &s[5..]
    } else {
        return None;
    };
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let token_end = rest
        .find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '(' | ')' | '+' | ',' | ';' | '|' | '#' | '"' | '\'' | '`'
                )
        })
        .unwrap_or(rest.len());
    let token = &rest[..token_end];
    let (raw_id, raw_rel) = match token.split_once('/') {
        Some((id, rel)) => (id, rel),
        None => (token, ""),
    };
    let repo_id = raw_id.trim();
    if repo_id.is_empty()
        || repo_id == "."
        || repo_id == ".."
        || repo_id.contains('\\')
        || repo_id.contains(':')
    {
        return None;
    }
    let rel_no_line = match raw_rel.rsplit_once(':') {
        Some((before, after))
            if !after.is_empty() && after.chars().all(|c| c.is_ascii_digit() || c == '-') =>
        {
            before
        }
        _ => raw_rel,
    };
    let rel_path = rel_no_line.trim_matches('/');
    Some((repo_id, rel_path))
}

/// True when `cand_rel` lies at or beneath `focus_rel` on a `/`-separated POSIX path boundary
/// (rejecting `..` traversal segments when `focus_rel` narrows below the repository root).
pub(crate) fn repo_rel_path_within(cand_rel: &str, focus_rel: &str) -> bool {
    let ft = focus_rel.trim_matches('/');
    if ft.is_empty() {
        return true;
    }
    let cand = cand_rel.trim_matches('/');
    if cand.is_empty() || cand.split('/').any(|seg| seg == "..") {
        return false;
    }
    cand.eq_ignore_ascii_case(ft)
        || (cand.len() > ft.len()
            && cand.as_bytes()[ft.len()] == b'/'
            && cand
                .get(..ft.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(ft)))
}

/// Canonicalize a single target atom by stripping optional leading HTTP method qualifiers
/// (e.g. `"DELETE http://127.0.0.1:3333/v1/templates/{id}#idor_bac"` -> `"http://127.0.0.1:3333/v1/templates/{id}"`),
/// optional `#...` risk-cell / fragment suffixes, and trailing slashes.
pub fn normalize_target_spec_atom(raw: &str) -> &str {
    let mut s = raw.trim();
    if let Some((verb, rest)) = s.split_once(char::is_whitespace)
        && matches!(
            verb.to_ascii_uppercase().as_str(),
            "GET"
                | "POST"
                | "PUT"
                | "PATCH"
                | "DELETE"
                | "HEAD"
                | "OPTIONS"
                | "TRACE"
                | "CONNECT"
                | "*"
        )
    {
        let rest_trimmed = rest.trim_start();
        if !rest_trimmed.is_empty() {
            s = rest_trimmed;
        }
    }
    if let Some((before_hash, _)) = s.split_once('#') {
        let bh = before_hash.trim_end();
        if !bh.is_empty() {
            s = bh;
        }
    }
    s.trim_end_matches('/')
}

pub(crate) fn parse_http_url_host_port(s: &str) -> Option<(String, Option<u16>, Option<u16>)> {
    if !(s.starts_with("http://") || s.starts_with("https://")) {
        return None;
    }
    if let Ok(u) = Url::parse(s)
        && let Some(h) = u.host_str()
    {
        let host = h
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !host.is_empty() {
            return Some((host, u.port(), u.port_or_known_default()));
        }
    }
    // Fallback when path template contains unescaped placeholders like `{id}`, `<uuid>`, or `*`:
    // parse `scheme://authority` up to the first path/query delimiter after `://`.
    let scheme_end = s.find("://")?;
    let after_scheme = &s[scheme_end + 3..];
    let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let origin_only = &s[..scheme_end + 3 + authority_end];
    let u = Url::parse(origin_only).ok()?;
    let host = u
        .host_str()?
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((host, u.port(), u.port_or_known_default()))
}

fn parse_target_host_port(raw: &str) -> Option<(String, Option<u16>)> {
    let s = normalize_target_spec_atom(raw);
    let s = s.strip_prefix("origin:").unwrap_or(s).trim();
    let s = s.strip_prefix("host:").unwrap_or(s).trim();
    if s.is_empty() {
        return None;
    }
    if let Some((host, _, eff_port)) = parse_http_url_host_port(s) {
        return Some((host, eff_port));
    }
    if s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with("repo:")
        || s.starts_with("binary:")
        || s.starts_with("lab:")
        || s.starts_with("org:")
        || s.starts_with("*.")
        || s.starts_with('/')
    {
        return None;
    }
    // Support schemeless `app.acme.test/api/x` or `app.acme.test:8443/api/x` (`#58`),
    // while excluding CIDR blocks like `10.0.0.0/24`.
    let authority = if let Some((head, tail)) = s.split_once('/') {
        if head.parse::<std::net::IpAddr>().is_ok() && tail.parse::<u8>().is_ok() {
            return None;
        }
        head
    } else {
        s
    };
    if authority.is_empty() || authority.chars().any(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = rest[..end].to_ascii_lowercase();
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        return Some((host, port));
    }
    if let Some((h, p)) = authority.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((h.to_ascii_lowercase(), Some(port)));
    }
    Some((authority.to_ascii_lowercase(), None))
}

fn primitive_matches_single_intent_target(
    pt: &str,
    it_raw: &str,
    targets: &BTreeMap<String, TargetSpec>,
    consolidated_hosts: &BTreeSet<String>,
) -> bool {
    let it = normalize_target_spec_atom(it_raw);
    if pt.is_empty() || pt == "*" || it.is_empty() || it == "*" {
        return true;
    }
    if single_targets_match(pt, it, consolidated_hosts) {
        return true;
    }
    let intent_hp = parse_target_host_port(it).or_else(|| {
        targets
            .get(it)
            .and_then(|spec| spec.primary_host().map(|h| (h, None)))
    });
    let pt_no_prefix = pt.strip_prefix("wildcard:").unwrap_or(pt);
    let pt_no_prefix = pt_no_prefix.strip_prefix("cidr:").unwrap_or(pt_no_prefix);
    if let Some(spec) = targets.get(pt).or_else(|| targets.get(pt_no_prefix)) {
        match spec {
            TargetSpec::Organization { .. } => {
                // Organization-level shared primitives apply across the Case's network scope.
                if intent_hp.is_some()
                    || targets.get(it).is_some_and(|t| {
                        t.is_network_target() || matches!(t, TargetSpec::Organization { .. })
                    })
                {
                    return true;
                }
            }
            _ => {
                if let Some((ref ih, ip)) = intent_hp
                    && spec.matches_network(ih, ip)
                {
                    return true;
                }
            }
        }
    }
    if let Some((ref ih, _)) = intent_hp {
        if pt_no_prefix.starts_with("*.") && host_matches_domain_rule(ih, pt_no_prefix) {
            let excluded = targets.values().any(|spec| spec.excludes_host(ih));
            if !excluded {
                return true;
            }
        }
        if let Some(cookie_dom) = pt_no_prefix.strip_prefix('.')
            && !cookie_dom.is_empty()
            && (ih == &cookie_dom.to_ascii_lowercase()
                || host_matches_domain_rule(ih, &format!("*.{}", cookie_dom.to_ascii_lowercase())))
        {
            return true;
        }
    }
    false
}

/// Scope-aware compatibility check between a `Primitive.target` and an `Intent.target` (`#58`):
/// a primitive scoped to `*.acme.test`, `.acme.test`, `org:...`, or a CIDR block satisfies intents
/// targeting concrete origins (`https://app.acme.test`), verb-qualified surfaces
/// (`GET https://app.acme.test/v1/items`), or multi-origin sets within that Scope!
pub(crate) fn primitive_matches_intent_target(
    prim_target: &str,
    intent_target: &str,
    targets: &BTreeMap<String, TargetSpec>,
    consolidated_hosts: &BTreeSet<String>,
) -> bool {
    let pt = normalize_target_spec_atom(prim_target);
    let it_trimmed = intent_target.trim().trim_end_matches('/');
    if pt.is_empty() || pt == "*" || it_trimmed.is_empty() || it_trimmed == "*" {
        return true;
    }
    let atoms = split_target_spec_atoms(intent_target);
    if atoms.is_empty() {
        return true;
    }
    atoms
        .into_iter()
        .any(|atom| primitive_matches_single_intent_target(pt, atom, targets, consolidated_hosts))
}

fn has_explicit_url_port(raw: &str) -> bool {
    let s = normalize_target_spec_atom(raw);
    let s = s.strip_prefix("origin:").unwrap_or(s).trim();
    parse_http_url_host_port(s)
        .and_then(|(_, exp_port, _)| exp_port)
        .is_some()
}

fn single_targets_match(
    cand_raw: &str,
    focus_raw: &str,
    consolidated_hosts: &BTreeSet<String>,
) -> bool {
    let focus_trim = normalize_target_spec_atom(focus_raw);
    if focus_trim.is_empty() || focus_trim == "*" {
        return true;
    }
    let cand_trim = normalize_target_spec_atom(cand_raw);
    if cand_trim.eq_ignore_ascii_case(focus_trim) {
        return true;
    }
    if let (Some((cid, crel)), Some((fid, frel))) = (
        parse_repo_target_atom(cand_trim),
        parse_repo_target_atom(focus_trim),
    ) && cid.eq_ignore_ascii_case(fid)
        && (repo_rel_path_within(crel, frel) || repo_rel_path_within(frel, crel))
    {
        return true;
    }
    if let (Some((h1, p1)), Some((h2, p2))) = (
        parse_target_host_port(cand_trim),
        parse_target_host_port(focus_trim),
    ) {
        if h1 != h2 {
            return false;
        }
        if p1.is_none() || p2.is_none() || p1 == p2 {
            return true;
        }
        // Match `WebOrigin::matches_network`: a default-port web origin (`https://app.example.com`)
        // authorizes both 80 and 443 on the same host unless both sides specify explicit distinct ports.
        if matches!((p1, p2), (Some(80 | 443), Some(80 | 443)))
            && (!has_explicit_url_port(cand_trim) || !has_explicit_url_port(focus_trim))
        {
            return true;
        }
        if consolidated_hosts.contains(&h1) {
            return true;
        }
    }
    false
}

pub(crate) fn targets_match(
    candidate: &str,
    focus: &str,
    consolidated_hosts: &BTreeSet<String>,
) -> bool {
    let focus_trim = focus.trim().trim_end_matches('/');
    if focus_trim.is_empty() || focus_trim == "*" {
        return true;
    }
    let focus_atoms = split_target_spec_atoms(focus);
    if focus_atoms.is_empty() {
        return true;
    }
    let cand_atoms = split_target_spec_atoms(candidate);
    if cand_atoms.is_empty() {
        return false;
    }
    focus_atoms.iter().any(|fa| {
        cand_atoms
            .iter()
            .any(|ca| single_targets_match(ca, fa, consolidated_hosts))
    })
}

/// Minimal session-resume anchor injected after context compaction or agent restart.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AnchorView {
    pub case_id: String,
    pub objective: String,
    pub revision: u64,
    pub head_hash: String,
    pub operational_state: CaseOperationalState,
    pub targets: Vec<String>,
    pub pending_approvals: usize,
    #[serde(default)]
    pub pending_operator_actions: usize,
    pub open_intents: usize,
    pub open_gaps: usize,
    pub stale_references: usize,
    pub findings_summary: String,
}

/// Compact global cognitive blackboard for Lead & Async Strategist.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BlackboardView {
    pub anchor: AnchorView,
    pub goals: Vec<Goal>,
    pub product_models: Vec<ProductModel>,
    pub invariants: Vec<Invariant>,
    pub assumptions: Vec<ImplementationAssumption>,
    pub active_hypotheses: Vec<Hypothesis>,
    pub open_intents: Vec<Intent>,
    pub primitives: Vec<Primitive>,
    pub open_gaps: Vec<Gap>,
    pub dead_ends: Vec<DeadEnd>,
    pub crystallized_tools: Vec<CrystallizedTool>,
    pub operator_hints: Vec<CognitionNote>,
    pub stale_references: Vec<StaleReference>,
}

/// Gen-3/4 per-Worker focused context projection: feeds ONLY the target
/// neighborhood relevant to a worker's active task (cuts token bloat 70–80%).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ScopedContextLens {
    pub case_id: String,
    pub objective: String,
    pub revision: u64,
    pub focus_target: String,
    pub product_models: Vec<ProductModel>,
    pub invariants: Vec<Invariant>,
    pub assumptions: Vec<ImplementationAssumption>,
    pub related_hypotheses: Vec<Hypothesis>,
    pub relevant_primitives: Vec<Primitive>,
    pub open_gaps: Vec<Gap>,
    pub dead_ends: Vec<DeadEnd>,
    pub available_tools: Vec<CrystallizedTool>,
    pub operator_hints: Vec<CognitionNote>,
    pub stale_references: Vec<StaleReference>,
    #[serde(default)]
    pub goals: Vec<Goal>,
    #[serde(default)]
    pub discovered_assets: Vec<DiscoveredAsset>,
    #[serde(default)]
    pub osint_allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_guard_mechanisms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub architecture_contracts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub live_env_status: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modeling_takeaways: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_pinned_recon: Option<String>,
    /// Vault-safe `<= 1.5 KiB` parameter/fixture/schema slice (`v4.5` Wave 1C).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_dataflow_slice: Option<crate::dataflow::TypedDataflowSlice>,
    /// Compact summary of concurrently `Claimed` sibling intents on overlapping targets (`v4.5` Wave 1C).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inflight_sibling_intents: Vec<String>,
}

impl CaseState {
    pub fn anchor_view(&self) -> AnchorView {
        let verified = self
            .findings
            .values()
            .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
            .count();
        let signed = self
            .findings
            .values()
            .filter(|f| f.status == FindingStatus::Signed)
            .count();
        AnchorView {
            case_id: self.case_id.clone(),
            objective: self.objective.clone(),
            revision: self.revision,
            head_hash: self.head_hash.clone(),
            operational_state: self.operational_state,
            targets: self.targets.keys().cloned().collect(),
            pending_approvals: self.pending_approvals_count(),
            pending_operator_actions: self.pending_operator_actions_count(),
            open_intents: self.open_intents_count(),
            open_gaps: self
                .gaps
                .values()
                .filter(|g| g.status == GapStatus::Open)
                .count(),
            stale_references: self.stale_references().len(),
            findings_summary: format!(
                "{} total ({verified} verified, {signed} signed)",
                self.findings.len()
            ),
        }
    }

    pub(crate) fn consolidated_host_set(&self) -> BTreeSet<String> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for target in self.targets.values() {
            if let TargetSpec::HostPort { host, .. } = target {
                let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
                *counts.entry(h).or_default() += 1;
            }
        }
        counts
            .into_iter()
            .filter_map(|(h, c)| (c > 1).then_some(h))
            .collect()
    }

    pub fn blackboard_view(&self) -> BlackboardView {
        let mut goals: Vec<Goal> = self.goals.values().cloned().collect();
        goals.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.updated_at_revision.cmp(&a.updated_at_revision))
        });
        goals.truncate(MAX_BB_GOALS);

        let mut product_models: Vec<ProductModel> = self
            .product_models
            .values()
            .filter_map(|v| v.current().cloned())
            .collect();
        product_models.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        product_models.truncate(MAX_BB_MODELS);

        let mut invariants: Vec<Invariant> = self
            .invariants
            .values()
            .filter_map(|v| v.current().cloned())
            .collect();
        invariants.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        invariants.truncate(MAX_BB_INVARIANTS);

        let mut assumptions: Vec<ImplementationAssumption> = self
            .assumptions
            .values()
            .filter_map(|v| v.current().cloned())
            .collect();
        assumptions.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        assumptions.truncate(MAX_BB_ASSUMPTIONS);

        let mut active_hypotheses: Vec<Hypothesis> = self
            .hypotheses
            .values()
            .filter(|h| {
                !matches!(
                    h.status,
                    HypothesisStatus::Refuted | HypothesisStatus::DeadEnd
                )
            })
            .cloned()
            .collect();
        active_hypotheses.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        active_hypotheses.truncate(MAX_BB_HYPOTHESES);

        let mut open_intents: Vec<Intent> = self
            .intents
            .values()
            .filter(|i| {
                matches!(
                    i.status,
                    IntentStatus::Open
                        | IntentStatus::Claimed
                        | IntentStatus::Parked
                        | IntentStatus::HoldDeferred
                        | IntentStatus::Exhausted
                )
            })
            .cloned()
            .collect();
        open_intents.sort_by(|a, b| {
            self.intent_search_score(b)
                .cmp(&self.intent_search_score(a))
                .then_with(|| a.id.cmp(&b.id))
        });
        open_intents.truncate(MAX_BB_INTENTS);

        let mut primitives: Vec<Primitive> = self.primitives.values().cloned().collect();
        primitives.sort_by(|a, b| {
            b.verified
                .cmp(&a.verified)
                .then_with(|| b.recorded_at_revision.cmp(&a.recorded_at_revision))
        });
        primitives.truncate(MAX_BB_PRIMITIVES);

        let mut open_gaps: Vec<Gap> = self
            .gaps
            .values()
            .filter(|g| g.status == GapStatus::Open)
            .cloned()
            .collect();
        open_gaps.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        open_gaps.truncate(MAX_BB_GAPS);

        let mut dead_ends: Vec<DeadEnd> = self.dead_ends.values().cloned().collect();
        dead_ends.sort_by(|a, b| b.recorded_at_revision.cmp(&a.recorded_at_revision));
        dead_ends.truncate(MAX_BB_DEAD_ENDS);

        let mut crystallized_tools: Vec<CrystallizedTool> =
            self.crystallized_tools.values().cloned().collect();
        crystallized_tools.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        crystallized_tools.truncate(MAX_BB_TOOLS);

        let mut operator_hints: Vec<CognitionNote> = self
            .notes
            .values()
            .filter(|n| n.kind == NoteKind::OperatorHint && !n.id.starts_with("note-op-recon"))
            .cloned()
            .collect();
        operator_hints.sort_by(|a, b| b.recorded_at_revision.cmp(&a.recorded_at_revision));
        operator_hints.truncate(MAX_BB_HINTS);

        let mut stale_references = self.stale_references();
        stale_references.truncate(MAX_BB_STALE);

        BlackboardView {
            anchor: self.anchor_view(),
            goals,
            product_models,
            invariants,
            assumptions,
            active_hypotheses,
            open_intents,
            primitives,
            open_gaps,
            dead_ends,
            crystallized_tools,
            operator_hints,
            stale_references,
        }
    }

    /// Build a focused neighborhood lens for a worker operating on `focus_target`.
    /// Normalizes equivalent host/scheme/port representations (e.g. `http://10.0.0.1` <-> `10.0.0.1:80`
    /// <-> `10.0.0.1`, plus consolidated multi-port hosts) and supports `*` / empty wildcard fallback.
    pub fn scoped_lens(&self, focus_target: &str) -> ScopedContextLens {
        self.scoped_lens_for_intent(focus_target, None, false)
    }

    /// Build a focused neighborhood lens for a Worker operating on `focus_target`, optionally
    /// prioritizing `modeling_takeaways` matching `domain_cell_or_path_hint` and isolating
    /// `taint_carrying` notes from untainted Workers (`v4.4` `A7`).
    pub fn scoped_lens_for_intent(
        &self,
        focus_target: &str,
        domain_cell_or_path_hint: Option<&str>,
        include_tainted_notes: bool,
    ) -> ScopedContextLens {
        let consolidated = self.consolidated_host_set();
        let matches_focus = |t: &str| targets_match(t, focus_target, &consolidated);

        let mut stale: Vec<StaleReference> = self
            .stale_references()
            .into_iter()
            .filter(|s| {
                self.invariants
                    .get(&s.owner_id)
                    .is_some_and(|i| matches_focus(&i.target))
                    || self
                        .assumptions
                        .get(&s.owner_id)
                        .is_some_and(|a| matches_focus(&a.target))
                    || self
                        .hypotheses
                        .get(&s.owner_id)
                        .is_some_and(|h| matches_focus(&h.target))
            })
            .collect();
        stale.truncate(MAX_BB_STALE);

        let mut product_models: Vec<ProductModel> = self
            .product_models
            .values()
            .filter(|v| matches_focus(&v.target))
            .filter_map(|v| v.current().cloned())
            .collect();
        product_models.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        product_models.truncate(MAX_BB_MODELS);

        let mut invariants: Vec<Invariant> = self
            .invariants
            .values()
            .filter(|v| matches_focus(&v.target))
            .filter_map(|v| v.current().cloned())
            .collect();
        invariants.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        invariants.truncate(MAX_BB_INVARIANTS);

        let mut assumptions: Vec<ImplementationAssumption> = self
            .assumptions
            .values()
            .filter(|v| matches_focus(&v.target))
            .filter_map(|v| v.current().cloned())
            .collect();
        assumptions.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        assumptions.truncate(MAX_BB_ASSUMPTIONS);

        let mut related_hypotheses: Vec<Hypothesis> = self
            .hypotheses
            .values()
            .filter(|h| {
                matches_focus(&h.target)
                    && !matches!(
                        h.status,
                        HypothesisStatus::Refuted | HypothesisStatus::DeadEnd
                    )
            })
            .cloned()
            .collect();
        related_hypotheses.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        related_hypotheses.truncate(MAX_BB_HYPOTHESES);

        // Keep target primitives PLUS cross-target verified primitives for chaining awareness.
        let mut relevant_primitives: Vec<Primitive> = self
            .primitives
            .values()
            .filter(|p| !p.invalidated && (matches_focus(&p.target) || p.verified))
            .cloned()
            .collect();
        relevant_primitives.sort_by(|a, b| {
            b.verified
                .cmp(&a.verified)
                .then_with(|| b.recorded_at_revision.cmp(&a.recorded_at_revision))
        });
        relevant_primitives.truncate(MAX_BB_PRIMITIVES);

        let mut open_gaps: Vec<Gap> = self
            .gaps
            .values()
            .filter(|g| g.status == GapStatus::Open && matches_focus(&g.target))
            .cloned()
            .collect();
        open_gaps.sort_by(|a, b| b.updated_at_revision.cmp(&a.updated_at_revision));
        open_gaps.truncate(MAX_BB_GAPS);

        let mut dead_ends: Vec<DeadEnd> = self
            .dead_ends
            .values()
            .filter(|d| matches_focus(&d.target))
            .cloned()
            .collect();
        dead_ends.sort_by(|a, b| b.recorded_at_revision.cmp(&a.recorded_at_revision));
        dead_ends.truncate(MAX_BB_DEAD_ENDS);

        let mut available_tools: Vec<CrystallizedTool> = self
            .crystallized_tools
            .values()
            .filter(|t| t.target.as_deref().is_none_or(matches_focus))
            .cloned()
            .collect();
        available_tools.sort_by(|a, b| {
            b.usage_count
                .cmp(&a.usage_count)
                .then_with(|| b.verified.cmp(&a.verified))
                .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
        });
        available_tools.truncate(MAX_BB_TOOLS);

        let mut operator_hints: Vec<CognitionNote> = self
            .notes
            .values()
            .filter(|n| {
                n.kind == NoteKind::OperatorHint
                    && !n.id.starts_with("note-op-recon")
                    && n.target.as_deref().is_none_or(matches_focus)
            })
            .cloned()
            .collect();
        operator_hints.sort_by(|a, b| b.recorded_at_revision.cmp(&a.recorded_at_revision));
        operator_hints.truncate(MAX_BB_HINTS);

        let mut goals: Vec<Goal> = self.goals.values().cloned().collect();
        goals.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
        goals.truncate(MAX_BB_GOALS);

        let mut discovered_assets: Vec<DiscoveredAsset> =
            self.discovered_assets.values().cloned().collect();
        discovered_assets.sort_by(|a, b| b.discovered_at_revision.cmp(&a.discovered_at_revision));
        discovered_assets.truncate(40);

        // #106: Dynamically project verified guard mechanisms from settled Narrowed verdicts and
        // RiskCoverageEntry records without mutating VersionedObject<ImplementationAssumption>!
        let mut guard_candidates: Vec<(u64, String)> = Vec::new();
        for intent in self.intents.values() {
            if !matches!(
                intent.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged
            ) {
                continue;
            }
            let Some(SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                inferred_guard_mechanism,
                ..
            }) = &intent.settlement_verdict
            else {
                continue;
            };
            let matches_intent = intent.target.as_deref().is_none_or(matches_focus)
                || intent.domain_cell.as_deref().is_some_and(matches_focus)
                || guard_evidence_hashes
                    .iter()
                    .filter_map(|h| self.resolve_observation_by_artifact(h))
                    .any(|obs| matches_focus(&obs.origin));
            if !matches_intent {
                continue;
            }
            let label = intent
                .domain_cell
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| {
                    guard_evidence_hashes
                        .iter()
                        .find_map(|h| self.resolve_observation_by_artifact(h))
                        .map(|obs| format!("{} {}", obs.method, obs.path_template))
                })
                .unwrap_or_else(|| intent.title.clone());
            guard_candidates.push((
                intent.updated_at_revision,
                clip_utf8(
                    &format!("[{label}] {}", inferred_guard_mechanism.trim()),
                    320,
                ),
            ));
        }
        for cov in self.risk_coverage.values() {
            let Some(ref igm) = cov.inferred_guard_mechanism else {
                continue;
            };
            let sk = cov.surface_key.trim();
            let cov_matches = focus_target.trim().is_empty()
                || focus_target.trim() == "*"
                || matches_focus(sk)
                || sk.split_once(' ').is_some_and(|(_, u)| matches_focus(u));
            if cov_matches {
                guard_candidates.push((
                    cov.updated_at_revision,
                    clip_utf8(
                        &format!("[{}#{}] {}", sk, cov.risk_area.trim(), igm.trim()),
                        320,
                    ),
                ));
            }
        }
        guard_candidates.sort_by(|a, b| b.0.cmp(&a.0));
        let mut verified_guard_mechanisms: Vec<String> = Vec::new();
        for (_, entry_str) in guard_candidates {
            if !verified_guard_mechanisms.contains(&entry_str) {
                verified_guard_mechanisms.push(entry_str);
                if verified_guard_mechanisms.len() >= 16 {
                    break;
                }
            }
        }

        // `v4.4` `A7`: Project bounded 4-slot structured recon memory (`<= 5,800` chars total):
        // `1,600 (contracts) + 600 (live_env) + 2,160 (domain_cell/path-first takeaways) + 1,440 (operator_pinned)`.
        let tombstones = self.active_recon_tombstones(&BTreeSet::new());
        let allow_note = |n: &CognitionNote| -> bool {
            (!n.taint_carrying || include_tainted_notes)
                && !tombstones.contains(&n.id)
                && !n.content.trim().is_empty()
                && n.target.as_deref().is_none_or(matches_focus)
        };

        let mut contract_notes: Vec<&CognitionNote> = self
            .notes
            .values()
            .filter(|n| n.id.starts_with("note-contract-") && allow_note(n))
            .collect();
        contract_notes.sort_by(|a, b| {
            b.recorded_at_revision
                .cmp(&a.recorded_at_revision)
                .then_with(|| a.id.cmp(&b.id))
        });
        let architecture_contracts: Vec<String> = contract_notes
            .into_iter()
            .take(crate::recon_memory::MAX_WORKER_CONTRACTS_COUNT)
            .map(|n| {
                crate::recon_memory::collapse_single_line_recon(
                    &n.content,
                    crate::recon_memory::MAX_WORKER_CONTRACT_CHARS,
                )
            })
            .filter(|s| !s.is_empty())
            .collect();

        let mut env_notes: Vec<&CognitionNote> = self
            .notes
            .values()
            .filter(|n| {
                n.id.starts_with("note-env-")
                    && allow_note(n)
                    && !self.is_env_note_superseded_by_wire(n)
            })
            .collect();
        env_notes.sort_by(|a, b| {
            b.recorded_at_revision
                .cmp(&a.recorded_at_revision)
                .then_with(|| a.id.cmp(&b.id))
        });
        let live_env_status: Vec<String> = env_notes
            .into_iter()
            .take(crate::recon_memory::MAX_WORKER_ENV_COUNT)
            .map(|n| {
                let body = crate::recon_memory::collapse_single_line_recon(
                    &n.content,
                    crate::recon_memory::MAX_WORKER_ENV_CHARS.saturating_sub(14),
                );
                crate::recon_memory::clip_unicode_chars(
                    &format!("[rev {}] {body}", n.recorded_at_revision),
                    crate::recon_memory::MAX_WORKER_ENV_CHARS,
                )
            })
            .filter(|s| !s.is_empty())
            .collect();

        let hint_slug = crate::recon_memory::extract_module_slug_hint(domain_cell_or_path_hint)
            .or_else(|| crate::recon_memory::extract_module_slug_hint(Some(focus_target)));
        let mut takeaway_notes: Vec<&CognitionNote> = self
            .notes
            .values()
            .filter(|n| n.id.starts_with("note-takeaway-") && allow_note(n))
            .collect();
        takeaway_notes.sort_by(|a, b| {
            let match_hint = |n: &CognitionNote| -> u8 {
                if let Some(ref hs) = hint_slug {
                    let hay = format!("{} {}", n.target.as_deref().unwrap_or(""), n.content)
                        .to_ascii_lowercase();
                    if hay.contains(hs.as_str()) {
                        return 0;
                    }
                }
                1
            };
            let settled_tier = |n: &CognitionNote| -> u8 {
                if crate::recon_memory::is_settled_takeaway_note_id(&n.id) {
                    0
                } else {
                    1
                }
            };
            match_hint(a)
                .cmp(&match_hint(b))
                .then_with(|| settled_tier(a).cmp(&settled_tier(b)))
                .then_with(|| b.recorded_at_revision.cmp(&a.recorded_at_revision))
                .then_with(|| a.id.cmp(&b.id))
        });
        let modeling_takeaways: Vec<String> = takeaway_notes
            .into_iter()
            .take(crate::recon_memory::MAX_WORKER_TAKEAWAYS_COUNT)
            .map(|n| {
                crate::recon_memory::collapse_single_line_recon(
                    &n.content,
                    crate::recon_memory::MAX_WORKER_TAKEAWAY_CHARS,
                )
            })
            .filter(|s| !s.is_empty())
            .collect();

        let operator_pinned_recon = self
            .notes
            .get(crate::recon_memory::OPERATOR_RECON_NOTE_ID)
            .filter(|n| {
                (!n.taint_carrying || include_tainted_notes) && !n.content.trim().is_empty()
            })
            .and_then(|op_note| {
                let mut lines = Vec::new();
                for raw_line in op_note.content.lines() {
                    let t = raw_line.trim();
                    if !t.is_empty()
                        && tombstones.contains(&crate::recon_memory::operator_line_tombstone_key(t))
                    {
                        continue;
                    }
                    lines.push(crate::recon_memory::neutralize_recon_control_markers(
                        raw_line,
                    ));
                }
                let joined = lines.join("\n").trim().to_string();
                if joined.is_empty() {
                    None
                } else {
                    Some(crate::recon_memory::clip_unicode_chars(
                        &joined,
                        crate::recon_memory::MAX_WORKER_OPERATOR_PINNED_CHARS,
                    ))
                }
            });

        let typed_dataflow_slice = self
            .parameter_dataflow
            .project_typed_dataflow_slice(&self.fixture_bag, focus_target);
        let inflight_sibling_intents: Vec<String> = self
            .intents
            .values()
            .filter(|i| {
                i.status == crate::cognition::IntentStatus::Claimed
                    && i.target.as_deref().is_some_and(matches_focus)
            })
            .take(8)
            .map(|i| {
                format!(
                    "{} ({:?} by {}): {}",
                    i.id,
                    i.kind,
                    i.claimed_by.as_deref().unwrap_or("worker"),
                    clip_utf8(&i.title, 96)
                )
            })
            .collect();

        ScopedContextLens {
            case_id: self.case_id.clone(),
            objective: self.objective.clone(),
            revision: self.revision,
            focus_target: focus_target.to_string(),
            product_models,
            invariants,
            assumptions,
            related_hypotheses,
            relevant_primitives,
            open_gaps,
            dead_ends,
            available_tools,
            operator_hints,
            stale_references: stale,
            goals,
            discovered_assets,
            osint_allowed_hosts: self.policy.osint_allowed_hosts.clone(),
            verified_guard_mechanisms,
            architecture_contracts,
            live_env_status,
            modeling_takeaways,
            operator_pinned_recon,
            typed_dataflow_slice,
            inflight_sibling_intents,
        }
    }
}
