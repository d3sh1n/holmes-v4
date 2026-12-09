//! Read-only projections & queries for Holmes v4:
//! - `CaseOverview` (O(1) multi-Case dashboard & SSE summary)
//! - `EventQuery` / `EventQueryPage` / `EventRecordView` (structured event feed)
//! - `AnchorView` & `BlackboardView` (compact resumable recovery)
//! - `ScopedContextLens` (per-Worker focused neighborhood projection — cuts token bloat 70–80%)
//! - `AttackGraphView` (nodes + edges for interactive Web UI graph)

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::cognition::{
    CognitionNote, DeadEnd, Gap, GapStatus, Goal, GoalStatus, Hypothesis, HypothesisStatus,
    ImplementationAssumption, Intent, IntentStatus, Invariant, NoteKind, Primitive, ProductModel,
    SettlementVerdict, StaleReference,
};
use crate::events::{Event, LedgerEntry};
use crate::model::{
    ActorRole, ApprovalStatus, CaseOperationalState, CrystallizedTool, DiscoveredAsset,
    EndpointCoverageNode, EndpointMethodCoverage, EndpointSignal, FindingStatus, MissionMode,
    RiskCoverageOutcome, SandboxMode, TargetSpec, endpoint_path_template, host_matches_domain_rule,
    is_static_asset_path, is_synthetic_role, normalize_web_origin_url,
};
pub use crate::model::{
    COMPLETION_GATE_SETTLED_NOTE_ID, CRITIC_INCONCLUSIVE_NOTE_ID, CaseExecutionPhase,
    PARTIAL_COMPLETION_GATE_NOTE_ID,
};
use crate::state::CaseState;

const MAX_EVENT_QUERY_LIMIT: usize = 500;
const MAX_SUMMARY_PREVIEW_BYTES: usize = 200;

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

/// Split a potentially composite target expression (e.g. `"http://127.0.0.1:3333, http://127.0.0.1:18080"`
/// or `"https://fe.acme.test | https://api.acme.test"`) into non-empty trimmed target atoms.
pub fn split_target_spec_atoms(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for part in raw.split([',', ';']) {
        for sub in part.split(" | ") {
            let t = sub.trim();
            if !t.is_empty() {
                out.push(t);
            }
        }
    }
    out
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

fn clip_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &text[..cut])
}

/// Compact metadata view of one verified ledger entry (exhaustive match, zero JSON DOM overhead).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EventRecordView {
    pub revision: u64,
    pub timestamp_ms: u64,
    pub actor: ActorRole,
    pub actor_id: String,
    pub event_type: String,
    pub subject_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_hashes: Vec<String>,
}

pub(crate) fn extract_event_record_view(entry: &LedgerEntry) -> EventRecordView {
    let mut artifacts = Vec::new();
    let (subject_id, target, summary): (String, Option<String>, String) = match &entry.event {
        Event::CaseOpened {
            case_id, objective, ..
        } => (case_id.clone(), None, objective.clone()),
        Event::ProgramLinked {
            program_id,
            focus_targets,
            ..
        } => (
            program_id.clone(),
            focus_targets.first().cloned(),
            format!("linked to asset program '{program_id}'"),
        ),
        Event::FocusTargetsUpdated {
            focus_targets,
            reason,
        } => (
            String::new(),
            focus_targets.first().cloned(),
            if focus_targets.is_empty() {
                format!("cleared focus targets: {reason}")
            } else {
                format!("focus targets -> [{}]: {reason}", focus_targets.join(", "))
            },
        ),
        Event::TargetsUpdated {
            add,
            remove_keys,
            reason,
        } => (
            String::new(),
            add.first().map(|t| t.canonical_key()),
            format!("+{} -{} targets: {reason}", add.len(), remove_keys.len()),
        ),
        Event::AssetDiscovered { asset } => {
            artifacts.extend(asset.artifact_hashes.iter().cloned());
            (
                asset.id.clone(),
                Some(asset.target.canonical_key()),
                format!(
                    "[{:?}] {} via {} ({})",
                    asset.confidence,
                    asset.target.canonical_key(),
                    asset.source,
                    asset.attribution_evidence
                ),
            )
        }
        Event::AssetDecisionRecorded {
            asset_id,
            approve,
            reason,
        } => (
            asset_id.clone(),
            None,
            format!(
                "{}: {reason}",
                if *approve { "promoted" } else { "rejected" }
            ),
        ),
        Event::PolicyUpdated { reason, .. } => (String::new(), None, reason.clone()),
        Event::CasePaused { reason }
        | Event::CaseResumed { reason }
        | Event::CaseStopped { reason }
        | Event::CaseReopened { reason } => (String::new(), None, reason.clone()),
        Event::ArtifactRegistered { meta } => {
            artifacts.push(meta.hash.clone());
            (
                meta.hash.clone(),
                None,
                format!(
                    "{} ({}, {} bytes)",
                    meta.label, meta.media_type, meta.byte_len
                ),
            )
        }
        Event::ExecutionRecorded { record } => {
            artifacts.extend(record.artifact_hashes.iter().cloned());
            (
                record.id.clone(),
                record.target.clone(),
                format!(
                    "{} [{:?}] {}",
                    record.tool, record.status, record.args_preview
                ),
            )
        }
        Event::EndpointsObserved {
            observations,
            source,
        } => {
            artifacts.extend(observations.iter().filter_map(|o| o.artifact_hash.clone()));
            (
                String::new(),
                observations.first().map(|o| o.origin.clone()),
                format!("{source}: {} endpoint observation(s)", observations.len()),
            )
        }
        Event::ApprovalRequested { request } => {
            if let Some(h) = &request.details_artifact_hash {
                artifacts.push(h.clone());
            }
            (
                request.id.clone(),
                request.target.clone(),
                format!("[{:?}] {}", request.action_class, request.summary),
            )
        }
        Event::ApprovalResolved {
            request_id,
            decision,
            ..
        } => (request_id.clone(), None, format!("{decision:?}")),
        Event::ToolCrystallized { tool } => {
            artifacts.push(tool.content_hash.clone());
            (
                tool.id.clone(),
                tool.target.clone(),
                format!("{} ({}) — {}", tool.name, tool.entrypoint, tool.description),
            )
        }
        Event::ChatMessageRecorded { message } => {
            artifacts.extend(message.artifact_hashes.iter().cloned());
            (
                message.id.clone(),
                None,
                format!("[{:?}] {}", message.role, message.content),
            )
        }
        Event::ProductModelUpserted { model } => (
            format!("{}@v{}", model.id, model.version),
            Some(model.target.clone()),
            format!("{} entries", model.entries.len()),
        ),
        Event::InvariantUpserted { invariant } => {
            artifacts.extend(invariant.artifact_hashes.iter().cloned());
            (
                format!("{}@v{}", invariant.id, invariant.version),
                Some(invariant.target.clone()),
                invariant.statement.clone(),
            )
        }
        Event::AssumptionUpserted { assumption } => {
            artifacts.extend(assumption.artifact_hashes.iter().cloned());
            (
                format!("{}@v{}", assumption.id, assumption.version),
                Some(assumption.target.clone()),
                assumption.statement.clone(),
            )
        }
        Event::HypothesisUpserted { hypothesis } => {
            artifacts.extend(hypothesis.supporting_artifacts.iter().cloned());
            artifacts.extend(hypothesis.contrary_artifacts.iter().cloned());
            (
                hypothesis.id.clone(),
                Some(hypothesis.target.clone()),
                format!("[{:?}] {}", hypothesis.status, hypothesis.title),
            )
        }
        Event::CognitionNoteRecorded { note } => {
            artifacts.extend(note.artifact_hashes.iter().cloned());
            (
                note.id.clone(),
                note.target.clone(),
                format!("[{:?}] {}", note.kind, note.content),
            )
        }
        Event::GoalUpserted { goal } => (
            goal.id.clone(),
            goal.target.clone(),
            format!("[{:?}] {}", goal.status, goal.title),
        ),
        Event::IntentUpserted { intent } => (
            intent.id.clone(),
            intent.target.clone(),
            format!(
                "[{:?}/{:?} p={}] {}",
                intent.kind, intent.status, intent.priority, intent.title
            ),
        ),
        Event::IntentClaimed {
            intent_id,
            worker_id,
            ..
        } => (intent_id.clone(), None, format!("claimed by {worker_id}")),
        Event::PrimitiveRecorded { primitive } => {
            artifacts.extend(primitive.artifact_hashes.iter().cloned());
            (
                primitive.id.clone(),
                Some(primitive.target.clone()),
                format!("[{}] {}", primitive.kind, primitive.summary),
            )
        }
        Event::PrimitiveInvalidated {
            primitive_id,
            reason,
            artifact_hashes,
        } => {
            artifacts.extend(artifact_hashes.iter().cloned());
            (
                primitive_id.clone(),
                None,
                format!("[invalidated] {reason}"),
            )
        }
        Event::GapUpserted { gap } => (
            gap.id.clone(),
            Some(gap.target.clone()),
            format!("[{:?}] need: {}", gap.status, gap.required_capability),
        ),
        Event::DeadEndRecorded { dead_end } => {
            artifacts.extend(dead_end.artifact_hashes.iter().cloned());
            (
                dead_end.fingerprint.clone(),
                Some(dead_end.target.clone()),
                dead_end.reason.clone(),
            )
        }
        Event::FindingProposed { finding } => {
            artifacts.extend(finding.artifact_hashes.iter().cloned());
            (
                finding.id.clone(),
                Some(finding.target.clone()),
                format!(
                    "[{:?}/{:?}] {}",
                    finding.severity_candidate, finding.class, finding.title
                ),
            )
        }
        Event::FindingCurated { patch } => {
            artifacts.extend(patch.add_artifact_hashes.iter().cloned());
            let summary = if let Some(ref into) = patch.merged_into {
                format!("curated: merged into `{into}`")
            } else if let Some(ref r) = patch.archive_reason {
                format!("curated: archived ({r})")
            } else {
                format!(
                    "curated: updated {}",
                    patch.title.as_deref().unwrap_or(&patch.finding_id)
                )
            };
            (patch.finding_id.clone(), patch.target.clone(), summary)
        }
        Event::FindingVerified { receipt } => {
            artifacts.extend(receipt.artifact_hashes.iter().cloned());
            (
                receipt.finding_id.clone(),
                None,
                format!("[{:?}] {}", receipt.outcome, receipt.summary),
            )
        }
        Event::FindingSigned {
            finding_id,
            approved,
            reason,
        } => (
            finding_id.clone(),
            None,
            format!(
                "{}: {reason}",
                if *approved { "signed" } else { "rejected" }
            ),
        ),
        Event::FindingInstanceAppended {
            finding_id,
            instance,
        } => {
            artifacts.extend(instance.artifact_hashes.iter().cloned());
            (
                finding_id.clone(),
                Some(instance.location.clone()),
                format!("instance `{}` appended ({})", instance.id, instance.symptom),
            )
        }
        Event::FindingInstanceVerified {
            finding_id,
            instance_id,
            receipt,
        } => {
            artifacts.extend(receipt.artifact_hashes.iter().cloned());
            (
                finding_id.clone(),
                None,
                format!(
                    "instance `{instance_id}` [{:?}] {}",
                    receipt.outcome, receipt.summary
                ),
            )
        }
        Event::FindingSeverityEscalated {
            finding_id,
            instance_id,
            from,
            to,
            reason,
        } => (
            finding_id.clone(),
            None,
            format!(
                "severity {:?} -> {:?} via `{instance_id}`: {reason}",
                from, to
            ),
        ),
        Event::FindingInstanceDetached {
            finding_id,
            instance_id,
            new_finding_id,
            reason,
        } => (
            finding_id.clone(),
            None,
            format!("detached instance `{instance_id}` -> `{new_finding_id}`: {reason}"),
        ),
        Event::MindPalaceLinked { directory } => (String::new(), None, directory.clone()),
        Event::EpisodicCardImported { card } => (
            card.id.clone(),
            None,
            format!("[{:?}] {}", card.class, card.title),
        ),
        Event::IntelTaintPropagated {
            actor_id,
            intent_id,
            reason,
        } => (
            intent_id
                .clone()
                .or_else(|| actor_id.clone())
                .unwrap_or_default(),
            None,
            format!("intel taint propagated: {reason}"),
        ),
        Event::OriginBaselineCalibrated {
            origin,
            status,
            body_len,
            note,
            ..
        } => (
            origin.clone(),
            Some(origin.clone()),
            format!(
                "calibrated baseline HTTP {status} ({body_len}B){}",
                note.as_deref()
                    .map(|n| format!(": {n}"))
                    .unwrap_or_default()
            ),
        ),
        Event::RiskCoverageRecorded { entry: cov } => {
            artifacts.extend(cov.artifact_hashes.iter().cloned());
            (
                cov.canonical_key(),
                Some(cov.surface_key.clone()),
                format!(
                    "[{:?}] {} #{}: {}",
                    cov.outcome, cov.surface_key, cov.risk_area, cov.reason
                ),
            )
        }
        Event::TrafficImported { entries } => (
            String::new(),
            entries.first().map(|e| e.origin.clone()),
            format!("imported {} traffic endpoint observations", entries.len()),
        ),
        Event::MissionStarted {
            run_id,
            tuning_digest,
            ..
        } => (
            run_id.clone(),
            None,
            format!(
                "mission started (tuning={})",
                &tuning_digest[..tuning_digest.len().min(12)]
            ),
        ),
        Event::DirectionDeferred { deferral } => (
            deferral.id.clone(),
            Some(deferral.affected_scope.clone()),
            format!(
                "[{}] {}: {}",
                if deferral.resolved {
                    "resolved"
                } else {
                    deferral.kind.as_str()
                },
                deferral.workstream,
                deferral.reason
            ),
        ),
        Event::AnomalyLeadRecorded { lead } => {
            artifacts.extend(lead.evidence_artifact_hashes.iter().cloned());
            (
                lead.id.clone(),
                Some(lead.surface_key.clone()),
                format!(
                    "[{:?}{}] {}: {}",
                    lead.kind,
                    if lead.resolved { "/resolved" } else { "" },
                    lead.surface_key,
                    lead.summary
                ),
            )
        }
        Event::DomainFixturesUpdated {
            fixtures,
            internal_candidates,
            anonymous_public_callsites,
        } => (
            String::new(),
            fixtures.first().map(|f| f.entity_type.clone()),
            if anonymous_public_callsites.is_empty() {
                format!(
                    "updated {} domain fixture(s), {} internal target candidate(s)",
                    fixtures.len(),
                    internal_candidates.len()
                )
            } else {
                format!(
                    "updated {} domain fixture(s), {} internal target candidate(s), {} anonymous public callsite(s)",
                    fixtures.len(),
                    internal_candidates.len(),
                    anonymous_public_callsites.len()
                )
            },
        ),
        Event::BlockedEdgeUpserted { edge } => (
            edge.surface_key.clone(),
            Some(edge.surface_key.clone()),
            format!(
                "[{}need: {}] {}",
                if edge.waived { "waived/" } else { "" },
                edge.required_capability,
                edge.reason
            ),
        ),
        Event::Unknown => (
            String::new(),
            None,
            "unknown future event (tolerated during replay)".into(),
        ),
    };

    EventRecordView {
        revision: entry.revision,
        timestamp_ms: entry.timestamp_ms,
        actor: entry.actor,
        actor_id: entry.actor_id.clone(),
        event_type: entry.event.event_type().to_string(),
        subject_id,
        target,
        summary: clip_utf8(&summary, MAX_SUMMARY_PREVIEW_BYTES),
        artifact_hashes: artifacts,
    }
}

/// Filter & pagination parameters for `CaseStore::query_events`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EventQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_types: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorRole>,
    #[serde(default)]
    pub has_artifacts_only: bool,
    #[serde(default)]
    pub newest_first: bool,
    #[serde(default)]
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EventQueryPage {
    pub case_id: String,
    pub head_revision: u64,
    pub head_hash: String,
    pub total_matching: usize,
    pub events: Vec<EventRecordView>,
    pub has_more: bool,
}

pub(crate) fn run_event_query(
    state: &CaseState,
    views: &[EventRecordView],
    query: &EventQuery,
) -> EventQueryPage {
    let limit = if query.limit == 0 {
        100
    } else {
        query.limit.min(MAX_EVENT_QUERY_LIMIT)
    };
    let matches = |ev: &&EventRecordView| -> bool {
        if let Some(since) = query.since_revision
            && ev.revision <= since
        {
            return false;
        }
        if let Some(before) = query.before_revision
            && ev.revision >= before
        {
            return false;
        }
        if let Some(types) = &query.event_types
            && !types.contains(&ev.event_type)
        {
            return false;
        }
        if let Some(target) = &query.target
            && ev.target.as_deref() != Some(target.as_str())
        {
            return false;
        }
        if let Some(actor) = query.actor
            && ev.actor != actor
        {
            return false;
        }
        if query.has_artifacts_only && ev.artifact_hashes.is_empty() {
            return false;
        }
        true
    };

    let filtered: Vec<&EventRecordView> = views.iter().filter(matches).collect();
    let total_matching = filtered.len();
    let events: Vec<EventRecordView> = if query.newest_first {
        filtered.into_iter().rev().take(limit).cloned().collect()
    } else {
        filtered.into_iter().take(limit).cloned().collect()
    };
    let has_more = total_matching > events.len();
    EventQueryPage {
        case_id: state.case_id.clone(),
        head_revision: state.revision,
        head_hash: state.head_hash.clone(),
        total_matching,
        events,
        has_more,
    }
}

/// Deterministic zero-token Case completion & coverage gate audit (`#105`, `#106`, `v4.1`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CaseCompletionAudit {
    pub phase: CaseExecutionPhase,
    pub settled_intents_count: usize,
    pub active_or_claimed_intents: usize,
    pub parked_intents_count: usize,
    pub guard_parked_intents_count: usize,
    pub unclosed_goals_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unprobed_write_endpoints: Vec<String>,
    pub unprobed_read_endpoints_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub single_role_auth_gaps: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_risk_follow_ups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opaque_surfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gate_blocked_intents: Vec<String>,
    #[serde(default)]
    pub critic_inconclusive: bool,
    pub pending_verifications_count: usize,
    pub is_coverage_satisfied: bool,
    #[serde(default)]
    pub unprobed_operations_count: usize,
    #[serde(default)]
    pub outer_gated_operations_count: usize,
    #[serde(default)]
    pub schema_rejected_operations_count: usize,
    #[serde(default)]
    pub handler_evaluated_operations_count: usize,
    #[serde(default)]
    pub open_anomaly_leads_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub explicit_blocked_edges: Vec<String>,
}

/// Alias matching v4.1 architectural blueprint naming (`CompletionAudit`).
pub type CompletionAudit = CaseCompletionAudit;

/// Single-call summary for multi-Case Web dashboards, tables, and live SSE pulses.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CaseOverview {
    pub case_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus_targets: Vec<String>,
    pub objective: String,
    pub revision: u64,
    pub head_hash: String,
    pub operational_state: CaseOperationalState,
    #[serde(default)]
    pub execution_phase: CaseExecutionPhase,
    #[serde(default)]
    pub completion_audit: CaseCompletionAudit,
    pub sandbox: SandboxMode,
    pub target_keys: Vec<String>,
    #[serde(default)]
    pub target_labels: Vec<String>,
    pub executions_count: usize,
    pub artifacts_count: usize,
    pub crystallized_tools_count: usize,
    pub product_models_count: usize,
    pub invariants_count: usize,
    pub hypotheses_count: usize,
    #[serde(default)]
    pub goals_count: usize,
    pub open_intents_count: usize,
    pub primitives_count: usize,
    pub open_gaps_count: usize,
    pub dead_ends_count: usize,
    pub stale_references_count: usize,
    pub pending_approvals_count: usize,
    #[serde(default)]
    pub pending_assets_count: usize,
    pub findings_total: usize,
    pub findings_verified: usize,
    pub findings_signed: usize,
    #[serde(default)]
    pub endpoints_tracked: usize,
    /// Endpoints known from bundles or route lists that no request has reached yet.
    #[serde(default)]
    pub endpoints_unprobed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_event: Option<EventRecordView>,
}

pub(crate) fn build_case_overview(
    state: &CaseState,
    latest_event: Option<EventRecordView>,
) -> CaseOverview {
    let findings_verified = state
        .findings
        .values()
        .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
        .count();
    let findings_signed = state
        .findings
        .values()
        .filter(|f| f.status == FindingStatus::Signed)
        .count();
    let open_gaps_count = state
        .gaps
        .values()
        .filter(|g| g.status == GapStatus::Open)
        .count();
    let completion_audit = state.completion_audit();
    let execution_phase = completion_audit.phase;
    CaseOverview {
        case_id: state.case_id.clone(),
        program_id: state.program_id.clone(),
        focus_targets: state.focus_targets.clone(),
        objective: state.objective.clone(),
        revision: state.revision,
        head_hash: state.head_hash.clone(),
        operational_state: state.operational_state,
        execution_phase,
        completion_audit,
        sandbox: state.policy.sandbox.clone(),
        target_keys: state.targets.keys().cloned().collect(),
        target_labels: state
            .targets
            .values()
            .map(TargetSpec::display_label)
            .collect(),
        executions_count: state.executions.len(),
        artifacts_count: state.artifacts.len(),
        crystallized_tools_count: state.crystallized_tools.len(),
        product_models_count: state.product_models.len(),
        invariants_count: state.invariants.len(),
        hypotheses_count: state.hypotheses.len(),
        goals_count: state.goals.len(),
        open_intents_count: state.open_intents_count(),
        primitives_count: state.primitives.values().filter(|p| !p.invalidated).count(),
        open_gaps_count,
        dead_ends_count: state.dead_ends.len(),
        stale_references_count: state.stale_references().len(),
        pending_approvals_count: state.pending_approvals_count(),
        pending_assets_count: state.pending_assets_count(),
        findings_total: state
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .count(),
        findings_verified,
        findings_signed,
        endpoints_tracked: state.endpoints.len(),
        endpoints_unprobed: state
            .endpoints
            .values()
            .filter(|node| node.unprobed())
            .count(),
        latest_event,
    }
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
            .filter(|n| n.kind == NoteKind::OperatorHint)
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
                n.kind == NoteKind::OperatorHint && n.target.as_deref().is_none_or(matches_focus)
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
        }
    }

    /// Build a causal Attack & Cognition Graph for the Web SPA visualizer.
    pub fn attack_graph(&self) -> AttackGraphView {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut seen = BTreeSet::new();

        let mut push_node = |id: String, kind: &str, label: String, status: String| {
            if seen.insert(id.clone()) {
                nodes.push(AttackGraphNode {
                    id,
                    kind: kind.to_string(),
                    label,
                    status,
                });
            }
        };

        for (key, spec) in &self.targets {
            let label = match spec {
                TargetSpec::Organization { name, .. } => format!("{name} ({key})"),
                _ => key.clone(),
            };
            push_node(
                format!("target:{key}"),
                "target",
                clip_utf8(&label, 72),
                match spec {
                    TargetSpec::Organization { .. } => "osint_seed",
                    TargetSpec::DomainWildcard { .. } => "wildcard_scope",
                    _ => "in_scope",
                }
                .into(),
            );
        }
        for asset in self.discovered_assets.values() {
            let dest_key = asset.target.canonical_key();
            let dest_nid = format!("target:{dest_key}");
            push_node(
                dest_nid.clone(),
                "target",
                clip_utf8(&dest_key, 72),
                format!("{:?}", asset.status).to_ascii_lowercase(),
            );
            edges.push(AttackGraphEdge {
                from: format!("target:{}", asset.source_target_key),
                to: dest_nid,
                relation: format!("osint:{}", asset.source),
            });
        }
        for goal in self.goals.values() {
            let nid = format!("goal:{}", goal.id);
            push_node(
                nid.clone(),
                "goal",
                clip_utf8(&goal.title, 72),
                format!("{:?}", goal.status).to_ascii_lowercase(),
            );
            if let Some(pid) = &goal.parent_id {
                edges.push(AttackGraphEdge {
                    from: format!("goal:{pid}"),
                    to: nid.clone(),
                    relation: "sub_goal".into(),
                });
            }
            if let Some(target) = &goal.target {
                edges.push(AttackGraphEdge {
                    from: nid,
                    to: format!("target:{target}"),
                    relation: "targets".into(),
                });
            }
        }
        for chain in self.product_models.values() {
            if let Some(pm) = chain.current() {
                let nid = format!("pm:{}", pm.id);
                push_node(
                    nid.clone(),
                    "product_model",
                    format!("{} v{}", pm.id, pm.version),
                    format!("{} entries", pm.entries.len()),
                );
                edges.push(AttackGraphEdge {
                    from: format!("target:{}", pm.target),
                    to: nid,
                    relation: "modeled_by".into(),
                });
            }
        }
        for chain in self.invariants.values() {
            if let Some(inv) = chain.current() {
                let nid = format!("inv:{}", inv.id);
                push_node(
                    nid.clone(),
                    "invariant",
                    clip_utf8(&inv.statement, 80),
                    format!("v{}", inv.version),
                );
                edges.push(AttackGraphEdge {
                    from: format!("pm:{}", inv.product_model_ref.object_id),
                    to: nid,
                    relation: "constrains".into(),
                });
            }
        }
        for hyp in self.hypotheses.values() {
            let nid = format!("hyp:{}", hyp.id);
            push_node(
                nid.clone(),
                "hypothesis",
                clip_utf8(&hyp.title, 80),
                format!("{:?}", hyp.status).to_ascii_lowercase(),
            );
            if let Some(inv) = &hyp.invariant_ref {
                edges.push(AttackGraphEdge {
                    from: format!("inv:{}", inv.object_id),
                    to: nid.clone(),
                    relation: "targets".into(),
                });
            } else {
                edges.push(AttackGraphEdge {
                    from: format!("target:{}", hyp.target),
                    to: nid.clone(),
                    relation: "hypothesizes".into(),
                });
            }
            for other in &hyp.competing_hypothesis_ids {
                edges.push(AttackGraphEdge {
                    from: nid.clone(),
                    to: format!("hyp:{other}"),
                    relation: "competes_with".into(),
                });
            }
        }
        for prim in self.primitives.values().filter(|p| !p.invalidated) {
            let nid = format!("prim:{}", prim.id);
            push_node(
                nid.clone(),
                "primitive",
                format!("{}: {}", prim.kind, clip_utf8(&prim.summary, 60)),
                if prim.verified {
                    "verified"
                } else {
                    "observed"
                }
                .into(),
            );
            edges.push(AttackGraphEdge {
                from: format!("target:{}", prim.target),
                to: nid,
                relation: "yields_primitive".into(),
            });
        }
        for gap in self.gaps.values() {
            let nid = format!("gap:{}", gap.id);
            push_node(
                nid.clone(),
                "gap",
                clip_utf8(&gap.required_capability, 70),
                format!("{:?}", gap.status).to_ascii_lowercase(),
            );
            if let Some(inv_id) = &gap.target_invariant_id {
                edges.push(AttackGraphEdge {
                    from: nid.clone(),
                    to: format!("inv:{inv_id}"),
                    relation: "needed_to_break".into(),
                });
            } else {
                edges.push(AttackGraphEdge {
                    from: format!("target:{}", gap.target),
                    to: nid.clone(),
                    relation: "missing_cap".into(),
                });
            }
            for pid in &gap.bridged_by_primitive_ids {
                edges.push(AttackGraphEdge {
                    from: format!("prim:{pid}"),
                    to: nid.clone(),
                    relation: "bridges".into(),
                });
            }
        }
        // Render active, parked, and capability-chained Intent frontier nodes on the causal graph!
        for intent in self.intents.values() {
            if matches!(intent.status, IntentStatus::Pruned | IntentStatus::Merged) {
                continue;
            }
            let nid = format!("intent:{}", intent.id);
            let ready = self.is_intent_dag_ready(intent);
            let score = self.intent_search_score(intent);
            let st_str = if intent.status == IntentStatus::Open && !ready {
                format!("dag_blocked · S{score}")
            } else {
                format!(
                    "{} · S{score}",
                    format!("{:?}", intent.status).to_ascii_lowercase()
                )
            };
            push_node(nid.clone(), "intent", clip_utf8(&intent.title, 70), st_str);
            for dep in &intent.depends_on_intent_ids {
                edges.push(AttackGraphEdge {
                    from: format!("intent:{dep}"),
                    to: nid.clone(),
                    relation: "unlocks".into(),
                });
            }
            for pid in &intent.source_primitive_ids {
                edges.push(AttackGraphEdge {
                    from: format!("prim:{pid}"),
                    to: nid.clone(),
                    relation: "powers".into(),
                });
            }
            for gid in &intent.fills_gap_ids {
                edges.push(AttackGraphEdge {
                    from: nid.clone(),
                    to: format!("gap:{gid}"),
                    relation: "fills_gap".into(),
                });
            }
            if intent.depends_on_intent_ids.is_empty()
                && intent.source_primitive_ids.is_empty()
                && let Some(t) = &intent.target
            {
                edges.push(AttackGraphEdge {
                    from: format!("target:{t}"),
                    to: nid,
                    relation: format!("{:?}", intent.kind).to_ascii_lowercase(),
                });
            }
        }
        for finding in self.findings.values() {
            let nid = format!("finding:{}", finding.id);
            push_node(
                nid.clone(),
                "finding",
                clip_utf8(&finding.title, 80),
                format!("{:?}", finding.status).to_ascii_lowercase(),
            );
            if let Some(hid) = &finding.hypothesis_id {
                edges.push(AttackGraphEdge {
                    from: format!("hyp:{hid}"),
                    to: nid.clone(),
                    relation: "proves".into(),
                });
            }
            for pid in &finding.primitive_ids {
                edges.push(AttackGraphEdge {
                    from: format!("prim:{pid}"),
                    to: nid.clone(),
                    relation: "chains_into".into(),
                });
            }
        }
        // Highlight pending risk approvals on the graph if any exist.
        for req in self.approvals.values() {
            if matches!(req.status, ApprovalStatus::Pending) {
                let nid = format!("approval:{}", req.id);
                push_node(
                    nid.clone(),
                    "approval",
                    clip_utf8(&req.summary, 70),
                    "pending".into(),
                );
                if let Some(target) = &req.target {
                    edges.push(AttackGraphEdge {
                        from: format!("target:{target}"),
                        to: nid,
                        relation: "gated_by".into(),
                    });
                }
            }
        }

        AttackGraphView {
            case_id: self.case_id.clone(),
            revision: self.revision,
            nodes,
            edges,
        }
    }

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
                    if dst_mc.vectors.len() >= crate::model::MAX_ENDPOINT_VECTORS_PER_METHOD
                        && !dst_mc.vectors.contains_key(vec_name)
                    {
                        continue;
                    }
                    let dst_vc = dst_mc.vectors.entry(vec_name.clone()).or_default();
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
                                    dst_out.request_count = dst_out
                                        .request_count
                                        .saturating_add(other_out.request_count);
                                    dst_out.on_wire |= other_out.on_wire;
                                    if other_out.signal == crate::model::EndpointSignal::Allowed
                                        || dst_out.status.is_none()
                                    {
                                        dst_out.signal = other_out.signal;
                                        dst_out.status = other_out.status;
                                        if other_out.artifact_hash.is_some() {
                                            dst_out.artifact_hash = other_out.artifact_hash.clone();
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

        let mut tmpl = crate::model::endpoint_path_template(&trimmed_path);
        if tmpl.len() > 1 {
            tmpl = tmpl.trim_end_matches('/').to_string();
        }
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
                    IntentStatus::Open | IntentStatus::Claimed | IntentStatus::Parked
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

    fn eligible_endpoint_origin<'a>(&self, node: &'a EndpointCoverageNode) -> Option<&'a str> {
        if self.matches_focus_targets(&node.origin) {
            return self
                .policy
                .denied_by(&node.origin, &node.path_template)
                .is_none()
                .then_some(node.origin.as_str());
        }
        node.origins.iter().map(String::as_str).find(|orig| {
            self.matches_focus_targets(orig)
                && self.policy.denied_by(orig, &node.path_template).is_none()
        })
    }

    fn surface_has_settled_idor_bac(
        &self,
        node: &EndpointCoverageNode,
        origin: &str,
        method: &str,
    ) -> bool {
        let path_template = &node.path_template;
        let full_endpoint = format!("{origin}{path_template}");
        let method_full = format!("{method} {full_endpoint}");
        let method_path = format!("{method} {path_template}");

        for entry in self.risk_coverage.values() {
            if !matches!(
                entry.outcome,
                RiskCoverageOutcome::Reported
                    | RiskCoverageOutcome::RuledOut
                    | RiskCoverageOutcome::NoIssueObserved
            ) {
                continue;
            }
            let area_lc = entry
                .risk_area
                .trim()
                .to_ascii_lowercase()
                .replace('-', "_");
            if !matches!(
                area_lc.as_str(),
                "idor_bac" | "idor" | "bola" | "bac" | "broken_access_control"
            ) {
                continue;
            }
            let sk = entry.surface_key.trim();
            if sk.eq_ignore_ascii_case(&full_endpoint)
                || sk.eq_ignore_ascii_case(&method_full)
                || sk.eq_ignore_ascii_case(path_template)
                || sk.eq_ignore_ascii_case(&method_path)
            {
                return true;
            }
            let (sk_method, sk_url) = match sk.split_once(' ') {
                Some((m, rest))
                    if rest.trim_start().starts_with("http://")
                        || rest.trim_start().starts_with("https://") =>
                {
                    (Some(m.trim()), rest.trim())
                }
                _ => (None, sk),
            };
            if sk_method.is_some_and(|m| !m.eq_ignore_ascii_case(method)) {
                continue;
            }
            if (sk_url.starts_with("http://") || sk_url.starts_with("https://"))
                && let Ok(parsed) = Url::parse(sk_url)
                && let Some(norm_orig) = normalize_web_origin_url(sk_url)
            {
                let origin_matches = norm_orig.eq_ignore_ascii_case(origin)
                    || node
                        .origins
                        .iter()
                        .any(|o| o.eq_ignore_ascii_case(&norm_orig));
                if origin_matches && endpoint_path_template(parsed.path()) == *path_template {
                    return true;
                }
            }
        }
        for intent in self.intents.values() {
            if !matches!(
                intent.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged
            ) {
                continue;
            }
            if intent
                .risk_area
                .as_deref()
                .and_then(crate::model::normalize_risk_area)
                != Some("idor_bac")
            {
                continue;
            }
            let hashes = match &intent.settlement_verdict {
                Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes,
                    ..
                }) => guard_evidence_hashes,
                Some(SettlementVerdict::Broken {
                    evidence_hashes, ..
                }) => evidence_hashes,
                _ => continue,
            };
            for h in hashes {
                if let Some(obs) = self.resolve_observation_by_artifact(h) {
                    let obs_orig = normalize_web_origin_url(&obs.origin)
                        .unwrap_or_else(|| obs.origin.trim().to_string());
                    let orig_matches = obs_orig.eq_ignore_ascii_case(origin)
                        || node
                            .origins
                            .iter()
                            .any(|o| o.eq_ignore_ascii_case(&obs_orig));
                    if orig_matches
                        && obs.path_template == *path_template
                        && obs.method.eq_ignore_ascii_case(method)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn is_write_method_auto_permitted(
        &self,
        method_upper: &str,
        origin: &str,
        path_template: &str,
    ) -> bool {
        if self.policy.ignore_risk_approvals {
            return true;
        }
        let class = if method_upper == "DELETE" {
            crate::model::RiskActionClass::ExploitDelivery
        } else {
            crate::model::RiskActionClass::NetworkWrite
        };
        if self.policy.risk_rules.get(&class) == Some(&crate::model::RiskTier::Auto) {
            return true;
        }
        let candidate = format!("{method_upper} {origin}{path_template}");
        self.policy.approved_patterns.iter().any(|pat| {
            if let Some(prefix) = pat.trim().strip_suffix('*') {
                candidate.starts_with(prefix)
            } else {
                candidate.eq_ignore_ascii_case(pat.trim())
            }
        })
    }

    fn is_risk_surface_eligible(&self, surface_key: &str) -> bool {
        let sk = surface_key.trim();
        let url_part = match sk.split_once(' ') {
            Some((_, rest))
                if rest.trim_start().starts_with("http://")
                    || rest.trim_start().starts_with("https://") =>
            {
                Some(rest.trim())
            }
            _ if sk.starts_with("http://") || sk.starts_with("https://") => Some(sk),
            _ => None,
        };
        if let Some(u_str) = url_part
            && let Ok(parsed) = Url::parse(u_str)
        {
            let orig = parsed.origin().ascii_serialization();
            return self.matches_focus_targets(&orig)
                && self.policy.denied_by(&orig, parsed.path()).is_none();
        }
        if sk.starts_with('/') {
            return self.policy.denied_by("", sk).is_none();
        }
        true
    }

    /// Deterministic zero-token Case completion & coverage gate audit (`#105`, `#106`).
    pub fn completion_audit(&self) -> CaseCompletionAudit {
        let mut settled_intents_count = 0usize;
        let mut verdictless_exhausted_count = 0usize;
        let mut active_or_claimed_intents = 0usize;
        let mut dag_blocked_open = 0usize;
        let mut guard_parked_intents_count = 0usize;
        let mut regular_parked_count = 0usize;
        let mut max_intent_updated_rev = 0u64;
        let mut has_any_verdict_intents = false;

        let mut settled_verdict_methods: BTreeSet<(String, String, String)> = BTreeSet::new();
        let mut settled_surface_rev: BTreeMap<String, u64> = BTreeMap::new();
        let mut opaque_candidates: Vec<(String, u64)> = Vec::new();
        let mut gate_blocked_intents: Vec<String> = Vec::new();

        for intent in self.intents.values() {
            max_intent_updated_rev = max_intent_updated_rev.max(intent.updated_at_revision);
            if intent.settlement_verdict.is_some() {
                has_any_verdict_intents = true;
            }
            match intent.status {
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged => {
                    if intent.status != IntentStatus::Exhausted
                        || intent.settlement_verdict.is_some()
                    {
                        settled_intents_count += 1;
                    } else {
                        verdictless_exhausted_count += 1;
                    }
                    match &intent.settlement_verdict {
                        Some(SettlementVerdict::Narrowed {
                            guard_evidence_hashes,
                            ..
                        }) => {
                            for h in guard_evidence_hashes {
                                if let Some(obs) = self.resolve_observation_by_artifact(h)
                                    && obs.on_wire
                                    && !self.is_obs_default_outer_gate_block(&obs)
                                {
                                    let orig = normalize_web_origin_url(&obs.origin)
                                        .unwrap_or_else(|| obs.origin.trim().to_string());
                                    let m_up = obs.method.trim().to_ascii_uppercase();
                                    settled_verdict_methods.insert((
                                        orig.clone(),
                                        obs.path_template.clone(),
                                        m_up.clone(),
                                    ));
                                    for sk in [
                                        format!("{m_up} {orig}{}", obs.path_template),
                                        format!("{orig}{}", obs.path_template),
                                    ] {
                                        settled_surface_rev
                                            .entry(sk)
                                            .and_modify(|r| {
                                                *r = (*r).max(intent.updated_at_revision)
                                            })
                                            .or_insert(intent.updated_at_revision);
                                    }
                                }
                            }
                            if let Some(ref dc) = intent.domain_cell {
                                settled_surface_rev
                                    .entry(dc.trim().to_string())
                                    .and_modify(|r| *r = (*r).max(intent.updated_at_revision))
                                    .or_insert(intent.updated_at_revision);
                            }
                        }
                        Some(SettlementVerdict::Broken {
                            evidence_hashes, ..
                        }) => {
                            for h in evidence_hashes {
                                if let Some(obs) = self.resolve_observation_by_artifact(h) {
                                    let orig = normalize_web_origin_url(&obs.origin)
                                        .unwrap_or_else(|| obs.origin.trim().to_string());
                                    let m_up = obs.method.trim().to_ascii_uppercase();
                                    settled_verdict_methods.insert((
                                        orig.clone(),
                                        obs.path_template.clone(),
                                        m_up.clone(),
                                    ));
                                    for sk in [
                                        format!("{m_up} {orig}{}", obs.path_template),
                                        format!("{orig}{}", obs.path_template),
                                    ] {
                                        settled_surface_rev
                                            .entry(sk)
                                            .and_modify(|r| {
                                                *r = (*r).max(intent.updated_at_revision)
                                            })
                                            .or_insert(intent.updated_at_revision);
                                    }
                                }
                            }
                            if let Some(ref dc) = intent.domain_cell {
                                settled_surface_rev
                                    .entry(dc.trim().to_string())
                                    .and_modify(|r| *r = (*r).max(intent.updated_at_revision))
                                    .or_insert(intent.updated_at_revision);
                            }
                        }
                        Some(SettlementVerdict::Opaque { raw_hashes, .. }) => {
                            let mut any_obs = false;
                            for h in raw_hashes {
                                if let Some(obs) = self.resolve_observation_by_artifact(h) {
                                    any_obs = true;
                                    let orig = normalize_web_origin_url(&obs.origin)
                                        .unwrap_or_else(|| obs.origin.trim().to_string());
                                    let m_up = obs.method.trim().to_ascii_uppercase();
                                    opaque_candidates.push((
                                        format!("{m_up} {orig}{}", obs.path_template),
                                        intent.updated_at_revision,
                                    ));
                                }
                            }
                            if !any_obs {
                                let fallback = intent
                                    .domain_cell
                                    .as_deref()
                                    .or(intent.target.as_deref())
                                    .unwrap_or(&intent.id)
                                    .trim()
                                    .to_string();
                                opaque_candidates.push((fallback, intent.updated_at_revision));
                            }
                        }
                        Some(SettlementVerdict::GateBlocked { .. }) => {
                            let label = format!("{}: {}", intent.id, intent.title);
                            if gate_blocked_intents.len() < 12
                                && !gate_blocked_intents.contains(&label)
                            {
                                gate_blocked_intents.push(label);
                            }
                        }
                        _ => {}
                    }
                }
                IntentStatus::Claimed => {
                    active_or_claimed_intents += 1;
                }
                IntentStatus::Open => {
                    if !self.is_intent_out_of_focus(intent) {
                        if self.is_intent_dag_ready(intent) {
                            active_or_claimed_intents += 1;
                        } else {
                            dag_blocked_open += 1;
                        }
                    }
                }
                IntentStatus::Parked => {
                    if intent.parked_by_guard {
                        guard_parked_intents_count += 1;
                    } else {
                        regular_parked_count += 1;
                        let label = format!("{}: {}", intent.id, intent.title);
                        if gate_blocked_intents.len() < 12 && !gate_blocked_intents.contains(&label)
                        {
                            gate_blocked_intents.push(label);
                        }
                    }
                }
                IntentStatus::Pruned => {}
            }
        }
        let parked_intents_count = regular_parked_count + dag_blocked_open;

        for cov_entry in self.risk_coverage.values() {
            if matches!(
                cov_entry.outcome,
                RiskCoverageOutcome::Reported
                    | RiskCoverageOutcome::NoIssueObserved
                    | RiskCoverageOutcome::RuledOut
            ) {
                for h in &cov_entry.artifact_hashes {
                    if let Some(obs) = self.resolve_observation_by_artifact(h)
                        && obs.on_wire
                        && !self.is_obs_default_outer_gate_block(&obs)
                    {
                        let orig = normalize_web_origin_url(&obs.origin)
                            .unwrap_or_else(|| obs.origin.trim().to_string());
                        let m_up = obs.method.trim().to_ascii_uppercase();
                        settled_verdict_methods.insert((orig, obs.path_template.clone(), m_up));
                    }
                }
            }
        }

        let mut opaque_surfaces: Vec<String> = Vec::new();
        for (surf, op_rev) in opaque_candidates {
            let settled_later = settled_surface_rev
                .get(&surf)
                .is_some_and(|&s_rev| s_rev >= op_rev);
            if !settled_later && !opaque_surfaces.contains(&surf) && opaque_surfaces.len() < 12 {
                opaque_surfaces.push(surf);
            }
        }

        let unclosed_goals_count = self
            .goals
            .values()
            .filter(|g| matches!(g.status, GoalStatus::Open | GoalStatus::InProgress))
            .count();

        let pending_verifications_count: usize = self
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .map(|f| {
                usize::from(f.needs_verification_for_current_spec().is_some())
                    + f.instances_needing_verification().len()
            })
            .sum();

        let effective_nodes = self.effective_endpoint_nodes(None);
        let verified_auth_prims = self
            .primitives
            .values()
            .filter(|p| !p.invalidated && p.verified && p.kind.eq_ignore_ascii_case("auth_session"))
            .count();
        let live_2xx_auth_roles = self.live_2xx_auth_roles();
        let has_multi_role_capability = verified_auth_prims >= 2 || live_2xx_auth_roles.len() >= 2;

        let mut unprobed_write_endpoints = Vec::new();
        let mut unprobed_read_endpoints_count = 0usize;
        let mut single_role_auth_gaps = Vec::new();

        for node in &effective_nodes {
            let Some(origin) = self.eligible_endpoint_origin(node) else {
                continue;
            };

            let mut had_unprobed_write = false;
            for method in node.methods.keys() {
                let m_up = method.trim().to_ascii_uppercase();
                if matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                    && self.is_write_method_auto_permitted(&m_up, origin, &node.path_template)
                    && !self.method_probed_meaningfully(
                        node,
                        origin,
                        &m_up,
                        &settled_verdict_methods,
                        has_any_verdict_intents,
                    )
                {
                    had_unprobed_write = true;
                    let formatted = format!("{m_up} {origin}{}", node.path_template);
                    if unprobed_write_endpoints.len() < 12
                        && !unprobed_write_endpoints.contains(&formatted)
                    {
                        unprobed_write_endpoints.push(formatted);
                    }
                }
            }

            if !had_unprobed_write && node.unprobed() {
                unprobed_read_endpoints_count += 1;
            }

            if has_multi_role_capability && single_role_auth_gaps.len() < 8 {
                for (method, cov) in &node.methods {
                    if method == EndpointCoverageNode::DISCOVERED_METHOD {
                        continue;
                    }
                    let m_up = method.trim().to_ascii_uppercase();
                    if !looks_like_api_or_data_route(&node.path_template, &m_up, cov) {
                        continue;
                    }
                    let mut auth_2xx_roles: BTreeSet<&str> = BTreeSet::new();
                    let mut auth_tried_roles: BTreeSet<&str> = BTreeSet::new();
                    for vc in cov.vectors.values() {
                        for (role, outcome) in &vc.roles {
                            if !is_authenticated_role(role) || !outcome.on_wire {
                                continue;
                            }
                            if !matches!(
                                outcome.signal,
                                EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::TransportError
                                    | EndpointSignal::Discovered
                            ) {
                                auth_tried_roles.insert(role.as_str());
                                if outcome.signal != EndpointSignal::Soft404
                                    && outcome.signal != EndpointSignal::Soft500
                                    && outcome.status.is_some_and(|s| (200..300).contains(&s))
                                {
                                    auth_2xx_roles.insert(role.as_str());
                                }
                            }
                        }
                    }
                    if auth_2xx_roles.len() == 1
                        && auth_tried_roles.len() == 1
                        && !self.surface_has_settled_idor_bac(node, origin, &m_up)
                    {
                        let formatted = format!("{m_up} {origin}{}", node.path_template);
                        if single_role_auth_gaps.len() < 8
                            && !single_role_auth_gaps.contains(&formatted)
                        {
                            single_role_auth_gaps.push(formatted);
                        }
                    }
                }
            }
        }

        let mut open_risk_follow_ups = Vec::new();
        for entry in self.risk_coverage.values() {
            if entry.outcome == RiskCoverageOutcome::NeedsFollowUp
                && self.is_risk_surface_eligible(&entry.surface_key)
            {
                let formatted = format!("{}#{}", entry.surface_key.trim(), entry.risk_area.trim());
                if open_risk_follow_ups.len() < 8 && !open_risk_follow_ups.contains(&formatted) {
                    open_risk_follow_ups.push(formatted);
                }
            }
        }

        let critic_inconclusive = self
            .notes
            .get(CRITIC_INCONCLUSIVE_NOTE_ID)
            .is_some_and(|n| n.recorded_at_revision >= max_intent_updated_rev);
        let has_settled_gate_note = self
            .notes
            .get(COMPLETION_GATE_SETTLED_NOTE_ID)
            .is_some_and(|n| n.recorded_at_revision >= max_intent_updated_rev);
        let has_partial_gate_note = self
            .notes
            .get(PARTIAL_COMPLETION_GATE_NOTE_ID)
            .is_some_and(|n| n.recorded_at_revision >= max_intent_updated_rev);

        let explicit_blocked_edges: Vec<String> = self
            .blocked_edges
            .values()
            .filter(|e| !e.waived)
            .take(24)
            .map(|e| format!("{} [need: {}]", e.surface_key, e.required_capability))
            .collect();

        let mut unprobed_operations_count = 0usize;
        let mut outer_gated_operations_count = 0usize;
        let mut schema_rejected_operations_count = 0usize;
        let mut handler_evaluated_operations_count = 0usize;
        let mut incomplete_non_wildcard_ops_count = 0usize;
        for rec in self.penetration_ledger.values() {
            if rec.key.credential_epoch != self.credential_epoch {
                continue;
            }
            if !self.matches_focus_targets(&rec.key.origin)
                || self
                    .policy
                    .denied_by(&rec.key.origin, &rec.key.path_template)
                    .is_some()
            {
                continue;
            }
            match rec.depth {
                crate::model::PenetrationDepth::Unprobed => {
                    unprobed_operations_count += 1;
                }
                crate::model::PenetrationDepth::OuterGated => {
                    outer_gated_operations_count += 1;
                }
                crate::model::PenetrationDepth::SchemaRejected => {
                    schema_rejected_operations_count += 1;
                }
                crate::model::PenetrationDepth::HandlerReached
                | crate::model::PenetrationDepth::Evaluated => {
                    handler_evaluated_operations_count += 1;
                }
            }
            if !crate::model::EndpointObservation::is_default_operation(&rec.key.operation) {
                let surface_label = rec.key.surface_label();
                let method_ep = format!(
                    "{} {}{}",
                    rec.key.method, rec.key.origin, rec.key.path_template
                );
                let ep_only = format!("{}{}", rec.key.origin, rec.key.path_template);
                let covered_by_blocked_edge = self.blocked_edges.values().any(|e| {
                    !e.waived
                        && (e.surface_key.eq_ignore_ascii_case(&surface_label)
                            || e.surface_key.eq_ignore_ascii_case(&method_ep)
                            || e.surface_key.eq_ignore_ascii_case(&ep_only)
                            || e.surface_key.eq_ignore_ascii_case(&rec.key.origin))
                });
                let has_unsatisfied_axes = rec.depth
                    == crate::model::PenetrationDepth::HandlerReached
                    && !rec.required_axes.is_empty()
                    && !rec.required_axes.is_subset(&rec.evaluated_axes);
                if !covered_by_blocked_edge
                    && (rec.depth == crate::model::PenetrationDepth::Unprobed
                        || has_unsatisfied_axes)
                {
                    incomplete_non_wildcard_ops_count += 1;
                }
            }
        }
        let open_anomaly_leads_count = self.anomaly_leads.values().filter(|l| !l.resolved).count();

        let directed_mode = self.policy.mission_mode == MissionMode::Directed;
        let is_coverage_satisfied = settled_intents_count > 0
            && verdictless_exhausted_count == 0
            && active_or_claimed_intents == 0
            && parked_intents_count == 0
            && guard_parked_intents_count == 0
            && (directed_mode
                || (unprobed_write_endpoints.is_empty()
                    && single_role_auth_gaps.is_empty()
                    && incomplete_non_wildcard_ops_count == 0))
            && open_anomaly_leads_count == 0
            && open_risk_follow_ups.is_empty()
            && !critic_inconclusive
            && opaque_surfaces.is_empty()
            && gate_blocked_intents.is_empty()
            && explicit_blocked_edges.is_empty();

        let phase = match self.operational_state {
            CaseOperationalState::Stopped => CaseExecutionPhase::Stopped,
            CaseOperationalState::Paused => CaseExecutionPhase::Paused,
            CaseOperationalState::Active => {
                if guard_parked_intents_count > 0 {
                    CaseExecutionPhase::Stalled
                } else if active_or_claimed_intents > 0 {
                    CaseExecutionPhase::Active
                } else if parked_intents_count > 0 || self.pending_approvals_count() > 0 {
                    CaseExecutionPhase::BlockedOnPrerequisites
                } else if settled_intents_count > 0 && is_coverage_satisfied {
                    CaseExecutionPhase::Completed
                } else if (settled_intents_count > 0
                    || verdictless_exhausted_count > 0
                    || !explicit_blocked_edges.is_empty()
                    || !gate_blocked_intents.is_empty())
                    && (has_partial_gate_note || has_settled_gate_note)
                {
                    CaseExecutionPhase::NeedsOperatorReview
                } else if settled_intents_count == 0
                    && self.gaps.values().any(|g| g.status == GapStatus::Open)
                {
                    CaseExecutionPhase::BlockedOnPrerequisites
                } else {
                    CaseExecutionPhase::Active
                }
            }
        };

        CaseCompletionAudit {
            phase,
            settled_intents_count,
            active_or_claimed_intents,
            parked_intents_count,
            guard_parked_intents_count,
            unclosed_goals_count,
            unprobed_write_endpoints,
            unprobed_read_endpoints_count,
            single_role_auth_gaps,
            open_risk_follow_ups,
            opaque_surfaces,
            gate_blocked_intents,
            critic_inconclusive,
            pending_verifications_count,
            is_coverage_satisfied,
            unprobed_operations_count,
            outer_gated_operations_count,
            schema_rejected_operations_count,
            handler_evaluated_operations_count,
            open_anomaly_leads_count,
            explicit_blocked_edges,
        }
    }

    fn method_probed_meaningfully(
        &self,
        node: &EndpointCoverageNode,
        primary_origin: &str,
        m_up: &str,
        settled_verdict_methods: &BTreeSet<(String, String, String)>,
        has_any_verdict_intents: bool,
    ) -> bool {
        if m_up == EndpointCoverageNode::DISCOVERED_METHOD {
            return false;
        }
        let mut candidate_origins: Vec<String> = vec![
            normalize_web_origin_url(primary_origin)
                .unwrap_or_else(|| primary_origin.trim().to_string()),
        ];
        for orig in &node.origins {
            let norm = normalize_web_origin_url(orig).unwrap_or_else(|| orig.trim().to_string());
            if !candidate_origins.contains(&norm) {
                candidate_origins.push(norm);
            }
        }

        for orig in &candidate_origins {
            if settled_verdict_methods.contains(&(
                orig.clone(),
                node.path_template.clone(),
                m_up.to_string(),
            )) {
                return true;
            }
        }

        let mut saw_indexed_wire_obs = false;
        for orig in &candidate_origins {
            let key = (orig.clone(), node.path_template.clone(), m_up.to_string());
            if let Some(bucket) = self.method_wire_index.get(&key) {
                saw_indexed_wire_obs = true;
                for obs in bucket {
                    if !obs.on_wire {
                        continue;
                    }
                    if self.is_obs_default_business_success(obs) {
                        return true;
                    }
                    if obs.status == Some(405)
                        && !self.is_obs_origin_fault(obs)
                        && obs.signal != EndpointSignal::WafBlock
                    {
                        return true;
                    }
                    if matches!(obs.status, Some(403 | 400 | 409 | 422))
                        && !self.is_obs_default_outer_gate_block(obs)
                        && (self.has_positive_baseline_for_method(orig, &node.path_template, m_up)
                            || !has_any_verdict_intents)
                    {
                        return true;
                    }
                }
            }
        }
        if saw_indexed_wire_obs {
            return false;
        }

        // Snapshot fallback when `method_wire_index` has no entries for this route:
        node.methods.iter().any(|(m, cov)| {
            m.eq_ignore_ascii_case(m_up)
                && cov.vectors.values().any(|vc| {
                    vc.roles.values().any(|outcome| {
                        if !outcome.on_wire
                            || matches!(
                                outcome.signal,
                                EndpointSignal::WafBlock
                                    | EndpointSignal::Soft404
                                    | EndpointSignal::Soft500
                                    | EndpointSignal::TransportError
                                    | EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::Discovered
                            )
                        {
                            return false;
                        }
                        let Some(st) = outcome.status else {
                            return false;
                        };
                        if self.matches_origin_fault_baseline(
                            primary_origin,
                            st,
                            outcome.last_body_len,
                        ) {
                            return false;
                        }
                        (200..300).contains(&st)
                            || st == 405
                            || (matches!(st, 403 | 400 | 409 | 422) && !has_any_verdict_intents)
                    })
                })
        })
    }
}

pub(crate) fn is_authenticated_role_name(role: &str) -> bool {
    is_authenticated_role(role)
}

fn is_authenticated_role(role: &str) -> bool {
    let lc = role.trim().to_ascii_lowercase();
    !lc.is_empty()
        && !is_synthetic_role(&lc)
        && !matches!(
            lc.as_str(),
            "anon" | "anonymous" | "unauth" | "unauthenticated"
        )
}

fn looks_like_api_or_data_route(
    path_template: &str,
    method: &str,
    cov: &EndpointMethodCoverage,
) -> bool {
    if is_static_asset_path(path_template) {
        return false;
    }
    let lc = path_template.to_ascii_lowercase();
    if lc.starts_with("/.well-known/")
        || lc.ends_with("/openapi.json")
        || lc.ends_with("/swagger.json")
        || lc == "/robots.txt"
        || lc == "/favicon.ico"
    {
        return false;
    }
    let has_id_slot = path_template.contains("{id}")
        || path_template.contains("{uuid}")
        || path_template.contains("/{");
    if !has_id_slot {
        let last_seg = lc.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if matches!(
            last_seg,
            "login" | "logout" | "signin" | "signout" | "health" | "healthz" | "readyz" | "ping"
        ) {
            return false;
        }
    }
    has_id_slot
        || cov.vectors.keys().any(|v| !v.is_empty())
        || matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
        || lc == "/api"
        || lc.starts_with("/api/")
        || lc.contains("/api/")
        || lc == "/graphql"
        || lc.starts_with("/graphql/")
        || lc.ends_with("/graphql")
        || lc.starts_with("/rest/")
        || lc.contains("/rest/")
        || lc.starts_with("/rpc/")
        || lc.contains("/rpc/")
        || lc.starts_with("/trpc/")
        || lc.contains("/trpc/")
        || lc.starts_with("/odata/")
        || lc.contains("/odata/")
        || lc == "/admin"
        || lc.starts_with("/admin/")
        || lc.contains("/admin/")
        || lc == "/internal"
        || lc.starts_with("/internal/")
        || lc.contains("/internal/")
        || lc.ends_with(".json")
        || lc.ends_with(".xml")
        || lc.split('/').any(|seg| {
            seg.strip_prefix('v')
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
}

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

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AttackGraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AttackGraphEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AttackGraphView {
    pub case_id: String,
    pub revision: u64,
    pub nodes: Vec<AttackGraphNode>,
    pub edges: Vec<AttackGraphEdge>,
}
