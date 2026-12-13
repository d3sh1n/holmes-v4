//! Pure, secret-scrubbing graph projection from `CaseState`, `LedgerEntry`, `AssetProgram`,
//! and `MindPalaceStore` into source-attributed [`EstateProjectionPlan`] emissions (`#101` Slice 5, `#111-G`).
//!
//! Security & epistemic invariants:
//! - NEVER reads `<case_dir>/vault/auth_profiles.json` or any filesystem credential vault.
//! - Every node `label`, `summary`, `revoked_reason`, and serialized `metadata` JSON passes through
//!   [`crate::redact::redact_secrets_in_text`] before emission.
//! - Single-Case observational facts (`Primitive`, `ProductModel`, `Invariant`, `DeadEnd`, and
//!   findings without a shared `root_cause_key`) are strictly namespaced by `{case_id}` so
//!   same-ID objects across sibling Cases never collide or overwrite one another (`#111-G`).
//! - Shared cross-Case concepts (`AuthBoundary`, `EndpointTemplate`, `finding_rc:*`) never copy
//!   single-Case free-text prose onto their canonical vertex summary.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};
use url::Url;

use crate::cognition::{
    DeadEnd, Invariant, Primitive, ProductModel, ProductModelEntryKind, VersionedObject,
    capability_matches, is_target_scoped_capability,
};
use crate::events::{Event, LedgerEntry};
use crate::mind_palace::MindPalaceEntry;
use crate::model::{
    AssetPromotionStatus, DiscoveredAsset, EndpointCoverageNode, EndpointSignal, Finding,
    FindingStatus, TargetSpec, VerificationOutcome, VerificationSpec, endpoint_path_template,
};
use crate::program::AssetProgram;
use crate::redact::redact_secrets_in_text;
use crate::state::CaseState;

use super::model::{EstateEdgeKind, EstateEdgeRecord, EstateNodeKind, EstateNodeRecord};

pub(crate) const SOURCE_CASE_PROGRAM: &str = "__program__";
pub(crate) const SOURCE_CASE_PALACE: &str = "__palace__";
pub(crate) const SOURCE_CASE_RAW: &str = "__raw__";

pub(crate) const PRIORITY_TIER_RAW: u8 = 0;
pub(crate) const PRIORITY_TIER_REF_STUB: u8 = 1;
pub(crate) const PRIORITY_TIER_AUTHORITATIVE: u8 = 2;

/// Sanitize all textual and metadata fields on a node via the unified kernel credential redactor.
pub fn redact_node_record(mut node: EstateNodeRecord) -> EstateNodeRecord {
    node.label = redact_secrets_in_text(&node.label);
    node.summary = redact_secrets_in_text(&node.summary);
    node.metadata = redact_metadata_value(&node.metadata);
    node
}

pub(crate) fn redact_metadata_value(meta: &Value) -> Value {
    if meta.is_null() || meta.as_object().is_some_and(|m| m.is_empty()) {
        return json!({});
    }
    if let Ok(raw_meta) = serde_json::to_string(meta) {
        let scrubbed = redact_secrets_in_text(&raw_meta);
        serde_json::from_str(&scrubbed).unwrap_or_else(|_| json!({ "redacted": true }))
    } else {
        json!({})
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EstateProjectionMode {
    /// Incremental ledger delta for a specific `source_case_id`:
    /// deactivates `revoked_or_replaced_objects` first (both node and edge sources), then upserts emissions.
    Delta,
    /// Authoritative `CaseState` reconciliation for `source_case_id`:
    /// diffs against existing SQLite source rows for `(program_id, source_case_id)`, deactivating omitted
    /// sources and writing only changed rows (`#111-G` `I.5`).
    FullCaseReconcile,
    /// Additive non-Case import (`__program__`, `__palace__`, or `__raw__`):
    /// replaces each touched `source_object_key` without deactivating unmentioned keys.
    AdditiveSourceUpsert,
}

#[derive(Clone, Debug)]
pub(crate) struct NodeSourceEmission {
    pub kind: EstateNodeKind,
    pub canonical_key: String,
    pub source_object_key: String,
    pub priority_tier: u8,
    pub active: bool,
    pub revoked_reason: Option<String>,
    pub label: String,
    pub summary: String,
    pub metadata: Value,
    pub expires_at_ms: Option<u64>,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct EdgeSourceEmission {
    pub src_kind: EstateNodeKind,
    pub src_key: String,
    pub dst_kind: EstateNodeKind,
    pub dst_key: String,
    pub kind: EstateEdgeKind,
    pub source_object_key: String,
    pub active: bool,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct EstateProjectionPlan {
    pub source_case_id: String,
    pub mode: EstateProjectionMode,
    /// Map of `source_object_key -> optional_revoked_reason` whose prior node and edge source rows
    /// for `(program_id, source_case_id)` must be deactivated before applying new emissions.
    pub revoked_or_replaced_objects: BTreeMap<String, Option<String>>,
    pub node_sources: Vec<NodeSourceEmission>,
    pub edge_sources: Vec<EdgeSourceEmission>,
}

type NodeSourceKey = (EstateNodeKind, String, String);
type EdgeSourceKey = (
    EstateNodeKind,
    String,
    EstateNodeKind,
    String,
    EstateEdgeKind,
    String,
);

struct PlanBuilder {
    source_case_id: String,
    mode: EstateProjectionMode,
    revoked_or_replaced_objects: BTreeMap<String, Option<String>>,
    seen_objects: HashSet<String>,
    emitted_shared_helpers: HashSet<String>,
    redact_cache: HashMap<String, String>,
    nodes: BTreeMap<NodeSourceKey, NodeSourceEmission>,
    edges: BTreeMap<EdgeSourceKey, EdgeSourceEmission>,
}

impl PlanBuilder {
    fn new(source_case_id: impl Into<String>, mode: EstateProjectionMode) -> Self {
        Self {
            source_case_id: source_case_id.into(),
            mode,
            revoked_or_replaced_objects: BTreeMap::new(),
            seen_objects: HashSet::new(),
            emitted_shared_helpers: HashSet::new(),
            redact_cache: HashMap::new(),
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
        }
    }

    fn redact_cached(&mut self, raw: &str) -> String {
        if let Some(cached) = self.redact_cache.get(raw) {
            return cached.clone();
        }
        let scrubbed = redact_secrets_in_text(raw);
        if self.redact_cache.len() < 4096 {
            self.redact_cache.insert(raw.to_string(), scrubbed.clone());
        }
        scrubbed
    }

    /// Begin projecting (or revoking) a logical ledger object identified by `source_object_key`.
    /// Clears any earlier buffered emissions for `source_object_key` within the same batch ONLY if
    /// `source_object_key` was already touched earlier in this batch, avoiding O(N^2) scans on large Cases.
    fn begin_object(&mut self, source_object_key: &str, revoked_reason: Option<String>) {
        let clean_reason = revoked_reason
            .map(|r| redact_secrets_in_text(r.trim()))
            .filter(|s| !s.is_empty());
        if self.mode != EstateProjectionMode::FullCaseReconcile {
            self.revoked_or_replaced_objects
                .insert(source_object_key.to_string(), clean_reason);
        }
        if !self.seen_objects.insert(source_object_key.to_string()) {
            self.nodes
                .retain(|(_, _, obj_key), _| obj_key != source_object_key);
            self.edges
                .retain(|(_, _, _, _, _, obj_key), _| obj_key != source_object_key);
        }
    }

    fn begin_shared_helper_once(&mut self, helper_object_key: &str) -> bool {
        if !self
            .emitted_shared_helpers
            .insert(helper_object_key.to_string())
        {
            return false;
        }
        self.begin_object(helper_object_key, None);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn put_node(
        &mut self,
        kind: EstateNodeKind,
        canonical_key: impl Into<String>,
        source_object_key: &str,
        priority_tier: u8,
        active: bool,
        revoked_reason: Option<String>,
        label: impl Into<String>,
        summary: impl Into<String>,
        metadata: Value,
        expires_at_ms: Option<u64>,
        updated_at_ms: u64,
    ) {
        let key = canonical_key.into().trim().to_string();
        if key.is_empty() {
            return;
        }
        let raw_label = label.into();
        let clean_label = if raw_label.trim().is_empty() {
            key.clone()
        } else {
            redact_secrets_in_text(&raw_label)
        };
        let raw_summary = summary.into();
        let clean_summary = if raw_summary.trim().is_empty() {
            String::new()
        } else {
            redact_secrets_in_text(&raw_summary)
        };
        let clean_reason = revoked_reason
            .map(|r| redact_secrets_in_text(r.trim()))
            .filter(|s| !s.is_empty());
        let clean_meta = redact_metadata_value(&metadata);

        let em = NodeSourceEmission {
            kind,
            canonical_key: key.clone(),
            source_object_key: source_object_key.to_string(),
            priority_tier,
            active,
            revoked_reason: clean_reason,
            label: clean_label,
            summary: clean_summary,
            metadata: clean_meta,
            expires_at_ms,
            updated_at_ms,
        };

        let map_key = (kind, key, source_object_key.to_string());
        match self.nodes.get(&map_key) {
            Some(existing)
                if existing.active == em.active && existing.priority_tier > em.priority_tier => {}
            _ => {
                self.nodes.insert(map_key, em);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn put_pre_redacted_node(
        &mut self,
        kind: EstateNodeKind,
        canonical_key: String,
        source_object_key: &str,
        priority_tier: u8,
        label: String,
        summary: String,
        metadata: Value,
        updated_at_ms: u64,
    ) {
        let key = canonical_key.trim().to_string();
        if key.is_empty() {
            return;
        }
        let em = NodeSourceEmission {
            kind,
            canonical_key: key.clone(),
            source_object_key: source_object_key.to_string(),
            priority_tier,
            active: true,
            revoked_reason: None,
            label: if label.trim().is_empty() {
                key.clone()
            } else {
                label
            },
            summary,
            metadata,
            expires_at_ms: None,
            updated_at_ms,
        };
        let map_key = (kind, key, source_object_key.to_string());
        match self.nodes.get(&map_key) {
            Some(existing)
                if existing.active == em.active && existing.priority_tier > em.priority_tier => {}
            _ => {
                self.nodes.insert(map_key, em);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn put_edge(
        &mut self,
        src_kind: EstateNodeKind,
        src_key: impl Into<String>,
        dst_kind: EstateNodeKind,
        dst_key: impl Into<String>,
        kind: EstateEdgeKind,
        source_object_key: &str,
        updated_at_ms: u64,
    ) {
        let sk = src_key.into().trim().to_string();
        let dk = dst_key.into().trim().to_string();
        if sk.is_empty() || dk.is_empty() || (src_kind == dst_kind && sk == dk) {
            return;
        }
        let map_key = (
            src_kind,
            sk.clone(),
            dst_kind,
            dk.clone(),
            kind,
            source_object_key.to_string(),
        );
        self.edges.insert(
            map_key,
            EdgeSourceEmission {
                src_kind,
                src_key: sk,
                dst_kind,
                dst_key: dk,
                kind,
                source_object_key: source_object_key.to_string(),
                active: true,
                updated_at_ms,
            },
        );
    }

    fn finish(self) -> EstateProjectionPlan {
        EstateProjectionPlan {
            source_case_id: self.source_case_id,
            mode: self.mode,
            revoked_or_replaced_objects: self.revoked_or_replaced_objects,
            node_sources: self.nodes.into_values().collect(),
            edge_sources: self.edges.into_values().collect(),
        }
    }
}

fn case_ns(case_id: Option<&str>) -> String {
    case_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(SOURCE_CASE_PROGRAM)
        .to_ascii_lowercase()
}

pub(crate) fn slugify_atom(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

fn parent_domain_of_host(host: &str) -> Option<String> {
    let h = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || h.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = h.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() >= 3 {
        Some(labels[1..].join("."))
    } else if labels.len() == 2 {
        Some(h)
    } else {
        None
    }
}

/// Pure concept formatting for shared `AuthBoundary` vertices (zero single-Case prose leak).
pub(crate) fn pure_auth_boundary_display(
    canonical_key: &str,
    role_hint: Option<&str>,
    capability_kind_hint: Option<&str>,
) -> (String, String, Value) {
    if let Some(role_slug) = canonical_key.strip_prefix("auth:role:") {
        let r = role_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(role_slug);
        (
            format!("Auth boundary ({r})"),
            format!("Authenticated role boundary '{r}' (redacted; no raw credentials stored)"),
            json!({ "role": r }),
        )
    } else if let Some(bid) = canonical_key.strip_prefix("auth:boundary:") {
        (
            format!("Trust boundary ({bid})"),
            format!("Shared trust/authority boundary '{bid}'"),
            json!({ "boundary_id": bid }),
        )
    } else {
        let meta = if let Some(ck) = capability_kind_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            json!({ "boundary_key": canonical_key, "capability_kind": ck })
        } else {
            json!({ "boundary_key": canonical_key })
        };
        (
            canonical_key.to_string(),
            format!("Shared authentication boundary '{canonical_key}'"),
            meta,
        )
    }
}

/// Resolve an unstructured target reference string (from `Primitive.target`, `Finding.target`, etc.)
/// into `(EstateNodeKind, canonical_key)` and ensure its structural parent nodes exist at `PRIORITY_TIER_REF_STUB`.
fn resolve_and_emit_target_ref(
    b: &mut PlanBuilder,
    raw_target: &str,
    source_object_key: &str,
    now_ms: u64,
) -> (EstateNodeKind, String) {
    let trimmed = raw_target.trim();
    if let Some(rest) = trimmed.strip_prefix("org:") {
        let key = format!("org:{}", rest.trim().to_ascii_lowercase());
        b.put_node(
            EstateNodeKind::Organization,
            &key,
            source_object_key,
            PRIORITY_TIER_REF_STUB,
            true,
            None,
            trimmed,
            "",
            json!({}),
            None,
            now_ms,
        );
        return (EstateNodeKind::Organization, key);
    }
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && let Ok(parsed) = Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        let mut bare = parsed.clone();
        bare.set_path("");
        bare.set_query(None);
        bare.set_fragment(None);
        let origin_key = bare.to_string().trim_end_matches('/').to_ascii_lowercase();
        b.put_node(
            EstateNodeKind::WebOrigin,
            &origin_key,
            source_object_key,
            PRIORITY_TIER_REF_STUB,
            true,
            None,
            &origin_key,
            "",
            json!({ "host": host.to_ascii_lowercase() }),
            None,
            now_ms,
        );
        if let Some(dom) = parent_domain_of_host(host) {
            b.put_node(
                EstateNodeKind::Domain,
                &dom,
                source_object_key,
                PRIORITY_TIER_REF_STUB,
                true,
                None,
                &dom,
                "",
                json!({}),
                None,
                now_ms,
            );
            b.put_edge(
                EstateNodeKind::Domain,
                &dom,
                EstateNodeKind::WebOrigin,
                &origin_key,
                EstateEdgeKind::ServesOrigin,
                source_object_key,
                now_ms,
            );
        }
        let path = parsed.path();
        if !path.is_empty() && path != "/" {
            let tpl = endpoint_path_template(path);
            let ep_key = format!("{origin_key}{tpl}");
            b.put_node(
                EstateNodeKind::EndpointTemplate,
                &ep_key,
                source_object_key,
                PRIORITY_TIER_REF_STUB,
                true,
                None,
                &tpl,
                "",
                json!({ "origin": origin_key, "path_template": tpl }),
                None,
                now_ms,
            );
            b.put_edge(
                EstateNodeKind::WebOrigin,
                &origin_key,
                EstateNodeKind::EndpointTemplate,
                &ep_key,
                EstateEdgeKind::ExposesEndpoint,
                source_object_key,
                now_ms,
            );
            return (EstateNodeKind::EndpointTemplate, ep_key);
        }
        return (EstateNodeKind::WebOrigin, origin_key);
    }
    if let Some(wc) = trimmed.to_ascii_lowercase().strip_prefix("*.") {
        let dom = wc.trim_end_matches('.').to_string();
        b.put_node(
            EstateNodeKind::Domain,
            &dom,
            source_object_key,
            PRIORITY_TIER_REF_STUB,
            true,
            None,
            trimmed,
            "",
            json!({ "wildcard": true }),
            None,
            now_ms,
        );
        return (EstateNodeKind::Domain, dom);
    }
    if trimmed.contains(':')
        && !trimmed.starts_with("repo:")
        && !trimmed.starts_with("binary:")
        && !trimmed.starts_with("lab:")
    {
        let key = trimmed.to_ascii_lowercase();
        b.put_node(
            EstateNodeKind::HostPort,
            &key,
            source_object_key,
            PRIORITY_TIER_REF_STUB,
            true,
            None,
            &key,
            "",
            json!({}),
            None,
            now_ms,
        );
        if let Some((host, _)) = key.rsplit_once(':')
            && let Some(dom) = parent_domain_of_host(host)
        {
            b.put_node(
                EstateNodeKind::Domain,
                &dom,
                source_object_key,
                PRIORITY_TIER_REF_STUB,
                true,
                None,
                &dom,
                "",
                json!({}),
                None,
                now_ms,
            );
            b.put_edge(
                EstateNodeKind::Domain,
                &dom,
                EstateNodeKind::HostPort,
                &key,
                EstateEdgeKind::ResolvesTo,
                source_object_key,
                now_ms,
            );
        }
        return (EstateNodeKind::HostPort, key);
    }
    if trimmed.contains('.') && !trimmed.contains('/') && !trimmed.contains(' ') {
        let dom = trimmed.trim_end_matches('.').to_ascii_lowercase();
        b.put_node(
            EstateNodeKind::Domain,
            &dom,
            source_object_key,
            PRIORITY_TIER_REF_STUB,
            true,
            None,
            &dom,
            "",
            json!({}),
            None,
            now_ms,
        );
        return (EstateNodeKind::Domain, dom);
    }
    let key = trimmed.to_ascii_lowercase();
    b.put_node(
        EstateNodeKind::TechComponent,
        &key,
        source_object_key,
        PRIORITY_TIER_REF_STUB,
        true,
        None,
        trimmed,
        "",
        json!({}),
        None,
        now_ms,
    );
    (EstateNodeKind::TechComponent, key)
}

fn project_target_spec_with_source(
    b: &mut PlanBuilder,
    program_id: &str,
    spec: &TargetSpec,
    case_id: Option<&str>,
    source_object_key: &str,
    now_ms: u64,
) -> (EstateNodeKind, String) {
    let (kind, key, label, summary, meta) = match spec {
        TargetSpec::Organization {
            id,
            name,
            aliases,
            icp_or_asn,
            notes,
        } => (
            EstateNodeKind::Organization,
            format!("org:{}", id.to_ascii_lowercase()),
            name.clone(),
            notes.clone().unwrap_or_default(),
            json!({ "aliases": aliases, "icp_or_asn": icp_or_asn }),
        ),
        TargetSpec::DomainWildcard {
            pattern,
            exclude_hosts,
            notes,
        } => {
            let dom = pattern
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            (
                EstateNodeKind::Domain,
                dom,
                pattern.clone(),
                notes.clone().unwrap_or_default(),
                json!({ "pattern": pattern, "exclude_hosts": exclude_hosts }),
            )
        }
        TargetSpec::WebOrigin { origin, notes } => {
            let key = origin.trim_end_matches('/').to_ascii_lowercase();
            (
                EstateNodeKind::WebOrigin,
                key.clone(),
                key,
                notes.clone().unwrap_or_default(),
                json!({}),
            )
        }
        TargetSpec::HostPort {
            host,
            port,
            protocol,
        } => {
            let key = spec.canonical_key();
            (
                EstateNodeKind::HostPort,
                key.clone(),
                spec.display_label(),
                protocol.clone().unwrap_or_default(),
                json!({ "host": host, "port": port, "protocol": protocol }),
            )
        }
        TargetSpec::Cidr { cidr, notes } => (
            EstateNodeKind::HostPort,
            cidr.trim().to_ascii_lowercase(),
            cidr.clone(),
            notes.clone().unwrap_or_default(),
            json!({ "cidr": true }),
        ),
        TargetSpec::RepoPath {
            id,
            path,
            commit,
            bound_web_origin,
        } => (
            EstateNodeKind::TechComponent,
            format!("repo:{}", id.to_ascii_lowercase()),
            format!("repo:{id}"),
            path.clone(),
            json!({ "commit": commit, "bound_web_origin": bound_web_origin }),
        ),
        TargetSpec::BinaryFile {
            id,
            path,
            sha256,
            format,
        } => (
            EstateNodeKind::TechComponent,
            format!("binary:{}", id.to_ascii_lowercase()),
            format!("binary:{id}"),
            path.clone(),
            json!({ "sha256": sha256, "format": format }),
        ),
        TargetSpec::ContainerLab {
            id,
            image,
            network,
            notes,
        } => (
            EstateNodeKind::TechComponent,
            format!("lab:{}", id.to_ascii_lowercase()),
            image.clone(),
            notes.clone().unwrap_or_default(),
            json!({ "image": image, "network": network }),
        ),
    };

    b.put_node(
        kind,
        &key,
        source_object_key,
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        label,
        summary,
        meta,
        None,
        now_ms,
    );
    b.put_edge(
        EstateNodeKind::Program,
        program_id,
        kind,
        &key,
        EstateEdgeKind::OwnsScope,
        source_object_key,
        now_ms,
    );
    if let Some(host) = spec.primary_host()
        && let Some(dom) = parent_domain_of_host(&host)
        && !(kind == EstateNodeKind::Domain && key == dom)
    {
        b.put_node(
            EstateNodeKind::Domain,
            &dom,
            source_object_key,
            PRIORITY_TIER_REF_STUB,
            true,
            None,
            &dom,
            "",
            json!({}),
            None,
            now_ms,
        );
        let edge_kind = if kind == EstateNodeKind::WebOrigin {
            EstateEdgeKind::ServesOrigin
        } else {
            EstateEdgeKind::ResolvesTo
        };
        b.put_edge(
            EstateNodeKind::Domain,
            &dom,
            kind,
            &key,
            edge_kind,
            source_object_key,
            now_ms,
        );
    }
    if let Some(cid) = case_id {
        b.put_edge(
            kind,
            &key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            source_object_key,
            now_ms,
        );
    }
    (kind, key)
}

fn project_target_spec(
    b: &mut PlanBuilder,
    program_id: &str,
    spec: &TargetSpec,
    case_id: Option<&str>,
    now_ms: u64,
) -> (EstateNodeKind, String) {
    let src_obj_key = format!("target:{}", spec.canonical_key());
    b.begin_object(&src_obj_key, None);
    project_target_spec_with_source(b, program_id, spec, case_id, &src_obj_key, now_ms)
}

fn project_discovered_asset(
    b: &mut PlanBuilder,
    program_id: &str,
    asset: &DiscoveredAsset,
    case_id: Option<&str>,
    now_ms: u64,
) {
    let src_obj_key = format!("asset:{}", asset.id.to_ascii_lowercase());
    if asset.status != AssetPromotionStatus::Promoted {
        if asset.status == AssetPromotionStatus::Rejected {
            b.begin_object(&src_obj_key, asset.decision_reason.clone());
        }
        return;
    }
    b.begin_object(&src_obj_key, None);
    let (dst_kind, dst_key) = project_target_spec_with_source(
        b,
        program_id,
        &asset.target,
        case_id,
        &src_obj_key,
        now_ms,
    );
    let (src_kind, src_key) =
        resolve_and_emit_target_ref(b, &asset.source_target_key, &src_obj_key, now_ms);
    b.put_edge(
        src_kind,
        src_key,
        dst_kind,
        dst_key,
        EstateEdgeKind::ResolvesTo,
        &src_obj_key,
        now_ms,
    );
}

fn project_endpoint_node(b: &mut PlanBuilder, ep: &EndpointCoverageNode, now_ms: u64) {
    let origin_key = ep.origin.trim_end_matches('/').to_ascii_lowercase();
    if origin_key.is_empty() || ep.path_template.trim().is_empty() {
        return;
    }
    let origin_obj_key = format!("endpoints_origin:{origin_key}");
    if b.begin_shared_helper_once(&origin_obj_key) {
        resolve_and_emit_target_ref(b, &origin_key, &origin_obj_key, now_ms);
    }

    let ep_key = format!("{origin_key}{}", ep.path_template.trim());
    let src_obj_key = format!("endpoint:{ep_key}");
    b.begin_object(&src_obj_key, None);

    let methods_set: BTreeSet<String> = ep.methods.keys().map(|m| m.trim().to_string()).collect();
    let clean_origin = b.redact_cached(&origin_key);
    let clean_tpl = redact_secrets_in_text(ep.path_template.trim());
    let methods_vec: Vec<String> = methods_set
        .into_iter()
        .map(|m| b.redact_cached(&m))
        .collect();
    let mut allowed_roles_set = BTreeSet::new();
    for mc in ep.methods.values() {
        for vc in mc.vectors.values() {
            for (role, outcome) in &vc.roles {
                let r = role.trim();
                if !r.is_empty()
                    && !crate::model::is_synthetic_role(r)
                    && !matches!(
                        r.to_ascii_lowercase().as_str(),
                        "none" | "anonymous" | "unauthenticated"
                    )
                    && outcome.signal == EndpointSignal::Allowed
                {
                    allowed_roles_set.insert(r.to_string());
                }
            }
        }
    }
    let raw_roles: Vec<String> = allowed_roles_set.into_iter().collect();
    let allowed_roles: Vec<String> = raw_roles.iter().map(|r| b.redact_cached(r)).collect();

    let label = format!("{} {}", methods_vec.join(","), clean_tpl);
    let summary = if allowed_roles.is_empty() {
        format!("Endpoint {clean_tpl} on {clean_origin}")
    } else {
        format!(
            "Endpoint {clean_tpl} on {clean_origin} (roles: {})",
            allowed_roles.join(", ")
        )
    };
    b.put_pre_redacted_node(
        EstateNodeKind::EndpointTemplate,
        ep_key.clone(),
        &src_obj_key,
        PRIORITY_TIER_AUTHORITATIVE,
        label,
        summary,
        json!({
            "origin": clean_origin,
            "path_template": clean_tpl,
            "methods": methods_vec,
            "allowed_roles": allowed_roles,
        }),
        now_ms,
    );
    b.put_edge(
        EstateNodeKind::WebOrigin,
        &origin_key,
        EstateNodeKind::EndpointTemplate,
        &ep_key,
        EstateEdgeKind::ExposesEndpoint,
        &src_obj_key,
        now_ms,
    );

    for role in raw_roles {
        let auth_key = format!("auth:role:{}", slugify_atom(&role));
        let role_obj_key = format!("endpoints_role:{origin_key}:{auth_key}");
        if !b.begin_shared_helper_once(&role_obj_key) {
            continue;
        }
        let (ab_label, ab_summary, ab_meta) =
            pure_auth_boundary_display(&auth_key, Some(&role), None);
        b.put_node(
            EstateNodeKind::AuthBoundary,
            &auth_key,
            &role_obj_key,
            PRIORITY_TIER_AUTHORITATIVE,
            true,
            None,
            ab_label,
            ab_summary,
            ab_meta,
            None,
            now_ms,
        );
        b.put_edge(
            EstateNodeKind::WebOrigin,
            &origin_key,
            EstateNodeKind::AuthBoundary,
            &auth_key,
            EstateEdgeKind::SharesAuthBoundary,
            &role_obj_key,
            now_ms,
        );
    }
}

fn project_primitive(b: &mut PlanBuilder, prim: &Primitive, case_id: Option<&str>, now_ms: u64) {
    let ns = case_ns(case_id);
    let prim_id_lc = prim.id.to_ascii_lowercase();
    let prim_key = format!("primitive:{ns}:{prim_id_lc}");
    let src_obj_key = format!("primitive:{prim_id_lc}");

    if prim.invalidated {
        b.begin_object(&src_obj_key, prim.invalidated_reason.clone());
        b.put_node(
            EstateNodeKind::Primitive,
            &prim_key,
            &src_obj_key,
            PRIORITY_TIER_AUTHORITATIVE,
            false,
            prim.invalidated_reason.clone(),
            format!("{}: {}", prim.kind, prim.id),
            &prim.summary,
            json!({
                "case_id": case_id,
                "primitive_id": prim.id,
                "capability_kind": prim.kind,
                "target": prim.target,
                "conditions": prim.conditions,
                "verified": prim.verified,
                "invalidated": true,
            }),
            None,
            now_ms,
        );
        return;
    }

    b.begin_object(&src_obj_key, None);
    let (t_kind, t_key) = resolve_and_emit_target_ref(b, &prim.target, &src_obj_key, now_ms);
    b.put_node(
        EstateNodeKind::Primitive,
        &prim_key,
        &src_obj_key,
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        format!("{}: {}", prim.kind, prim.id),
        &prim.summary,
        json!({
            "case_id": case_id,
            "primitive_id": prim.id,
            "capability_kind": prim.kind,
            "target": prim.target,
            "conditions": prim.conditions,
            "verified": prim.verified,
        }),
        None,
        now_ms,
    );
    b.put_edge(
        EstateNodeKind::Primitive,
        &prim_key,
        t_kind,
        &t_key,
        EstateEdgeKind::UnlocksCapability,
        &src_obj_key,
        now_ms,
    );
    if let Some(cid) = case_id {
        b.put_edge(
            EstateNodeKind::Primitive,
            &prim_key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            &src_obj_key,
            now_ms,
        );
    }

    if capability_matches(&prim.kind, "auth_session") || is_target_scoped_capability(&prim.kind) {
        let explicit_tag = prim.conditions.iter().find_map(|c| {
            let lc = c.trim().to_ascii_lowercase();
            for prefix in ["boundary:", "sso:", "realm:", "issuer:", "cookie_domain:"] {
                if let Some(rest) = lc.strip_prefix(prefix) {
                    let s = slugify_atom(rest);
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            None
        });
        let boundary_key = if let Some(tag) = explicit_tag {
            format!("auth:{tag}")
        } else if let Ok(u) = Url::parse(&t_key)
            && let Some(h) = u.host_str()
            && let Some(dom) = parent_domain_of_host(h)
        {
            format!("auth:{dom}:{}", slugify_atom(&prim.kind))
        } else {
            format!("auth:{}", slugify_atom(&prim.kind))
        };
        let origin_target_kind = if t_kind == EstateNodeKind::EndpointTemplate {
            EstateNodeKind::WebOrigin
        } else {
            t_kind
        };
        let origin_target_key = if t_kind == EstateNodeKind::EndpointTemplate {
            Url::parse(&t_key)
                .ok()
                .map(|mut u| {
                    u.set_path("");
                    u.to_string().trim_end_matches('/').to_ascii_lowercase()
                })
                .unwrap_or_else(|| t_key.clone())
        } else {
            t_key
        };
        let (ab_label, ab_summary, ab_meta) =
            pure_auth_boundary_display(&boundary_key, None, Some(&prim.kind));
        b.put_node(
            EstateNodeKind::AuthBoundary,
            &boundary_key,
            &src_obj_key,
            PRIORITY_TIER_AUTHORITATIVE,
            true,
            None,
            ab_label,
            ab_summary,
            ab_meta,
            None,
            now_ms,
        );
        b.put_edge(
            origin_target_kind,
            &origin_target_key,
            EstateNodeKind::AuthBoundary,
            &boundary_key,
            EstateEdgeKind::SharesAuthBoundary,
            &src_obj_key,
            now_ms,
        );
        b.put_edge(
            EstateNodeKind::Primitive,
            &prim_key,
            EstateNodeKind::AuthBoundary,
            &boundary_key,
            EstateEdgeKind::SharesAuthBoundary,
            &src_obj_key,
            now_ms,
        );
    }
}

fn project_product_model(
    b: &mut PlanBuilder,
    vo: &VersionedObject<ProductModel>,
    case_id: Option<&str>,
    now_ms: u64,
) {
    let Some(pm) = vo.current() else { return };
    let ns = case_ns(case_id);
    let pm_id_lc = pm.id.to_ascii_lowercase();
    let pm_key = format!("product_model:{ns}:{pm_id_lc}");
    let src_obj_key = format!("product_model:{pm_id_lc}");
    b.begin_object(&src_obj_key, None);

    let (t_kind, t_key) = resolve_and_emit_target_ref(b, &pm.target, &src_obj_key, now_ms);
    let summary = pm
        .entries
        .iter()
        .take(4)
        .map(|e| e.statement.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    b.put_node(
        EstateNodeKind::ProductModel,
        &pm_key,
        &src_obj_key,
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        &pm.id,
        summary,
        json!({ "case_id": case_id, "version": pm.version, "target": pm.target }),
        None,
        now_ms,
    );
    b.put_edge(
        t_kind,
        &t_key,
        EstateNodeKind::ProductModel,
        &pm_key,
        EstateEdgeKind::DistilledMechanism,
        &src_obj_key,
        now_ms,
    );
    for entry in &pm.entries {
        if matches!(
            entry.kind,
            ProductModelEntryKind::TrustBoundary | ProductModelEntryKind::AuthoritySource
        ) {
            let ab_key = format!("auth:boundary:{}", slugify_atom(&entry.id));
            let (ab_label, ab_summary, ab_meta) = pure_auth_boundary_display(&ab_key, None, None);
            b.put_node(
                EstateNodeKind::AuthBoundary,
                &ab_key,
                &src_obj_key,
                PRIORITY_TIER_AUTHORITATIVE,
                true,
                None,
                ab_label,
                ab_summary,
                ab_meta,
                None,
                now_ms,
            );
            b.put_edge(
                t_kind,
                &t_key,
                EstateNodeKind::AuthBoundary,
                &ab_key,
                EstateEdgeKind::SharesAuthBoundary,
                &src_obj_key,
                now_ms,
            );
        }
    }
}

fn project_invariant(
    b: &mut PlanBuilder,
    vo: &VersionedObject<Invariant>,
    case_id: Option<&str>,
    known_pm_ids_lc: &BTreeSet<String>,
    now_ms: u64,
) {
    let Some(inv) = vo.current() else { return };
    let ns = case_ns(case_id);
    let inv_id_lc = inv.id.to_ascii_lowercase();
    let inv_key = format!("invariant:{ns}:{inv_id_lc}");
    let src_obj_key = format!("invariant:{inv_id_lc}");
    b.begin_object(&src_obj_key, None);

    let (t_kind, t_key) = resolve_and_emit_target_ref(b, &inv.target, &src_obj_key, now_ms);
    b.put_node(
        EstateNodeKind::Invariant,
        &inv_key,
        &src_obj_key,
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        &inv.id,
        &inv.statement,
        json!({
            "case_id": case_id,
            "version": inv.version,
            "subjects": inv.subjects,
            "conditions": inv.conditions,
        }),
        None,
        now_ms,
    );
    b.put_edge(
        t_kind,
        &t_key,
        EstateNodeKind::Invariant,
        &inv_key,
        EstateEdgeKind::DistilledMechanism,
        &src_obj_key,
        now_ms,
    );
    let ref_pm_lc = inv.product_model_ref.object_id.to_ascii_lowercase();
    if known_pm_ids_lc.contains(&ref_pm_lc) {
        let pm_key = format!("product_model:{ns}:{ref_pm_lc}");
        b.put_edge(
            EstateNodeKind::ProductModel,
            pm_key,
            EstateNodeKind::Invariant,
            &inv_key,
            EstateEdgeKind::DistilledMechanism,
            &src_obj_key,
            now_ms,
        );
    }
}

fn extract_verification_urls(spec: &VerificationSpec) -> Vec<&str> {
    match spec {
        VerificationSpec::HttpReplay { url, .. } => vec![url.as_str()],
        VerificationSpec::HttpSequence { steps } => steps.iter().map(|s| s.url.as_str()).collect(),
        VerificationSpec::HttpRace {
            setup_steps,
            race_requests,
            verify_steps,
            ..
        } => setup_steps
            .iter()
            .chain(race_requests.iter())
            .chain(verify_steps.iter())
            .map(|s| s.url.as_str())
            .collect(),
        VerificationSpec::AsyncOob { trigger_spec, .. } => extract_verification_urls(trigger_spec),
        VerificationSpec::AsyncStatePoll {
            trigger_steps,
            witness_steps,
            negative_control_step,
            ..
        } => trigger_steps
            .iter()
            .chain(witness_steps.iter())
            .chain(negative_control_step.iter().map(AsRef::as_ref))
            .map(|s| s.url.as_str())
            .collect(),
        VerificationSpec::BrowserCheck { start_url, .. } => vec![start_url.as_str()],
        _ => Vec::new(),
    }
}

fn project_finding(
    b: &mut PlanBuilder,
    finding: &Finding,
    case_id: Option<&str>,
    active_prim_ids_lc: &BTreeSet<String>,
    now_ms: u64,
) {
    let ns = case_ns(case_id);
    let fid_lc = finding.id.to_ascii_lowercase();
    let src_obj_key = format!("finding:{fid_lc}");
    let rc_key = finding
        .root_cause_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|k| format!("finding_rc:{}", k.to_ascii_lowercase()))
        .unwrap_or_else(|| format!("finding:{ns}:{fid_lc}"));

    let is_active = matches!(
        finding.status,
        FindingStatus::Verified | FindingStatus::Signed
    );
    if !is_active {
        let was_ever_verified = finding
            .verifications
            .iter()
            .any(|v| v.outcome == VerificationOutcome::Verified);
        if finding.status == FindingStatus::Rejected || was_ever_verified {
            let reason = finding
                .signoff
                .as_ref()
                .map(|s| s.reason.clone())
                .or_else(|| Some(format!("finding_status:{:?}", finding.status)));
            b.begin_object(&src_obj_key, reason.clone());
            b.put_node(
                EstateNodeKind::FindingRootCause,
                &rc_key,
                &src_obj_key,
                PRIORITY_TIER_AUTHORITATIVE,
                false,
                reason,
                &finding.title,
                format!(
                    "[{:?}/{:?}] {}",
                    finding.severity_candidate, finding.class, finding.summary
                ),
                json!({
                    "case_id": case_id,
                    "finding_id": finding.id,
                    "class": finding.class,
                    "class_label": format!("{:?}", finding.class),
                    "severity": finding.severity_candidate,
                    "severity_rank": finding.severity_candidate.severity_rank(),
                    "status": finding.status,
                    "cwe": finding.cwe,
                    "granularity": finding.granularity,
                    "root_cause_key": finding.root_cause_key,
                }),
                None,
                now_ms,
            );
        }
        return;
    }

    b.begin_object(&src_obj_key, None);
    b.put_node(
        EstateNodeKind::FindingRootCause,
        &rc_key,
        &src_obj_key,
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        &finding.title,
        format!(
            "[{:?}/{:?}] {}",
            finding.severity_candidate, finding.class, finding.summary
        ),
        json!({
            "case_id": case_id,
            "finding_id": finding.id,
            "class": finding.class,
            "class_label": format!("{:?}", finding.class),
            "severity": finding.severity_candidate,
            "severity_rank": finding.severity_candidate.severity_rank(),
            "status": finding.status,
            "cwe": finding.cwe,
            "granularity": finding.granularity,
            "root_cause_key": finding.root_cause_key,
        }),
        None,
        now_ms,
    );

    let (t_kind, t_key) = resolve_and_emit_target_ref(b, &finding.target, &src_obj_key, now_ms);
    b.put_edge(
        t_kind,
        &t_key,
        EstateNodeKind::FindingRootCause,
        &rc_key,
        EstateEdgeKind::ConfirmedRootCause,
        &src_obj_key,
        now_ms,
    );

    for raw_url in extract_verification_urls(&finding.verification) {
        let sanitized = crate::model::sanitize_sequence_template_url(raw_url);
        let (v_kind, v_key) = resolve_and_emit_target_ref(b, &sanitized, &src_obj_key, now_ms);
        b.put_edge(
            v_kind,
            v_key,
            EstateNodeKind::FindingRootCause,
            &rc_key,
            EstateEdgeKind::ConfirmedRootCause,
            &src_obj_key,
            now_ms,
        );
    }

    for pid in &finding.primitive_ids {
        let pid_lc = pid.to_ascii_lowercase();
        if active_prim_ids_lc.contains(&pid_lc) {
            let p_key = format!("primitive:{ns}:{pid_lc}");
            b.put_edge(
                EstateNodeKind::Primitive,
                p_key,
                EstateNodeKind::FindingRootCause,
                &rc_key,
                EstateEdgeKind::UnlocksCapability,
                &src_obj_key,
                now_ms,
            );
        }
    }

    if let Some(cid) = case_id {
        b.put_edge(
            EstateNodeKind::FindingRootCause,
            &rc_key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            &src_obj_key,
            now_ms,
        );
    }
}

fn project_dead_end(b: &mut PlanBuilder, de: &DeadEnd, case_id: Option<&str>, now_ms: u64) {
    let ns = case_ns(case_id);
    let slug = slugify_atom(&de.fingerprint);
    let de_key = format!("dead_end:{ns}:{slug}");
    let src_obj_key = format!("dead_end:{slug}");
    b.begin_object(&src_obj_key, None);

    let (t_kind, t_key) = resolve_and_emit_target_ref(b, &de.target, &src_obj_key, now_ms);
    b.put_node(
        EstateNodeKind::DeadEnd,
        &de_key,
        &src_obj_key,
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        &de.fingerprint,
        &de.reason,
        json!({ "case_id": case_id, "fingerprint": de.fingerprint, "target": de.target }),
        None,
        now_ms,
    );
    b.put_edge(
        t_kind,
        t_key,
        EstateNodeKind::DeadEnd,
        &de_key,
        EstateEdgeKind::RuledOutByDeadEnd,
        &src_obj_key,
        now_ms,
    );
    if let Some(cid) = case_id {
        b.put_edge(
            EstateNodeKind::DeadEnd,
            &de_key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            &src_obj_key,
            now_ms,
        );
    }
}

fn emit_mind_palace_entry(
    b: &mut PlanBuilder,
    program_id: &str,
    entry: &MindPalaceEntry,
    now_ms: u64,
) {
    let entry_id_lc = entry.id.to_ascii_lowercase();
    let ep_key = format!("episodic:{entry_id_lc}");
    let src_obj_key = format!("palace:{entry_id_lc}");
    let allowed: Vec<String> = entry.allowed_case_ids.iter().cloned().collect();
    let summary = format!(
        "{} | invariant: {} | hint: {}",
        entry.card.mechanism, entry.card.invariant_pattern, entry.card.verification_hint
    );
    let revoked_reason = entry.revoked.then(|| "mind_palace_revoked".to_string());
    b.begin_object(&src_obj_key, revoked_reason.clone());
    b.put_node(
        EstateNodeKind::EpisodicMechanism,
        &ep_key,
        &src_obj_key,
        PRIORITY_TIER_AUTHORITATIVE,
        !entry.revoked,
        revoked_reason,
        &entry.card.title,
        summary,
        json!({
            "entry_id": entry.id,
            "kind": entry.kind,
            "class": entry.card.class,
            "allowed_case_ids": allowed,
            "expires_at_ms": entry.expires_at_ms,
            "revoked": entry.revoked,
            "source_case_id": entry.card.source_case_id,
            "tags": entry.card.tags,
            "signals": entry.card.signals,
            "target_hint": entry.target_hint,
        }),
        Some(entry.expires_at_ms),
        now_ms.max(entry.published_at_ms),
    );
    if entry.revoked {
        return;
    }
    b.put_edge(
        EstateNodeKind::Program,
        program_id,
        EstateNodeKind::EpisodicMechanism,
        &ep_key,
        EstateEdgeKind::DistilledMechanism,
        &src_obj_key,
        now_ms,
    );
    if let Some(hint) = entry
        .target_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (h_kind, h_key) = resolve_and_emit_target_ref(b, hint, &src_obj_key, now_ms);
        b.put_edge(
            h_kind,
            h_key,
            EstateNodeKind::EpisodicMechanism,
            &ep_key,
            EstateEdgeKind::DistilledMechanism,
            &src_obj_key,
            now_ms,
        );
    }
}

fn emit_case_root(b: &mut PlanBuilder, program_id: &str, state: &CaseState, now_ms: u64) {
    b.begin_object("case_root", None);
    let prog_label = state
        .program_names
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| program_id.to_string());
    b.put_node(
        EstateNodeKind::Program,
        program_id,
        "case_root",
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        prog_label,
        "",
        json!({}),
        None,
        now_ms,
    );
    let case_id = state.case_id.trim();
    if !case_id.is_empty() {
        b.put_node(
            EstateNodeKind::Case,
            case_id,
            "case_root",
            PRIORITY_TIER_AUTHORITATIVE,
            true,
            None,
            case_id,
            &state.objective,
            json!({ "revision": state.revision }),
            None,
            now_ms,
        );
        b.put_edge(
            EstateNodeKind::Program,
            program_id,
            EstateNodeKind::Case,
            case_id,
            EstateEdgeKind::OwnsScope,
            "case_root",
            now_ms,
        );
    }
}

fn active_primitive_ids_lc(prims: &BTreeMap<String, Primitive>) -> BTreeSet<String> {
    prims
        .values()
        .filter(|p| !p.invalidated)
        .map(|p| p.id.to_ascii_lowercase())
        .collect()
}

fn active_product_model_ids_lc(
    models: &BTreeMap<String, VersionedObject<ProductModel>>,
) -> BTreeSet<String> {
    models
        .values()
        .filter_map(|vo| vo.current().map(|m| m.id.to_ascii_lowercase()))
        .collect()
}

pub(crate) fn project_case_state_plan(
    program_id: &str,
    state: &CaseState,
    now_ms: u64,
) -> EstateProjectionPlan {
    let case_id = state.case_id.trim();
    let source_case_id = if case_id.is_empty() {
        SOURCE_CASE_PROGRAM.to_string()
    } else {
        case_id.to_string()
    };
    let cid_opt = (!case_id.is_empty()).then_some(case_id);
    let mut b = PlanBuilder::new(source_case_id, EstateProjectionMode::FullCaseReconcile);

    emit_case_root(&mut b, program_id, state, now_ms);

    let known_pms = active_product_model_ids_lc(&state.product_models);
    let active_prims = active_primitive_ids_lc(&state.primitives);

    for spec in state.targets.values() {
        project_target_spec(&mut b, program_id, spec, cid_opt, now_ms);
    }
    for asset in state.discovered_assets.values() {
        project_discovered_asset(&mut b, program_id, asset, cid_opt, now_ms);
    }
    for ep in state.endpoints.values() {
        project_endpoint_node(&mut b, ep, now_ms);
    }
    for pm in state.product_models.values() {
        project_product_model(&mut b, pm, cid_opt, now_ms);
    }
    for inv in state.invariants.values() {
        project_invariant(&mut b, inv, cid_opt, &known_pms, now_ms);
    }
    for prim in state.primitives.values() {
        project_primitive(&mut b, prim, cid_opt, now_ms);
    }
    for finding in state.findings.values() {
        project_finding(&mut b, finding, cid_opt, &active_prims, now_ms);
    }
    for de in state.dead_ends.values() {
        project_dead_end(&mut b, de, cid_opt, now_ms);
    }
    b.finish()
}

pub(crate) fn project_case_delta_plan(
    program_id: &str,
    state: &CaseState,
    entries: &[LedgerEntry],
) -> EstateProjectionPlan {
    let now_ms = entries
        .last()
        .map(|e| e.timestamp_ms)
        .unwrap_or_else(crate::unix_millis);
    if entries.is_empty() {
        return project_case_state_plan(program_id, state, now_ms);
    }

    // Structural lifecycle or physical map-removal events run `FullCaseReconcile` in the same tx (`F.3`).
    for entry in entries {
        match &entry.event {
            Event::CaseOpened { .. }
            | Event::ProgramLinked { .. }
            | Event::FindingInstanceDetached { .. } => {
                return project_case_state_plan(program_id, state, now_ms);
            }
            Event::TargetsUpdated { remove_keys, .. } if !remove_keys.is_empty() => {
                return project_case_state_plan(program_id, state, now_ms);
            }
            _ => {}
        }
    }

    let case_id = state.case_id.trim();
    let source_case_id = if case_id.is_empty() {
        SOURCE_CASE_PROGRAM.to_string()
    } else {
        case_id.to_string()
    };
    let cid_opt = (!case_id.is_empty()).then_some(case_id);
    let mut b = PlanBuilder::new(source_case_id, EstateProjectionMode::Delta);

    emit_case_root(&mut b, program_id, state, now_ms);

    let known_pms = active_product_model_ids_lc(&state.product_models);
    let active_prims = active_primitive_ids_lc(&state.primitives);
    let mut touched_endpoint_keys: BTreeSet<String> = BTreeSet::new();
    let mut touched_primitive_ids_lc: BTreeSet<String> = BTreeSet::new();
    let mut touched_finding_ids: BTreeSet<String> = BTreeSet::new();

    for entry in entries {
        let ts = entry.timestamp_ms;
        match &entry.event {
            Event::TargetsUpdated { add, .. } => {
                for spec in add {
                    project_target_spec(&mut b, program_id, spec, cid_opt, ts);
                }
            }
            Event::AssetDiscovered { asset } => {
                let authoritative = state.discovered_assets.get(&asset.id).unwrap_or(asset);
                project_discovered_asset(&mut b, program_id, authoritative, cid_opt, ts);
            }
            Event::AssetDecisionRecorded {
                asset_id,
                approve,
                reason,
            } => {
                if let Some(asset) = state.discovered_assets.get(asset_id) {
                    project_discovered_asset(&mut b, program_id, asset, cid_opt, ts);
                } else if !approve {
                    b.begin_object(
                        &format!("asset:{}", asset_id.to_ascii_lowercase()),
                        Some(reason.clone()),
                    );
                }
            }
            Event::ExecutionRecorded { .. }
            | Event::TrafficImported { .. }
            | Event::WirePlanExecuted { .. } => {
                for (ekey, ep) in &state.endpoints {
                    if ep.last_seen_revision >= entry.revision
                        && touched_endpoint_keys.insert(ekey.clone())
                    {
                        project_endpoint_node(&mut b, ep, ts);
                    }
                }
            }
            Event::EndpointsObserved { observations, .. } => {
                for obs in observations {
                    let key = format!(
                        "{}{}",
                        obs.origin.trim_end_matches('/').to_ascii_lowercase(),
                        obs.path_template
                    );
                    if touched_endpoint_keys.insert(key.clone())
                        && let Some(ep) = state.endpoints.get(&key)
                    {
                        project_endpoint_node(&mut b, ep, ts);
                    }
                }
            }
            Event::ProductModelUpserted { model } => {
                if let Some(vo) = state.product_models.get(&model.id) {
                    project_product_model(&mut b, vo, cid_opt, ts);
                }
            }
            Event::InvariantUpserted { invariant } => {
                if let Some(vo) = state.invariants.get(&invariant.id) {
                    project_invariant(&mut b, vo, cid_opt, &known_pms, ts);
                }
            }
            Event::PrimitiveRecorded { primitive } => {
                let authoritative = state.primitives.get(&primitive.id).unwrap_or(primitive);
                touched_primitive_ids_lc.insert(authoritative.id.to_ascii_lowercase());
                project_primitive(&mut b, authoritative, cid_opt, ts);
            }
            Event::PrimitiveInvalidated {
                primitive_id,
                reason,
                ..
            } => {
                let pid_lc = primitive_id.to_ascii_lowercase();
                touched_primitive_ids_lc.insert(pid_lc.clone());
                if let Some(prim) = state.primitives.get(primitive_id) {
                    project_primitive(&mut b, prim, cid_opt, ts);
                } else {
                    b.begin_object(&format!("primitive:{pid_lc}"), Some(reason.clone()));
                }
            }
            Event::DeadEndRecorded { dead_end } => {
                let authoritative = state
                    .dead_ends
                    .get(&dead_end.fingerprint)
                    .unwrap_or(dead_end);
                project_dead_end(&mut b, authoritative, cid_opt, ts);
            }
            Event::FindingVerified { receipt } => {
                touched_finding_ids.insert(receipt.finding_id.clone());
            }
            Event::FindingSigned { finding_id, .. }
            | Event::FindingInstanceVerified { finding_id, .. }
            | Event::FindingInstanceAppended { finding_id, .. }
            | Event::FindingSeverityEscalated { finding_id, .. } => {
                touched_finding_ids.insert(finding_id.clone());
            }
            Event::FindingCurated { patch } => {
                touched_finding_ids.insert(patch.finding_id.clone());
                if let Some(ref primary_id) = patch.merged_into {
                    touched_finding_ids.insert(primary_id.clone());
                }
            }
            _ => {}
        }
    }

    // Re-project any finding that cited a newly recorded or invalidated primitive so intra-case
    // `Primitive --UnlocksCapability--> FindingRootCause` edge sources stay 100% consistent with `FullCaseReconcile`.
    if !touched_primitive_ids_lc.is_empty() {
        for f in state.findings.values() {
            if f.primitive_ids
                .iter()
                .any(|pid| touched_primitive_ids_lc.contains(&pid.to_ascii_lowercase()))
            {
                touched_finding_ids.insert(f.id.clone());
            }
        }
    }

    for fid in touched_finding_ids {
        if let Some(f) = state.findings.get(&fid) {
            project_finding(&mut b, f, cid_opt, &active_prims, now_ms);
        }
    }

    b.finish()
}

pub(crate) fn project_legacy_program_and_palace_plans(
    program: &AssetProgram,
    palace_entries: &[MindPalaceEntry],
    now_ms: u64,
) -> Vec<EstateProjectionPlan> {
    let pid = program.id.trim();
    let mut b_prog = PlanBuilder::new(
        SOURCE_CASE_PROGRAM,
        EstateProjectionMode::AdditiveSourceUpsert,
    );
    b_prog.begin_object("program_root", None);
    b_prog.put_node(
        EstateNodeKind::Program,
        pid,
        "program_root",
        PRIORITY_TIER_AUTHORITATIVE,
        true,
        None,
        &program.name,
        &program.description,
        json!({ "source_cases": program.source_cases }),
        None,
        now_ms.max(program.updated_at_ms),
    );
    for cid in &program.source_cases {
        let c = cid.trim();
        if !c.is_empty() {
            b_prog.put_node(
                EstateNodeKind::Case,
                c,
                "program_root",
                PRIORITY_TIER_REF_STUB,
                true,
                None,
                c,
                "",
                json!({}),
                None,
                now_ms,
            );
            b_prog.put_edge(
                EstateNodeKind::Program,
                pid,
                EstateNodeKind::Case,
                c,
                EstateEdgeKind::OwnsScope,
                "program_root",
                now_ms,
            );
        }
    }

    let known_pms = active_product_model_ids_lc(&program.product_models);
    for spec in program.targets.values() {
        project_target_spec(&mut b_prog, pid, spec, None, now_ms);
    }
    for asset in program.discovered_assets.values() {
        project_discovered_asset(&mut b_prog, pid, asset, None, now_ms);
    }
    for pm in program.product_models.values() {
        project_product_model(&mut b_prog, pm, None, now_ms);
    }
    for inv in program.invariants.values() {
        project_invariant(&mut b_prog, inv, None, &known_pms, now_ms);
    }
    for prim in program.primitives.values() {
        project_primitive(&mut b_prog, prim, None, now_ms);
    }
    for de in program.dead_ends.values() {
        project_dead_end(&mut b_prog, de, None, now_ms);
    }

    let mut plans = vec![b_prog.finish()];
    if !palace_entries.is_empty() {
        let mut b_palace = PlanBuilder::new(
            SOURCE_CASE_PALACE,
            EstateProjectionMode::AdditiveSourceUpsert,
        );
        for entry in palace_entries {
            emit_mind_palace_entry(&mut b_palace, pid, entry, now_ms);
        }
        plans.push(b_palace.finish());
    }
    plans
}

fn materialize_active_batch_for_compat(
    program_id: &str,
    plans: &[EstateProjectionPlan],
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let mut nodes: BTreeMap<(EstateNodeKind, String), EstateNodeRecord> = BTreeMap::new();
    let mut edges: BTreeMap<
        (
            EstateNodeKind,
            String,
            EstateNodeKind,
            String,
            EstateEdgeKind,
        ),
        EstateEdgeRecord,
    > = BTreeMap::new();

    for plan in plans {
        let prov = (!plan.source_case_id.starts_with("__")).then(|| plan.source_case_id.clone());
        for ns in &plan.node_sources {
            if !ns.active {
                continue;
            }
            nodes
                .entry((ns.kind, ns.canonical_key.clone()))
                .or_insert_with(|| {
                    EstateNodeRecord::new(
                        program_id,
                        ns.kind,
                        ns.canonical_key.clone(),
                        ns.label.clone(),
                        ns.summary.clone(),
                        ns.metadata.clone(),
                        ns.updated_at_ms,
                    )
                });
        }
        for es in &plan.edge_sources {
            if !es.active {
                continue;
            }
            edges
                .entry((
                    es.src_kind,
                    es.src_key.clone(),
                    es.dst_kind,
                    es.dst_key.clone(),
                    es.kind,
                ))
                .or_insert_with(|| {
                    EstateEdgeRecord::new(
                        program_id,
                        es.src_kind,
                        es.src_key.clone(),
                        es.dst_kind,
                        es.dst_key.clone(),
                        es.kind,
                        prov.clone(),
                        es.updated_at_ms,
                    )
                });
        }
    }
    (nodes.into_values().collect(), edges.into_values().collect())
}

pub fn project_mind_palace_entry(
    program_id: &str,
    entry: &MindPalaceEntry,
    now_ms: u64,
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let mut b = PlanBuilder::new(
        SOURCE_CASE_PALACE,
        EstateProjectionMode::AdditiveSourceUpsert,
    );
    emit_mind_palace_entry(&mut b, program_id, entry, now_ms);
    materialize_active_batch_for_compat(program_id, &[b.finish()])
}

/// Extract a complete active `(nodes, edges)` batch from an authoritative `CaseState`.
pub fn project_case_state(
    program_id: &str,
    state: &CaseState,
    now_ms: u64,
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let plan = project_case_state_plan(program_id, state, now_ms);
    materialize_active_batch_for_compat(program_id, &[plan])
}

/// Incrementally project appended `LedgerEntry` items using authoritative post-fold `CaseState`.
pub fn project_case_delta(
    program_id: &str,
    state: &CaseState,
    entries: &[LedgerEntry],
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let plan = project_case_delta_plan(program_id, state, entries);
    materialize_active_batch_for_compat(program_id, &[plan])
}

/// Project legacy `AssetProgram` shared Scope/Cognition and optional `MindPalaceEntry` items.
pub fn project_legacy_program_and_palace(
    program: &AssetProgram,
    palace_entries: &[MindPalaceEntry],
    now_ms: u64,
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let plans = project_legacy_program_and_palace_plans(program, palace_entries, now_ms);
    materialize_active_batch_for_compat(program.id.trim(), &plans)
}
