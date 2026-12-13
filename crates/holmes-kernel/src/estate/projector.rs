//! Pure, secret-scrubbing graph projection from `CaseState`, `LedgerEntry`, `AssetProgram`,
//! and `MindPalaceStore` into `(Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>)` (`#101` Slice 5).
//!
//! Security & epistemic invariants:
//! - NEVER reads `<case_dir>/vault/auth_profiles.json` or any filesystem credential vault.
//! - Every node `label`, `summary`, and serialized `metadata` JSON passes through
//!   [`crate::redact::redact_secrets_in_text`] before emission.
//! - Only `Promoted` OSINT assets and `Verified`/`Signed` findings become asset/root-cause vertices.
//! - `MindPalace` entries preserve `allowed_case_ids`, `expires_at_ms`, and `revoked` in metadata
//!   so read-time ACL and TTL checks fail closed.

use std::collections::BTreeMap;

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
    FindingStatus, TargetSpec, VerificationSpec, endpoint_path_template,
};
use crate::program::AssetProgram;
use crate::redact::redact_secrets_in_text;
use crate::state::CaseState;

use super::model::{EstateEdgeKind, EstateEdgeRecord, EstateNodeKind, EstateNodeRecord};

/// Sanitize all textual and metadata fields on a node via the unified kernel credential redactor.
pub fn redact_node_record(mut node: EstateNodeRecord) -> EstateNodeRecord {
    node.label = redact_secrets_in_text(&node.label);
    node.summary = redact_secrets_in_text(&node.summary);
    if let Ok(raw_meta) = serde_json::to_string(&node.metadata) {
        let scrubbed = redact_secrets_in_text(&raw_meta);
        node.metadata =
            serde_json::from_str(&scrubbed).unwrap_or_else(|_| json!({ "redacted": true }));
    }
    node
}

type EdgeDedupKey = (
    EstateNodeKind,
    String,
    EstateNodeKind,
    String,
    EstateEdgeKind,
);

#[derive(Default)]
struct GraphBatchBuilder {
    nodes: BTreeMap<(EstateNodeKind, String), EstateNodeRecord>,
    edges: BTreeMap<EdgeDedupKey, EstateEdgeRecord>,
}

impl GraphBatchBuilder {
    #[allow(clippy::too_many_arguments)]
    fn put_node(
        &mut self,
        program_id: &str,
        kind: EstateNodeKind,
        canonical_key: impl Into<String>,
        label: impl Into<String>,
        summary: impl Into<String>,
        metadata: Value,
        updated_at_ms: u64,
    ) {
        let key = canonical_key.into().trim().to_string();
        if key.is_empty() {
            return;
        }
        let rec = redact_node_record(EstateNodeRecord::new(
            program_id,
            kind,
            key.clone(),
            label,
            summary,
            metadata,
            updated_at_ms,
        ));
        self.nodes
            .entry((kind, key))
            .and_modify(|existing| {
                if !rec.summary.is_empty() && existing.summary.len() < rec.summary.len() {
                    existing.summary = rec.summary.clone();
                }
                if !rec.label.is_empty() && existing.label == existing.canonical_key {
                    existing.label = rec.label.clone();
                }
                if rec.updated_at_ms >= existing.updated_at_ms {
                    existing.updated_at_ms = rec.updated_at_ms;
                    if rec.metadata.as_object().is_some_and(|m| !m.is_empty()) {
                        existing.metadata = rec.metadata.clone();
                    }
                }
            })
            .or_insert(rec);
    }

    #[allow(clippy::too_many_arguments)]
    fn put_edge(
        &mut self,
        program_id: &str,
        src_kind: EstateNodeKind,
        src_key: impl Into<String>,
        dst_kind: EstateNodeKind,
        dst_key: impl Into<String>,
        kind: EstateEdgeKind,
        provenance_case_id: Option<&str>,
        updated_at_ms: u64,
    ) {
        let sk = src_key.into().trim().to_string();
        let dk = dst_key.into().trim().to_string();
        if sk.is_empty() || dk.is_empty() || (src_kind == dst_kind && sk == dk) {
            return;
        }
        let map_key = (src_kind, sk.clone(), dst_kind, dk.clone(), kind);
        let edge = EstateEdgeRecord::new(
            program_id,
            src_kind,
            sk,
            dst_kind,
            dk,
            kind,
            provenance_case_id.map(str::to_string),
            updated_at_ms,
        );
        self.edges.insert(map_key, edge);
    }

    fn finish(self) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
        (
            self.nodes.into_values().collect(),
            self.edges.into_values().collect(),
        )
    }
}

fn slugify_atom(raw: &str) -> String {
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

/// Resolve an unstructured target reference string (from `Primitive.target`, `Finding.target`, etc.)
/// into `(EstateNodeKind, canonical_key)` and ensure its structural parent nodes exist.
fn resolve_and_emit_target_ref(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    raw_target: &str,
    case_id: Option<&str>,
    now_ms: u64,
) -> (EstateNodeKind, String) {
    let trimmed = raw_target.trim();
    if let Some(rest) = trimmed.strip_prefix("org:") {
        let key = format!("org:{}", rest.trim().to_ascii_lowercase());
        b.put_node(
            program_id,
            EstateNodeKind::Organization,
            &key,
            trimmed,
            "",
            json!({}),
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
            program_id,
            EstateNodeKind::WebOrigin,
            &origin_key,
            &origin_key,
            "",
            json!({ "host": host.to_ascii_lowercase() }),
            now_ms,
        );
        if let Some(dom) = parent_domain_of_host(host) {
            b.put_node(
                program_id,
                EstateNodeKind::Domain,
                &dom,
                &dom,
                "",
                json!({}),
                now_ms,
            );
            b.put_edge(
                program_id,
                EstateNodeKind::Domain,
                &dom,
                EstateNodeKind::WebOrigin,
                &origin_key,
                EstateEdgeKind::ServesOrigin,
                case_id,
                now_ms,
            );
        }
        let path = parsed.path();
        if !path.is_empty() && path != "/" {
            let tpl = endpoint_path_template(path);
            let ep_key = format!("{origin_key}{tpl}");
            b.put_node(
                program_id,
                EstateNodeKind::EndpointTemplate,
                &ep_key,
                &tpl,
                "",
                json!({ "origin": origin_key, "path_template": tpl }),
                now_ms,
            );
            b.put_edge(
                program_id,
                EstateNodeKind::WebOrigin,
                &origin_key,
                EstateNodeKind::EndpointTemplate,
                &ep_key,
                EstateEdgeKind::ExposesEndpoint,
                case_id,
                now_ms,
            );
            return (EstateNodeKind::EndpointTemplate, ep_key);
        }
        return (EstateNodeKind::WebOrigin, origin_key);
    }
    if let Some(wc) = trimmed.to_ascii_lowercase().strip_prefix("*.") {
        let dom = wc.trim_end_matches('.').to_string();
        b.put_node(
            program_id,
            EstateNodeKind::Domain,
            &dom,
            trimmed,
            "",
            json!({ "wildcard": true }),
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
            program_id,
            EstateNodeKind::HostPort,
            &key,
            &key,
            "",
            json!({}),
            now_ms,
        );
        if let Some((host, _)) = key.rsplit_once(':')
            && let Some(dom) = parent_domain_of_host(host)
        {
            b.put_node(
                program_id,
                EstateNodeKind::Domain,
                &dom,
                &dom,
                "",
                json!({}),
                now_ms,
            );
            b.put_edge(
                program_id,
                EstateNodeKind::Domain,
                &dom,
                EstateNodeKind::HostPort,
                &key,
                EstateEdgeKind::ResolvesTo,
                case_id,
                now_ms,
            );
        }
        return (EstateNodeKind::HostPort, key);
    }
    if trimmed.contains('.') && !trimmed.contains('/') && !trimmed.contains(' ') {
        let dom = trimmed.trim_end_matches('.').to_ascii_lowercase();
        b.put_node(
            program_id,
            EstateNodeKind::Domain,
            &dom,
            &dom,
            "",
            json!({}),
            now_ms,
        );
        return (EstateNodeKind::Domain, dom);
    }
    let key = trimmed.to_ascii_lowercase();
    b.put_node(
        program_id,
        EstateNodeKind::TechComponent,
        &key,
        trimmed,
        "",
        json!({}),
        now_ms,
    );
    (EstateNodeKind::TechComponent, key)
}

fn project_target_spec(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    spec: &TargetSpec,
    case_id: Option<&str>,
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

    b.put_node(program_id, kind, &key, label, summary, meta, now_ms);
    b.put_edge(
        program_id,
        EstateNodeKind::Program,
        program_id,
        kind,
        &key,
        EstateEdgeKind::OwnsScope,
        case_id,
        now_ms,
    );
    if let Some(host) = spec.primary_host()
        && let Some(dom) = parent_domain_of_host(&host)
        && !(kind == EstateNodeKind::Domain && key == dom)
    {
        b.put_node(
            program_id,
            EstateNodeKind::Domain,
            &dom,
            &dom,
            "",
            json!({}),
            now_ms,
        );
        let edge_kind = if kind == EstateNodeKind::WebOrigin {
            EstateEdgeKind::ServesOrigin
        } else {
            EstateEdgeKind::ResolvesTo
        };
        b.put_edge(
            program_id,
            EstateNodeKind::Domain,
            &dom,
            kind,
            &key,
            edge_kind,
            case_id,
            now_ms,
        );
    }
    if let Some(cid) = case_id {
        b.put_edge(
            program_id,
            kind,
            &key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            Some(cid),
            now_ms,
        );
    }
    (kind, key)
}

fn project_discovered_asset(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    asset: &DiscoveredAsset,
    case_id: Option<&str>,
    now_ms: u64,
) {
    if asset.status != AssetPromotionStatus::Promoted {
        return;
    }
    let (dst_kind, dst_key) = project_target_spec(b, program_id, &asset.target, case_id, now_ms);
    let (src_kind, src_key) =
        resolve_and_emit_target_ref(b, program_id, &asset.source_target_key, case_id, now_ms);
    b.put_edge(
        program_id,
        src_kind,
        src_key,
        dst_kind,
        dst_key,
        EstateEdgeKind::ResolvesTo,
        case_id,
        now_ms,
    );
}

fn project_endpoint_node(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    ep: &EndpointCoverageNode,
    case_id: Option<&str>,
    now_ms: u64,
) {
    let origin_key = ep.origin.trim_end_matches('/').to_ascii_lowercase();
    if origin_key.is_empty() || ep.path_template.trim().is_empty() {
        return;
    }
    resolve_and_emit_target_ref(b, program_id, &origin_key, case_id, now_ms);

    let methods_vec: Vec<&str> = ep.methods.keys().map(String::as_str).collect();
    let mut allowed_roles = Vec::new();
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
                    && !allowed_roles.iter().any(|existing: &String| existing == r)
                {
                    allowed_roles.push(r.to_string());
                }
            }
        }
    }

    let ep_key = format!("{origin_key}{}", ep.path_template.trim());
    let label = format!("{} {}", methods_vec.join(","), ep.path_template.trim());
    let summary = if allowed_roles.is_empty() {
        format!("Endpoint {} on {}", ep.path_template.trim(), origin_key)
    } else {
        format!(
            "Endpoint {} on {} (roles: {})",
            ep.path_template.trim(),
            origin_key,
            allowed_roles.join(", ")
        )
    };
    b.put_node(
        program_id,
        EstateNodeKind::EndpointTemplate,
        &ep_key,
        label,
        summary,
        json!({
            "origin": origin_key,
            "path_template": ep.path_template,
            "methods": methods_vec,
            "allowed_roles": allowed_roles,
        }),
        now_ms,
    );
    b.put_edge(
        program_id,
        EstateNodeKind::WebOrigin,
        &origin_key,
        EstateNodeKind::EndpointTemplate,
        &ep_key,
        EstateEdgeKind::ExposesEndpoint,
        case_id,
        now_ms,
    );

    for role in allowed_roles {
        let auth_key = format!("auth:role:{}", slugify_atom(&role));
        b.put_node(
            program_id,
            EstateNodeKind::AuthBoundary,
            &auth_key,
            format!("Auth boundary ({role})"),
            format!("Authenticated role boundary '{role}' (redacted; no raw credentials stored)"),
            json!({ "role": role }),
            now_ms,
        );
        b.put_edge(
            program_id,
            EstateNodeKind::WebOrigin,
            &origin_key,
            EstateNodeKind::AuthBoundary,
            &auth_key,
            EstateEdgeKind::SharesAuthBoundary,
            case_id,
            now_ms,
        );
    }
}

fn project_primitive(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    prim: &Primitive,
    case_id: Option<&str>,
    now_ms: u64,
) {
    if prim.invalidated {
        return;
    }
    let prim_key = format!("primitive:{}", prim.id.to_ascii_lowercase());
    let (t_kind, t_key) = resolve_and_emit_target_ref(b, program_id, &prim.target, case_id, now_ms);
    b.put_node(
        program_id,
        EstateNodeKind::Primitive,
        &prim_key,
        format!("{}: {}", prim.kind, prim.id),
        &prim.summary,
        json!({
            "primitive_id": prim.id,
            "capability_kind": prim.kind,
            "target": prim.target,
            "conditions": prim.conditions,
            "verified": prim.verified,
        }),
        now_ms,
    );
    b.put_edge(
        program_id,
        EstateNodeKind::Primitive,
        &prim_key,
        t_kind,
        &t_key,
        EstateEdgeKind::UnlocksCapability,
        case_id,
        now_ms,
    );
    if let Some(cid) = case_id {
        b.put_edge(
            program_id,
            EstateNodeKind::Primitive,
            &prim_key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            Some(cid),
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
            t_key.clone()
        };
        b.put_node(
            program_id,
            EstateNodeKind::AuthBoundary,
            &boundary_key,
            &boundary_key,
            &prim.summary,
            json!({ "capability_kind": prim.kind }),
            now_ms,
        );
        b.put_edge(
            program_id,
            origin_target_kind,
            &origin_target_key,
            EstateNodeKind::AuthBoundary,
            &boundary_key,
            EstateEdgeKind::SharesAuthBoundary,
            case_id,
            now_ms,
        );
        b.put_edge(
            program_id,
            EstateNodeKind::Primitive,
            &prim_key,
            EstateNodeKind::AuthBoundary,
            &boundary_key,
            EstateEdgeKind::SharesAuthBoundary,
            case_id,
            now_ms,
        );
    }
}

fn project_product_model(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    vo: &VersionedObject<ProductModel>,
    case_id: Option<&str>,
    now_ms: u64,
) {
    let Some(pm) = vo.current() else { return };
    let pm_key = format!("product_model:{}", pm.id.to_ascii_lowercase());
    let (t_kind, t_key) = resolve_and_emit_target_ref(b, program_id, &pm.target, case_id, now_ms);
    let summary = pm
        .entries
        .iter()
        .take(4)
        .map(|e| e.statement.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    b.put_node(
        program_id,
        EstateNodeKind::ProductModel,
        &pm_key,
        &pm.id,
        summary,
        json!({ "version": pm.version, "target": pm.target }),
        now_ms,
    );
    b.put_edge(
        program_id,
        t_kind,
        &t_key,
        EstateNodeKind::ProductModel,
        &pm_key,
        EstateEdgeKind::DistilledMechanism,
        case_id,
        now_ms,
    );
    for entry in &pm.entries {
        if matches!(
            entry.kind,
            ProductModelEntryKind::TrustBoundary | ProductModelEntryKind::AuthoritySource
        ) {
            let ab_key = format!("auth:boundary:{}", slugify_atom(&entry.id));
            b.put_node(
                program_id,
                EstateNodeKind::AuthBoundary,
                &ab_key,
                &entry.id,
                &entry.statement,
                json!({ "entry_kind": entry.kind }),
                now_ms,
            );
            b.put_edge(
                program_id,
                t_kind,
                &t_key,
                EstateNodeKind::AuthBoundary,
                &ab_key,
                EstateEdgeKind::SharesAuthBoundary,
                case_id,
                now_ms,
            );
        }
    }
}

fn project_invariant(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    vo: &VersionedObject<Invariant>,
    case_id: Option<&str>,
    now_ms: u64,
) {
    let Some(inv) = vo.current() else { return };
    let inv_key = format!("invariant:{}", inv.id.to_ascii_lowercase());
    let (t_kind, t_key) = resolve_and_emit_target_ref(b, program_id, &inv.target, case_id, now_ms);
    b.put_node(
        program_id,
        EstateNodeKind::Invariant,
        &inv_key,
        &inv.id,
        &inv.statement,
        json!({
            "version": inv.version,
            "subjects": inv.subjects,
            "conditions": inv.conditions,
        }),
        now_ms,
    );
    b.put_edge(
        program_id,
        t_kind,
        &t_key,
        EstateNodeKind::Invariant,
        &inv_key,
        EstateEdgeKind::DistilledMechanism,
        case_id,
        now_ms,
    );
    let pm_key = format!(
        "product_model:{}",
        inv.product_model_ref.object_id.to_ascii_lowercase()
    );
    if b.nodes
        .contains_key(&(EstateNodeKind::ProductModel, pm_key.clone()))
    {
        b.put_edge(
            program_id,
            EstateNodeKind::ProductModel,
            pm_key,
            EstateNodeKind::Invariant,
            &inv_key,
            EstateEdgeKind::DistilledMechanism,
            case_id,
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
        VerificationSpec::BrowserCheck { start_url, .. } => vec![start_url.as_str()],
        _ => Vec::new(),
    }
}

fn project_finding(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    finding: &Finding,
    case_id: Option<&str>,
    now_ms: u64,
) {
    if !matches!(
        finding.status,
        FindingStatus::Verified | FindingStatus::Signed
    ) {
        return;
    }
    let rc_key = finding
        .root_cause_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|k| format!("finding_rc:{}", k.to_ascii_lowercase()))
        .unwrap_or_else(|| format!("finding:{}", finding.id.to_ascii_lowercase()));

    b.put_node(
        program_id,
        EstateNodeKind::FindingRootCause,
        &rc_key,
        &finding.title,
        format!(
            "[{:?}/{:?}] {}",
            finding.severity_candidate, finding.class, finding.summary
        ),
        json!({
            "finding_id": finding.id,
            "class": finding.class,
            "severity": finding.severity_candidate,
            "status": finding.status,
            "cwe": finding.cwe,
            "granularity": finding.granularity,
            "root_cause_key": finding.root_cause_key,
        }),
        now_ms,
    );

    let (t_kind, t_key) =
        resolve_and_emit_target_ref(b, program_id, &finding.target, case_id, now_ms);
    b.put_edge(
        program_id,
        t_kind,
        &t_key,
        EstateNodeKind::FindingRootCause,
        &rc_key,
        EstateEdgeKind::ConfirmedRootCause,
        case_id,
        now_ms,
    );

    for raw_url in extract_verification_urls(&finding.verification) {
        let sanitized = crate::model::sanitize_sequence_template_url(raw_url);
        let (v_kind, v_key) =
            resolve_and_emit_target_ref(b, program_id, &sanitized, case_id, now_ms);
        b.put_edge(
            program_id,
            v_kind,
            v_key,
            EstateNodeKind::FindingRootCause,
            &rc_key,
            EstateEdgeKind::ConfirmedRootCause,
            case_id,
            now_ms,
        );
    }

    for pid in &finding.primitive_ids {
        let p_key = format!("primitive:{}", pid.to_ascii_lowercase());
        if b.nodes
            .contains_key(&(EstateNodeKind::Primitive, p_key.clone()))
        {
            b.put_edge(
                program_id,
                EstateNodeKind::Primitive,
                p_key,
                EstateNodeKind::FindingRootCause,
                &rc_key,
                EstateEdgeKind::UnlocksCapability,
                case_id,
                now_ms,
            );
        }
    }

    if let Some(cid) = case_id {
        b.put_edge(
            program_id,
            EstateNodeKind::FindingRootCause,
            &rc_key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            Some(cid),
            now_ms,
        );
    }
}

fn project_dead_end(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    de: &DeadEnd,
    case_id: Option<&str>,
    now_ms: u64,
) {
    let de_key = format!("dead_end:{}", slugify_atom(&de.fingerprint));
    let (t_kind, t_key) = resolve_and_emit_target_ref(b, program_id, &de.target, case_id, now_ms);
    b.put_node(
        program_id,
        EstateNodeKind::DeadEnd,
        &de_key,
        &de.fingerprint,
        &de.reason,
        json!({ "fingerprint": de.fingerprint, "target": de.target }),
        now_ms,
    );
    b.put_edge(
        program_id,
        t_kind,
        t_key,
        EstateNodeKind::DeadEnd,
        &de_key,
        EstateEdgeKind::RuledOutByDeadEnd,
        case_id,
        now_ms,
    );
    if let Some(cid) = case_id {
        b.put_edge(
            program_id,
            EstateNodeKind::DeadEnd,
            &de_key,
            EstateNodeKind::Case,
            cid,
            EstateEdgeKind::ObservedInCase,
            Some(cid),
            now_ms,
        );
    }
}

pub fn project_mind_palace_entry(
    program_id: &str,
    entry: &MindPalaceEntry,
    now_ms: u64,
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let mut b = GraphBatchBuilder::default();
    emit_mind_palace_entry(&mut b, program_id, entry, now_ms);
    b.finish()
}

fn emit_mind_palace_entry(
    b: &mut GraphBatchBuilder,
    program_id: &str,
    entry: &MindPalaceEntry,
    now_ms: u64,
) {
    let ep_key = format!("episodic:{}", entry.id.to_ascii_lowercase());
    let allowed: Vec<String> = entry.allowed_case_ids.iter().cloned().collect();
    let summary = format!(
        "{} | invariant: {} | hint: {}",
        entry.card.mechanism, entry.card.invariant_pattern, entry.card.verification_hint
    );
    b.put_node(
        program_id,
        EstateNodeKind::EpisodicMechanism,
        &ep_key,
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
        now_ms.max(entry.published_at_ms),
    );
    b.put_edge(
        program_id,
        EstateNodeKind::Program,
        program_id,
        EstateNodeKind::EpisodicMechanism,
        &ep_key,
        EstateEdgeKind::DistilledMechanism,
        Some(entry.card.source_case_id.as_str()).filter(|s| !s.trim().is_empty()),
        now_ms,
    );
    if let Some(hint) = entry
        .target_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (h_kind, h_key) = resolve_and_emit_target_ref(b, program_id, hint, None, now_ms);
        b.put_edge(
            program_id,
            h_kind,
            h_key,
            EstateNodeKind::EpisodicMechanism,
            &ep_key,
            EstateEdgeKind::DistilledMechanism,
            None,
            now_ms,
        );
    }
}

/// Extract a complete `(nodes, edges)` batch from an authoritative `CaseState`.
pub fn project_case_state(
    program_id: &str,
    state: &CaseState,
    now_ms: u64,
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let mut b = GraphBatchBuilder::default();
    let prog_label = state
        .program_names
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| program_id.to_string());
    b.put_node(
        program_id,
        EstateNodeKind::Program,
        program_id,
        prog_label,
        "",
        json!({}),
        now_ms,
    );
    let case_id = state.case_id.trim();
    if !case_id.is_empty() {
        b.put_node(
            program_id,
            EstateNodeKind::Case,
            case_id,
            case_id,
            &state.objective,
            json!({ "revision": state.revision }),
            now_ms,
        );
        b.put_edge(
            program_id,
            EstateNodeKind::Program,
            program_id,
            EstateNodeKind::Case,
            case_id,
            EstateEdgeKind::OwnsScope,
            Some(case_id),
            now_ms,
        );
    }
    let cid_opt = (!case_id.is_empty()).then_some(case_id);

    for spec in state.targets.values() {
        project_target_spec(&mut b, program_id, spec, cid_opt, now_ms);
    }
    for asset in state.discovered_assets.values() {
        project_discovered_asset(&mut b, program_id, asset, cid_opt, now_ms);
    }
    for ep in state.endpoints.values() {
        project_endpoint_node(&mut b, program_id, ep, cid_opt, now_ms);
    }
    for pm in state.product_models.values() {
        project_product_model(&mut b, program_id, pm, cid_opt, now_ms);
    }
    for inv in state.invariants.values() {
        project_invariant(&mut b, program_id, inv, cid_opt, now_ms);
    }
    for prim in state.primitives.values() {
        project_primitive(&mut b, program_id, prim, cid_opt, now_ms);
    }
    for finding in state.findings.values() {
        project_finding(&mut b, program_id, finding, cid_opt, now_ms);
    }
    for de in state.dead_ends.values() {
        project_dead_end(&mut b, program_id, de, cid_opt, now_ms);
    }
    b.finish()
}

/// Incrementally project appended `LedgerEntry` items using authoritative post-fold `CaseState`.
pub fn project_case_delta(
    program_id: &str,
    state: &CaseState,
    entries: &[LedgerEntry],
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let now_ms = entries
        .last()
        .map(|e| e.timestamp_ms)
        .unwrap_or_else(crate::unix_millis);
    if entries.is_empty() {
        return project_case_state(program_id, state, now_ms);
    }

    let mut b = GraphBatchBuilder::default();
    let case_id = state.case_id.trim();
    let cid_opt = (!case_id.is_empty()).then_some(case_id);
    b.put_node(
        program_id,
        EstateNodeKind::Program,
        program_id,
        program_id,
        "",
        json!({}),
        now_ms,
    );
    if let Some(cid) = cid_opt {
        b.put_node(
            program_id,
            EstateNodeKind::Case,
            cid,
            cid,
            &state.objective,
            json!({ "revision": state.revision }),
            now_ms,
        );
    }

    for entry in entries {
        let ts = entry.timestamp_ms;
        match &entry.event {
            Event::CaseOpened { .. } | Event::ProgramLinked { .. } => {
                return project_case_state(program_id, state, now_ms);
            }
            Event::TargetsUpdated { add, .. } => {
                for spec in add {
                    project_target_spec(&mut b, program_id, spec, cid_opt, ts);
                }
            }
            Event::AssetDiscovered { asset } => {
                project_discovered_asset(&mut b, program_id, asset, cid_opt, ts);
            }
            Event::AssetDecisionRecorded {
                asset_id,
                approve: true,
                ..
            } => {
                if let Some(asset) = state.discovered_assets.get(asset_id) {
                    project_discovered_asset(&mut b, program_id, asset, cid_opt, ts);
                }
            }
            Event::ExecutionRecorded { .. } => {
                for ep in state.endpoints.values() {
                    if ep.last_seen_revision >= entry.revision {
                        project_endpoint_node(&mut b, program_id, ep, cid_opt, ts);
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
                    if let Some(ep) = state.endpoints.get(&key) {
                        project_endpoint_node(&mut b, program_id, ep, cid_opt, ts);
                    }
                }
            }
            Event::ProductModelUpserted { model } => {
                if let Some(vo) = state.product_models.get(&model.id) {
                    project_product_model(&mut b, program_id, vo, cid_opt, ts);
                }
            }
            Event::InvariantUpserted { invariant } => {
                if let Some(vo) = state.invariants.get(&invariant.id) {
                    project_invariant(&mut b, program_id, vo, cid_opt, ts);
                }
            }
            Event::PrimitiveRecorded { primitive } => {
                project_primitive(&mut b, program_id, primitive, cid_opt, ts);
            }
            Event::DeadEndRecorded { dead_end } => {
                project_dead_end(&mut b, program_id, dead_end, cid_opt, ts);
            }
            Event::FindingVerified { receipt } => {
                if let Some(f) = state.findings.get(&receipt.finding_id) {
                    project_finding(&mut b, program_id, f, cid_opt, ts);
                }
            }
            Event::FindingSigned { finding_id, .. }
            | Event::FindingInstanceVerified { finding_id, .. } => {
                if let Some(f) = state.findings.get(finding_id) {
                    project_finding(&mut b, program_id, f, cid_opt, ts);
                }
            }
            Event::FindingCurated { patch } => {
                if let Some(f) = state.findings.get(&patch.finding_id) {
                    project_finding(&mut b, program_id, f, cid_opt, ts);
                }
            }
            _ => {}
        }
    }
    b.finish()
}

/// Project legacy `AssetProgram` shared Scope/Cognition and optional `MindPalaceEntry` items.
pub fn project_legacy_program_and_palace(
    program: &AssetProgram,
    palace_entries: &[MindPalaceEntry],
    now_ms: u64,
) -> (Vec<EstateNodeRecord>, Vec<EstateEdgeRecord>) {
    let mut b = GraphBatchBuilder::default();
    let pid = program.id.trim();
    b.put_node(
        pid,
        EstateNodeKind::Program,
        pid,
        &program.name,
        &program.description,
        json!({ "source_cases": program.source_cases }),
        now_ms.max(program.updated_at_ms),
    );
    for cid in &program.source_cases {
        let c = cid.trim();
        if !c.is_empty() {
            b.put_node(pid, EstateNodeKind::Case, c, c, "", json!({}), now_ms);
            b.put_edge(
                pid,
                EstateNodeKind::Program,
                pid,
                EstateNodeKind::Case,
                c,
                EstateEdgeKind::OwnsScope,
                Some(c),
                now_ms,
            );
        }
    }
    for spec in program.targets.values() {
        project_target_spec(&mut b, pid, spec, None, now_ms);
    }
    for asset in program.discovered_assets.values() {
        project_discovered_asset(&mut b, pid, asset, None, now_ms);
    }
    for pm in program.product_models.values() {
        project_product_model(&mut b, pid, pm, None, now_ms);
    }
    for inv in program.invariants.values() {
        project_invariant(&mut b, pid, inv, None, now_ms);
    }
    for prim in program.primitives.values() {
        project_primitive(&mut b, pid, prim, None, now_ms);
    }
    for de in program.dead_ends.values() {
        project_dead_end(&mut b, pid, de, None, now_ms);
    }
    for entry in palace_entries {
        emit_mind_palace_entry(&mut b, pid, entry, now_ms);
    }
    b.finish()
}
