//! Strongly-typed `CapabilityContract`, conjunctive `PrerequisiteSet`, scope-bounded
//! `CrossOriginTrustEdge`, and `LegacyTokenCompatibilityContract` (`v4.5` Wave 2, `NextGen §6.2` & `Review §5.1, §6.9`).
//!
//! Hard Safety & Replay Invariants:
//! 1. **Disjoint Cryptographic/Privilege Families**: `RequestSigner` (e.g. `hmac-sha256` request
//!    signing capability) NEVER matches `CipherInfoLeak` (e.g. passive `aes`/`decrypt` leak), and
//!    a low-privilege `guest` `AuthSession` NEVER matches a predicate requiring `{"role": "tenant_a_owner"}`
//!    or `{"oauth_scope": "payments:write"}`.
//! 2. **Scope-Bounded Single-Hop `CrossOriginTrustEdge` (`Review §5.1`)**: Trust edges express
//!    federated SSO (`IdpToRelyingParty`), presigned storage (`PresignedStorage`), SSRF reachability
//!    (`SsrfReachability`), and shared auth domains (`SharedAuthBoundary`) **within** already-authorized
//!    Case targets without resorting to `target = "*"` wildcards, and NEVER expand Case `BoundaryPolicy`.
//! 3. **Non-Widening `LegacyTokenCompatibilityContract` (`Review §5.1 & §6.9`)**: Historic primitives
//!    and gaps lacking typed contracts deterministically project through `LegacyTokenCompatibilityContract`,
//!    whose permission footprint is strictly `<=` legacy `capability_matches` + `primitive_matches_intent_target`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::cognition::{Primitive, capability_matches, is_target_scoped_capability};
use crate::dataflow::SecretMaterialRef;
use crate::model::{FiveDimOperationKey, TargetSpec, normalize_web_origin_url};
use crate::{Error, Result};

#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "family", content = "name", rename_all = "snake_case")]
pub enum CapabilityFamily {
    AuthSession,
    AdminPrivilege,
    RequestSigner,
    CipherInfoLeak,
    SsrfPivot,
    ArbitraryFileRead,
    SqlInjection,
    CodeExecution,
    WorkflowHandle,
    Custom(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "scope_kind", rename_all = "snake_case")]
pub enum TargetScope {
    ExactOrigin {
        origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_prefix: Option<String>,
    },
    OriginSet {
        origins: BTreeSet<String>,
    },
    InternalHostOrCidr {
        target: String,
    },
    /// Legacy string target wrapper — strictly delegates to `primitive_matches_intent_target`
    /// so replay permissions are NEVER wider than historical behavior (`Review §6.9`).
    LegacyTargetString {
        raw_target: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "ref_kind", rename_all = "snake_case")]
pub enum CapabilityMaterialRef {
    SessionBusSlot { origin: String, slot_id: String },
    VaultProfile { profile_id: String },
    CrystallizedTool { tool_id: String },
    SecretMaterial { material: SecretMaterialRef },
}

/// Strongly-typed capability contract bound to a `Primitive` (`v4.5` Wave 2 `NextGen §6.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityContract {
    pub family: CapabilityFamily,
    pub target_scope: TargetScope,
    /// Structured orthogonal attributes, e.g. `{"role": "admin", "tenant": "t_01", "alg": "hmac-sha256", "oauth_scope": "payments:write"}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_ref: Option<CapabilityMaterialRef>,
    pub verified: bool,
    pub credential_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

/// Single capability requirement inside a conjunctive `PrerequisiteSet` (`v4.5` Wave 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityPredicate {
    pub family: CapabilityFamily,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_scope: Option<TargetScope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_attributes: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub require_verified: bool,
}

fn default_true() -> bool {
    true
}

/// Conjunctive (`AND`) capability prerequisite set mounted on `Gap`, `BlockedEdge`, or `Intent` (`v4.5` Wave 2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrerequisiteSet {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<CapabilityPredicate>,
}

impl PrerequisiteSet {
    pub fn is_empty(&self) -> bool {
        self.all_of.is_empty()
    }
}

/// Scope-bounded cross-origin trust propagation edge (`v4.5` Wave 2 `NextGen §6.2` & `Review §5.1`).
///
/// Propagates capabilities across at most **1 hop** without `target = "*"` wildcards, and is
/// rejected on `CaseState::apply` if any external relying/storage/member origin falls outside
/// the Case's authorized `targets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "trust_kind", rename_all = "snake_case")]
pub enum CrossOriginTrustEdge {
    IdpToRelyingParty {
        idp_origin: String,
        relying_origins: BTreeSet<String>,
    },
    PresignedStorage {
        issuer_origin: String,
        storage_origin: String,
    },
    SsrfReachability {
        sink_op: FiveDimOperationKey,
        reachable_targets: Vec<String>,
    },
    SharedAuthBoundary {
        boundary_id: String,
        member_origins: BTreeSet<String>,
    },
}

/// Deterministic non-widening legacy compatibility projection (`v4.5` Wave 2 `Review §5.1, §6.9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyTokenCompatibilityContract {
    pub primitive_id: String,
    pub raw_kind: String,
    pub raw_summary: String,
    pub raw_target: String,
    pub verified: bool,
}

impl LegacyTokenCompatibilityContract {
    pub fn from_primitive(p: &Primitive) -> Self {
        Self {
            primitive_id: p.id.clone(),
            raw_kind: p.kind.clone(),
            raw_summary: p.summary.clone(),
            raw_target: p.target.clone(),
            verified: p.verified && !p.invalidated,
        }
    }

    /// Evaluates legacy token matching with permission width strictly `<=` historical logic:
    /// - Never allows wildcard `raw_target == "*"` to bypass target-scoped capability checks unless
    ///   historical `primitive_matches_intent_target` explicitly matched;
    /// - Requires `self.verified` whenever `require_verified == true` (e.g. `GapStatus::Open -> Bridged`).
    pub fn satisfies_legacy_requirement(
        &self,
        required_capability: &str,
        consumer_target: Option<&str>,
        require_verified: bool,
        targets: &BTreeMap<String, TargetSpec>,
        consolidated_hosts: &BTreeSet<String>,
    ) -> bool {
        if require_verified && !self.verified {
            return false;
        }
        let allow_summary = matches!(
            self.raw_kind.trim().to_ascii_lowercase().as_str(),
            "custom" | "capability" | "general"
        );
        let cap_ok = capability_matches(&self.raw_kind, required_capability)
            || (allow_summary && capability_matches(&self.raw_summary, required_capability));
        if !cap_ok {
            return false;
        }
        let needs_target_match = is_target_scoped_capability(&self.raw_kind)
            || is_target_scoped_capability(required_capability)
            || consumer_target.is_some();
        if needs_target_match
            && let Some(ct) = consumer_target
            && !crate::projection::primitive_matches_intent_target(
                &self.raw_target,
                ct,
                targets,
                consolidated_hosts,
            )
        {
            return false;
        }
        true
    }
}

pub fn normalize_origin_str(raw: &str) -> String {
    normalize_web_origin_url(raw).unwrap_or_else(|| raw.trim().to_ascii_lowercase())
}

pub fn origin_authorized_by_case_targets(
    origin: &str,
    targets: &BTreeMap<String, TargetSpec>,
) -> bool {
    let norm = normalize_origin_str(origin);
    let Ok(parsed) = url::Url::parse(&norm) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lc = host.to_ascii_lowercase();
    for spec in targets.values() {
        match spec {
            TargetSpec::WebOrigin { origin: to, .. } => {
                let t_norm = normalize_origin_str(to);
                if t_norm == norm {
                    return true;
                }
            }
            TargetSpec::DomainWildcard { pattern, .. } => {
                if !spec.excludes_host(&host_lc) {
                    let rd = pattern
                        .trim()
                        .trim_start_matches("*.")
                        .trim_start_matches('.')
                        .to_ascii_lowercase();
                    if host_lc == rd || host_lc.ends_with(&format!(".{rd}")) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Enforce `Review §5.1`: `CrossOriginTrustEdge` MUST NEVER expand Case scope outside `targets`!
pub fn validate_trust_edge_within_case_scope(
    edge: &CrossOriginTrustEdge,
    targets: &BTreeMap<String, TargetSpec>,
) -> Result<()> {
    match edge {
        CrossOriginTrustEdge::IdpToRelyingParty {
            idp_origin,
            relying_origins,
        } => {
            if relying_origins.is_empty() {
                return Err(Error::Denied(
                    "IdpToRelyingParty trust edge requires >= 1 relying_origins".into(),
                ));
            }
            if !origin_authorized_by_case_targets(idp_origin, targets) {
                return Err(Error::Denied(format!(
                    "CrossOriginTrustEdge idp_origin '{idp_origin}' is outside authorized Case targets"
                )));
            }
            for ro in relying_origins {
                if !origin_authorized_by_case_targets(ro, targets) {
                    return Err(Error::Denied(format!(
                        "CrossOriginTrustEdge relying_origin '{ro}' is outside authorized Case targets (TrustEdge cannot expand scope)"
                    )));
                }
            }
        }
        CrossOriginTrustEdge::PresignedStorage {
            issuer_origin,
            storage_origin,
        } => {
            if !origin_authorized_by_case_targets(issuer_origin, targets)
                || !origin_authorized_by_case_targets(storage_origin, targets)
            {
                return Err(Error::Denied(format!(
                    "CrossOriginTrustEdge PresignedStorage ('{issuer_origin}' -> '{storage_origin}') must stay within authorized Case targets"
                )));
            }
        }
        CrossOriginTrustEdge::SsrfReachability {
            sink_op,
            reachable_targets,
        } => {
            if reachable_targets.is_empty() {
                return Err(Error::Denied(
                    "SsrfReachability trust edge requires >= 1 reachable_targets".into(),
                ));
            }
            if !origin_authorized_by_case_targets(&sink_op.origin, targets) {
                return Err(Error::Denied(format!(
                    "CrossOriginTrustEdge SsrfReachability sink origin '{}' is outside authorized Case targets",
                    sink_op.origin
                )));
            }
        }
        CrossOriginTrustEdge::SharedAuthBoundary {
            boundary_id,
            member_origins,
        } => {
            if boundary_id.trim().is_empty() || member_origins.len() < 2 {
                return Err(Error::Denied(
                    "SharedAuthBoundary requires non-empty boundary_id and >= 2 member_origins"
                        .into(),
                ));
            }
            for mo in member_origins {
                if !origin_authorized_by_case_targets(mo, targets) {
                    return Err(Error::Denied(format!(
                        "CrossOriginTrustEdge member_origin '{mo}' is outside authorized Case targets (TrustEdge cannot expand scope)"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn scope_directly_covers_target(scope: &TargetScope, target_raw: &str) -> bool {
    let t_trim = target_raw.trim();
    if t_trim.is_empty() || t_trim == "*" {
        return false; // Wildcard target NEVER bypasses typed TargetScope!
    }
    match scope {
        TargetScope::ExactOrigin {
            origin,
            path_prefix,
        } => {
            let s_orig = normalize_origin_str(origin);
            let t_orig = normalize_origin_str(t_trim);
            if s_orig != t_orig {
                return false;
            }
            if let Some(pref) = path_prefix.as_deref().filter(|p| !p.is_empty())
                && let Ok(tu) = url::Url::parse(t_trim)
            {
                return tu.path().starts_with(pref);
            }
            true
        }
        TargetScope::OriginSet { origins } => {
            let t_orig = normalize_origin_str(t_trim);
            origins.iter().any(|o| normalize_origin_str(o) == t_orig)
        }
        TargetScope::InternalHostOrCidr { target } => target.trim().eq_ignore_ascii_case(t_trim),
        TargetScope::LegacyTargetString { raw_target } => {
            normalize_origin_str(raw_target) == normalize_origin_str(t_trim)
        }
    }
}

fn single_hop_trust_edge_allows(
    family: &CapabilityFamily,
    source_scope: &TargetScope,
    desired_target: &str,
    trust_edges: &BTreeMap<String, CrossOriginTrustEdge>,
) -> bool {
    let desired_orig = normalize_origin_str(desired_target);
    let source_origins: Vec<String> = match source_scope {
        TargetScope::ExactOrigin { origin, .. } => vec![normalize_origin_str(origin)],
        TargetScope::OriginSet { origins } => {
            origins.iter().map(|o| normalize_origin_str(o)).collect()
        }
        TargetScope::LegacyTargetString { raw_target } => vec![normalize_origin_str(raw_target)],
        TargetScope::InternalHostOrCidr { .. } => Vec::new(),
    };

    for edge in trust_edges.values() {
        match edge {
            CrossOriginTrustEdge::IdpToRelyingParty {
                idp_origin,
                relying_origins,
            } if matches!(
                family,
                CapabilityFamily::AuthSession | CapabilityFamily::AdminPrivilege
            ) =>
            {
                let idp = normalize_origin_str(idp_origin);
                if source_origins.contains(&idp)
                    && relying_origins
                        .iter()
                        .any(|ro| normalize_origin_str(ro) == desired_orig)
                {
                    return true;
                }
            }
            CrossOriginTrustEdge::SharedAuthBoundary { member_origins, .. }
                if matches!(
                    family,
                    CapabilityFamily::AuthSession | CapabilityFamily::AdminPrivilege
                ) =>
            {
                let norm_members: BTreeSet<String> = member_origins
                    .iter()
                    .map(|m| normalize_origin_str(m))
                    .collect();
                if source_origins.iter().any(|so| norm_members.contains(so))
                    && norm_members.contains(&desired_orig)
                {
                    return true;
                }
            }
            CrossOriginTrustEdge::PresignedStorage {
                issuer_origin,
                storage_origin,
            } => {
                let iss = normalize_origin_str(issuer_origin);
                if source_origins.contains(&iss)
                    && normalize_origin_str(storage_origin) == desired_orig
                {
                    return true;
                }
            }
            CrossOriginTrustEdge::SsrfReachability {
                sink_op,
                reachable_targets,
            } if *family == CapabilityFamily::SsrfPivot => {
                let sink_orig = normalize_origin_str(&sink_op.origin);
                if source_origins.contains(&sink_orig)
                    && reachable_targets
                        .iter()
                        .any(|rt| rt.trim().eq_ignore_ascii_case(desired_target.trim()))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

impl CapabilityContract {
    pub fn satisfies_predicate(
        &self,
        pred: &CapabilityPredicate,
        fallback_target: Option<&str>,
        current_epoch: u64,
        now_ms: u64,
        trust_edges: &BTreeMap<String, CrossOriginTrustEdge>,
    ) -> bool {
        if pred.require_verified && !self.verified {
            return false;
        }
        if self.family != pred.family {
            return false;
        }
        if matches!(
            self.family,
            CapabilityFamily::AuthSession | CapabilityFamily::AdminPrivilege
        ) && self.credential_epoch < current_epoch
        {
            return false;
        }
        if let Some(exp) = self.expires_at_ms
            && now_ms > 0
            && exp <= now_ms
        {
            return false;
        }
        // Every required orthogonal attribute (`role`, `tenant`, `alg`, `oauth_scope`, ...) must match exactly!
        for (rk, rv) in &pred.required_attributes {
            match self.attributes.get(rk) {
                Some(av) if av == rv => {}
                _ => return false,
            }
        }

        // Check target scope directly or via single-hop `CrossOriginTrustEdge`!
        let desired_target_opt: Option<String> = match &pred.target_scope {
            Some(TargetScope::ExactOrigin {
                origin,
                path_prefix,
            }) => Some(match path_prefix {
                Some(p) if !p.is_empty() => format!("{}{p}", origin.trim_end_matches('/')),
                _ => origin.clone(),
            }),
            Some(TargetScope::InternalHostOrCidr { target }) => Some(target.clone()),
            Some(TargetScope::LegacyTargetString { raw_target }) => Some(raw_target.clone()),
            Some(TargetScope::OriginSet { origins }) => {
                return origins.iter().all(|o| {
                    scope_directly_covers_target(&self.target_scope, o)
                        || single_hop_trust_edge_allows(
                            &self.family,
                            &self.target_scope,
                            o,
                            trust_edges,
                        )
                });
            }
            None => fallback_target.map(ToString::to_string),
        };

        if let Some(ref dt) = desired_target_opt {
            scope_directly_covers_target(&self.target_scope, dt)
                || single_hop_trust_edge_allows(&self.family, &self.target_scope, dt, trust_edges)
        } else {
            true
        }
    }
}
