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
use crate::model::{
    ActorRole, FiveDimOperationKey, HttpSequenceStep, TargetSpec, normalize_web_origin_url,
    validate_bounded_json_pointer,
};
use crate::redact::is_sensitive_header_name;
use crate::{Error, Result, ensure, valid_hash, valid_id};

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
    /// Server mistakenly trusts client-controlled identity/gateway headers or parameters for
    /// rate-limit/ban bypass or internal ACL trust (`v4.6.1` `VC1`).
    ClientIdentityOrFilterBypass,
    /// Verified cross-user/cross-tenant state write or configuration pollution (`v4.6.1` `VC1`).
    CrossTenantStateWrite,
    /// Verified gateway/router path normalization discrepancy (`v4.6.1` `VC1`).
    PathNormalizationBypass,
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

/// Orthogonal architectural layer governing propagation & transport mounting (`v4.6.3` `BP1`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BypassLayer {
    /// Non-credential perimeter/rate-limit/handshake posture safe for same-origin ambient mounting
    /// (only `{{random_ipv4}}` dynamic rotation and standard non-credential headers).
    AmbientPerimeter,
    /// Reverse-proxy/gateway routing or ACL differential — strictly explicit per-intent mounting.
    RoutingAndAcl,
    /// Content-Type, encoding, or validator filter differential — explicit per-intent mounting.
    ParserAndFilter,
    /// Cross-tenant state write or privilege pivot — explicit per-intent compositional chaining.
    StateAndPrivilegePivot,
}

/// Verification evidence provenance for a `CapabilityContract` (`v4.6.3` `WCP`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityProofKind {
    CandidateDifferential,
    ControlledSingleVariable,
    IndependentVerifiedReplay,
}

/// Explicit lifecycle stage for a `CapabilityContract` (`v4.6.3` `WCP`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityVerificationStage {
    Candidate,
    Verified,
    Revoked,
    Expired,
}

/// Declarative, Turing-incomplete path normalization rewrite mode (`v4.6.3` `BP1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PathRewriteMode {
    PrependNormalizedPrefix {
        prefix: String,
    },
    AppendSuffix {
        suffix: String,
    },
    PercentEncodeLastSlash,
    CarrierPathWithRewriteHeader {
        public_carrier_path: String,
        header_name: String,
    },
}

impl PathRewriteMode {
    pub fn validate(&self) -> Result<()> {
        let valid_seg = |s: &str| {
            !s.is_empty()
                && s.len() <= 256
                && !s.chars().any(|c| c.is_whitespace() || c.is_control())
                && !s.contains("://")
        };
        match self {
            Self::PrependNormalizedPrefix { prefix } => {
                ensure(
                    valid_seg(prefix) && prefix.starts_with('/'),
                    "PathRewriteMode::PrependNormalizedPrefix requires a relative path starting with '/'",
                )?;
            }
            Self::AppendSuffix { suffix } => {
                ensure(
                    valid_seg(suffix),
                    "PathRewriteMode::AppendSuffix requires a non-empty suffix without whitespace/scheme",
                )?;
            }
            Self::PercentEncodeLastSlash => {}
            Self::CarrierPathWithRewriteHeader {
                public_carrier_path,
                header_name,
            } => {
                ensure(
                    valid_seg(public_carrier_path) && public_carrier_path.starts_with('/'),
                    "PathRewriteMode::CarrierPathWithRewriteHeader requires public_carrier_path starting with '/'",
                )?;
                let ht = header_name.trim();
                ensure(
                    !ht.is_empty()
                        && ht.len() <= 128
                        && ht
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        && !is_sensitive_header_name(ht),
                    "PathRewriteMode::CarrierPathWithRewriteHeader header_name is invalid or sensitive",
                )?;
            }
        }
        Ok(())
    }
}

/// Measured differential proof submitted with `record_primitive(bypass_proof)` (`v4.6.3`).
/// Always stages the bound contract at `Candidate` until independent single-variable verification passes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BypassProofSpec {
    pub blocked_artifact_hash: String,
    pub bypassed_artifact_hash: String,
    pub bypass_layer: BypassLayer,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wire_ops: Vec<WireTransformOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tactical_recipe: Option<String>,
}

impl BypassProofSpec {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_hash(&self.blocked_artifact_hash) && valid_hash(&self.bypassed_artifact_hash),
            "BypassProofSpec requires valid BLAKE3 blocked_artifact_hash and bypassed_artifact_hash",
        )?;
        ensure(
            self.blocked_artifact_hash != self.bypassed_artifact_hash,
            "BypassProofSpec blocked_artifact_hash and bypassed_artifact_hash must differ",
        )?;
        ensure(
            self.wire_ops.len() <= 8,
            "BypassProofSpec wire_ops cannot exceed 8 entries",
        )?;
        for op in &self.wire_ops {
            op.validate()?;
        }
        if let Some(ref r) = self.tactical_recipe {
            ensure(
                !r.trim().is_empty() && r.len() <= 1024,
                "BypassProofSpec tactical_recipe must be 1..=1024 bytes when set",
            )?;
        }
        Ok(())
    }
}

/// Outcome recorded on `ExecutionRecord.capability_receipts` (`v4.6.3` `WCP`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ConsumptionOutcome {
    Applied,
    AppliedButBlocked,
    ConflictRejected,
    ScopeRejected,
    EpochRejected,
    NotApplicable,
    OutcomeUnknown,
}

/// Deterministic runtime receipt capturing whether a capability was mounted on a given execution (`v4.6.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityConsumptionReceipt {
    pub capability_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub execution_id: String,
    pub transform_hash: String,
    pub outcome: ConsumptionOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Deterministic 24-hex BLAKE3 digest over a slice of `WireTransformOp`s.
pub fn compute_wire_transform_hash(ops: &[WireTransformOp]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-wire-transform-v463\0");
    if let Ok(bytes) = serde_json::to_vec(ops) {
        hasher.update(&bytes);
    }
    hasher.finalize().to_hex()[..24].to_string()
}

pub fn is_client_ip_header_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "x-forwarded-for"
            | "x-real-ip"
            | "true-client-ip"
            | "cf-connecting-ip"
            | "x-client-ip"
            | "client-ip"
            | "fastly-client-ip"
            | "x-cluster-client-ip"
            | "forwarded"
            | "x-originating-ip"
            | "x-remote-ip"
            | "x-remote-addr"
            | "x-forwarded"
            | "x-custom-ip-authorization"
    )
}

pub fn is_routing_or_override_header_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "host"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-http-method-override"
            | "x-method-override"
            | "x-http-method"
            | "x-forwarded-host"
            | "x-forwarded-prefix"
            | "x-forwarded-proto"
            | "x-forwarded-port"
            | "x-custom-ip-authorization"
    )
}

/// True when `value` contains a loopback, RFC 1918 private, link-local, or unspecified IP/localhost literal.
pub fn contains_reserved_or_private_ip_literal(value: &str) -> bool {
    let lc = value.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    if lc.contains("localhost") || lc.contains("::1") || lc.contains("0:0:0:0:0:0:0:1") {
        return true;
    }
    for token in lc.split(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':') {
        if token.is_empty() {
            continue;
        }
        if let Ok(ip4) = token.parse::<std::net::Ipv4Addr>() {
            let o = ip4.octets();
            if ip4.is_loopback()
                || ip4.is_private()
                || ip4.is_link_local()
                || ip4.is_unspecified()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
            {
                return true;
            }
        } else if let Ok(ip6) = token.parse::<std::net::Ipv6Addr>()
            && (ip6.is_loopback()
                || ip6.is_unspecified()
                || ip6.is_unique_local()
                || ip6.is_unicast_link_local())
        {
            return true;
        }
    }
    false
}

/// Extract normalized HTTP(S) origins directly referenced by a `TargetScope`.
pub fn extract_scope_origins(scope: &TargetScope) -> Vec<String> {
    match scope {
        TargetScope::ExactOrigin { origin, .. } => vec![normalize_origin_str(origin)],
        TargetScope::OriginSet { origins } => {
            origins.iter().map(|o| normalize_origin_str(o)).collect()
        }
        TargetScope::LegacyTargetString { raw_target } => {
            normalize_web_origin_url(raw_target).into_iter().collect()
        }
        TargetScope::InternalHostOrCidr { .. } => Vec::new(),
    }
}

/// Declarative, Turing-incomplete wire transformation operator bound to a verified
/// exploit primitive (`v4.6.1`–`v4.6.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op_kind", rename_all = "snake_case")]
pub enum WireTransformOp {
    /// Inject or override non-credential HTTP request headers (supports `{{random_ipv4}}` or explicit values).
    InjectHeaders { headers: BTreeMap<String, String> },
    /// Inject query parameters or RFC 6901 JSON body fields.
    OverrideQueryOrJsonFields {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        query_params: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        json_pointers: BTreeMap<String, serde_json::Value>,
    },
    /// Declarative gateway path normalization rewrite (explicit per-intent mounting only).
    RewritePath { rewrite: PathRewriteMode },
    /// HTTP method override or Content-Type polymorphism (explicit per-intent mounting only).
    OverrideMethodOrContentType {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_header: Option<(String, String)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
    },
    /// Prepend `1..=2` setup HTTP steps when compiling self-contained multi-finding sequences.
    PrependWireSteps { steps: Vec<HttpSequenceStep> },
}

impl WireTransformOp {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::InjectHeaders { headers } => {
                ensure(
                    !headers.is_empty() && headers.len() <= 16,
                    "WireTransformOp::InjectHeaders requires 1..=16 headers",
                )?;
                for (k, v) in headers {
                    let kt = k.trim();
                    ensure(
                        !kt.is_empty()
                            && kt.len() <= 128
                            && !kt.chars().any(char::is_whitespace)
                            && v.len() <= 1024
                            && !v.chars().any(|c| matches!(c, '\r' | '\n')),
                        format!("WireTransformOp header '{k}' is malformed"),
                    )?;
                    ensure(
                        !is_sensitive_header_name(kt),
                        format!(
                            "WireTransformOp::InjectHeaders forbids credential header '{k}'; use VaultProfile or SessionBusSlot"
                        ),
                    )?;
                }
            }
            Self::OverrideQueryOrJsonFields {
                query_params,
                json_pointers,
            } => {
                ensure(
                    (!query_params.is_empty() || !json_pointers.is_empty())
                        && query_params.len() <= 16
                        && json_pointers.len() <= 16,
                    "WireTransformOp::OverrideQueryOrJsonFields requires 1..=16 query_params or json_pointers",
                )?;
                for ptr in json_pointers.keys() {
                    validate_bounded_json_pointer(ptr)?;
                }
            }
            Self::RewritePath { rewrite } => {
                rewrite.validate()?;
            }
            Self::OverrideMethodOrContentType {
                wire_method,
                override_header,
                content_type,
            } => {
                ensure(
                    wire_method.is_some() || override_header.is_some() || content_type.is_some(),
                    "WireTransformOp::OverrideMethodOrContentType requires at least one override field",
                )?;
                if let Some(m) = wire_method {
                    let mu = m.trim().to_ascii_uppercase();
                    ensure(
                        matches!(
                            mu.as_str(),
                            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                        ),
                        "WireTransformOp::OverrideMethodOrContentType wire_method is unsupported",
                    )?;
                }
                if let Some((hk, hv)) = override_header {
                    let kt = hk.trim();
                    ensure(
                        !kt.is_empty()
                            && kt.len() <= 128
                            && !kt.chars().any(char::is_whitespace)
                            && !is_sensitive_header_name(kt)
                            && !hv.trim().is_empty()
                            && hv.len() <= 128
                            && !hv.chars().any(|c| matches!(c, '\r' | '\n')),
                        "WireTransformOp::OverrideMethodOrContentType override_header is invalid or sensitive",
                    )?;
                }
                if let Some(ct) = content_type {
                    ensure(
                        !ct.trim().is_empty()
                            && ct.len() <= 256
                            && !ct.chars().any(|c| matches!(c, '\r' | '\n')),
                        "WireTransformOp::OverrideMethodOrContentType content_type is malformed",
                    )?;
                }
            }
            Self::PrependWireSteps { steps } => {
                ensure(
                    (1..=2).contains(&steps.len()),
                    "WireTransformOp::PrependWireSteps requires 1..=2 setup steps",
                )?;
            }
        }
        Ok(())
    }
}

/// Verified finding-backed executable wire transformation material (`v4.6.1` `VC1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WireTransformMaterial {
    pub source_finding_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_artifact_hash: Option<String>,
    pub ops: Vec<WireTransformOp>,
}

impl WireTransformMaterial {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_id(&self.source_finding_id),
            "WireTransformMaterial source_finding_id is invalid",
        )?;
        if let Some(ref h) = self.anchor_artifact_hash {
            ensure(
                valid_hash(h),
                "WireTransformMaterial anchor_artifact_hash is malformed",
            )?;
        }
        ensure(
            !self.ops.is_empty() && self.ops.len() <= 8,
            "WireTransformMaterial requires 1..=8 WireTransformOp entries",
        )?;
        for op in &self.ops {
            op.validate()?;
        }
        Ok(())
    }
}

/// Optional explicit capability yield declared on a proposed Finding (`v4.6.1` `VC1`),
/// promoted to a `verified: true` `CapabilityContract` ONLY after `Event::FindingVerified`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingCapabilityYield {
    pub family: CapabilityFamily,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<WireTransformOp>,
}

impl FindingCapabilityYield {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.ops.len() <= 8,
            "FindingCapabilityYield ops cannot exceed 8 entries",
        )?;
        for op in &self.ops {
            op.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "ref_kind", rename_all = "snake_case")]
pub enum CapabilityMaterialRef {
    SessionBusSlot {
        origin: String,
        slot_id: String,
    },
    VaultProfile {
        profile_id: String,
    },
    CrystallizedTool {
        tool_id: String,
    },
    SecretMaterial {
        material: SecretMaterialRef,
    },
    WireTransform {
        material: Box<WireTransformMaterial>,
    },
}

/// Optional candidate capability yield declared on an `Intent` (`v4.6.2` `CS1`).
///
/// Strictly used as a read-only candidate-producer edge for backward missing-subgoal
/// projection and bounded `k <= 2` scheduling discount. NEVER treated as `Satisfied`
/// by `CapabilityContract::satisfies_predicate` or `CaseState::is_prerequisite_set_satisfied_at`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityYieldSpec {
    pub family: CapabilityFamily,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_scope: Option<TargetScope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

/// Canonical context fingerprint (`blake3`) over `(family, target_scope, sorted_attributes, credential_epoch)`
/// for deduplicating missing subgoals and `AND-2` synthesis candidates without weakened 3-tuple collisions (`v4.6.2` `CS1`).
pub fn compute_capability_context_fingerprint(
    family: &CapabilityFamily,
    target_scope: Option<&TargetScope>,
    fallback_target: Option<&str>,
    attributes: &BTreeMap<String, String>,
    credential_epoch: u64,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-cap-ctx-fp-v462\0");
    if let Ok(fam_bytes) = serde_json::to_vec(family) {
        hasher.update(&fam_bytes);
    }
    hasher.update(b"\0");
    if let Some(scope) = target_scope {
        if let Ok(sc_bytes) = serde_json::to_vec(scope) {
            hasher.update(&sc_bytes);
        }
    } else if let Some(ft) = fallback_target {
        hasher.update(normalize_origin_str(ft).as_bytes());
    }
    hasher.update(b"\0");
    for (k, v) in attributes {
        hasher.update(k.trim().as_bytes());
        hasher.update(b"=");
        hasher.update(v.trim().as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"\0");
    hasher.update(&credential_epoch.to_le_bytes());
    hasher.finalize().to_hex()[..24].to_string()
}

/// Fail-closed conflict taxonomy returned by [`check_primitive_composition_compatibility`] (`v4.6.2` `CS2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "conflict_kind", rename_all = "snake_case")]
pub enum CompositionConflict {
    TooManyPrimitives {
        count: usize,
    },
    UnverifiedOrInvalidated {
        primitive_id: String,
    },
    ExpiredOrStaleEpoch {
        primitive_id: String,
    },
    OutOfScopeTarget {
        primitive_id: String,
        target: String,
    },
    ContextMismatch {
        key: String,
        left: String,
        right: String,
    },
    ForeignReadOnlyFixtureInDestructiveSink {
        primitive_id: String,
        sink_method: String,
    },
    ConflictingHeader {
        header: String,
    },
    ConflictingField {
        field_or_pointer: String,
    },
    ConflictingPathRewrite,
    ConflictingMethodOrContentType {
        field: String,
    },
    IncompatibleSideEffectOrNonce {
        reason: String,
    },
}

impl std::fmt::Display for CompositionConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyPrimitives { count } => {
                write!(f, "composition exceeds AND-2 primitive cap (got {count})")
            }
            Self::UnverifiedOrInvalidated { primitive_id } => {
                write!(f, "primitive '{primitive_id}' is unverified or invalidated")
            }
            Self::ExpiredOrStaleEpoch { primitive_id } => {
                write!(
                    f,
                    "primitive '{primitive_id}' is expired or from a stale credential_epoch"
                )
            }
            Self::OutOfScopeTarget {
                primitive_id,
                target,
            } => write!(
                f,
                "primitive '{primitive_id}' does not cover in-scope target '{target}'"
            ),
            Self::ContextMismatch { key, left, right } => write!(
                f,
                "incompatible '{key}' context across composed primitives ('{left}' vs '{right}')"
            ),
            Self::ForeignReadOnlyFixtureInDestructiveSink {
                primitive_id,
                sink_method,
            } => write!(
                f,
                "foreign_read_only evidence from '{primitive_id}' cannot be fed into mutating/destructive '{sink_method}' sink"
            ),
            Self::ConflictingHeader { header } => {
                write!(f, "conflicting WireTransformOp header '{header}'")
            }
            Self::ConflictingField { field_or_pointer } => write!(
                f,
                "conflicting WireTransformOp query/JSON field '{field_or_pointer}'"
            ),
            Self::ConflictingPathRewrite => {
                write!(f, "conflicting WireTransformOp RewritePath definitions")
            }
            Self::ConflictingMethodOrContentType { field } => write!(
                f,
                "conflicting WireTransformOp method/content-type override '{field}'"
            ),
            Self::IncompatibleSideEffectOrNonce { reason } => {
                write!(f, "incompatible side-effect or single-use nonce: {reason}")
            }
        }
    }
}

fn json_pointers_overlap_hierarchically(a: &str, b: &str) -> bool {
    let ta = a.trim();
    let tb = b.trim();
    if ta == tb || ta.is_empty() || tb.is_empty() {
        return true;
    }
    (ta.starts_with(tb) && ta.as_bytes().get(tb.len()) == Some(&b'/'))
        || (tb.starts_with(ta) && tb.as_bytes().get(ta.len()) == Some(&b'/'))
}

fn is_session_revocation_or_destructive_setup_step(step: &HttpSequenceStep) -> bool {
    let lc = step.url.to_ascii_lowercase();
    if [
        "/logout",
        "/signout",
        "/sign-out",
        "/log-out",
        "/revoke",
        "/sessions/revoke",
        "/token/revoke",
        "/oauth/revoke",
        "/change-password",
        "/reset-password",
        "/deactivate",
        "/delete-account",
    ]
    .iter()
    .any(|seg| lc.contains(seg))
    {
        return true;
    }
    step.method.trim().eq_ignore_ascii_case("DELETE")
}

fn step_consumes_static_single_use_nonce(step: &HttpSequenceStep) -> bool {
    for (hk, hv) in &step.headers {
        let kl = hk.trim().to_ascii_lowercase();
        if (kl.contains("csrf") || kl.contains("xsrf") || kl.contains("nonce"))
            && !hv.contains("{{")
        {
            return true;
        }
    }
    false
}

fn contract_acts_solely_via_prepend_steps(cc: &CapabilityContract) -> bool {
    match &cc.material_ref {
        Some(CapabilityMaterialRef::WireTransform { material }) => {
            !material.ops.is_empty()
                && material
                    .ops
                    .iter()
                    .all(|op| matches!(op, WireTransformOp::PrependWireSteps { .. }))
        }
        _ => false,
    }
}

/// Deterministic 5-dimensional composition compatibility & `WireTransformOp` conflict checker (`v4.6.2` `CS2`).
///
/// Validates `1..=2` primitives (`AND-2`) against `consumer_target` and `consumer_method`:
/// 1. `verified && !invalidated`, active `credential_epoch`, `expires_at_ms > now_ms`, and Case `targets` scope;
/// 2. `foreign_read_only` fixture isolation from mutating/destructive sinks;
/// 3. `tenant`, `object_id`/`file_id`, and same-step `principal`/`role` consistency;
/// 4. `WireTransformOp` conflict matrix (`ConflictingHeader`, `ConflictingField` incl. RFC 6901 prefix overlap,
///    `IncompatibleSideEffectOrNonce`, and `<= 4` total prepended steps);
/// 5. Returns canonical ordered `WireTransformOp`s (`PrependWireSteps` first, with compatible same-origin
///    `ClientIdentityOrFilterBypass` headers layered onto non-conflicting setup steps).
#[allow(clippy::too_many_arguments)]
pub fn check_primitive_composition_compatibility(
    primitive_ids: &[String],
    primitives: &BTreeMap<String, Primitive>,
    contracts: &BTreeMap<String, CapabilityContract>,
    targets: &BTreeMap<String, TargetSpec>,
    trust_edges: &BTreeMap<String, CrossOriginTrustEdge>,
    consumer_target: &str,
    consumer_method: &str,
    current_epoch: u64,
    now_ms: u64,
) -> std::result::Result<Vec<WireTransformOp>, CompositionConflict> {
    if primitive_ids.len() > 2 {
        return Err(CompositionConflict::TooManyPrimitives {
            count: primitive_ids.len(),
        });
    }
    let ct_trim = consumer_target.trim();
    if (ct_trim.starts_with("http://") || ct_trim.starts_with("https://"))
        && !origin_authorized_by_case_targets(ct_trim, targets)
    {
        let pid = primitive_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        return Err(CompositionConflict::OutOfScopeTarget {
            primitive_id: pid,
            target: ct_trim.to_string(),
        });
    }

    let method_upper = consumer_method.trim().to_ascii_uppercase();
    let is_mutating_sink = matches!(method_upper.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

    let mut resolved: Vec<(&str, &CapabilityContract)> = Vec::with_capacity(primitive_ids.len());
    for pid in primitive_ids {
        let Some(prim) = primitives.get(pid) else {
            return Err(CompositionConflict::UnverifiedOrInvalidated {
                primitive_id: pid.clone(),
            });
        };
        if !prim.verified || prim.invalidated {
            return Err(CompositionConflict::UnverifiedOrInvalidated {
                primitive_id: pid.clone(),
            });
        }
        let Some(cc) = contracts.get(pid) else {
            return Err(CompositionConflict::UnverifiedOrInvalidated {
                primitive_id: pid.clone(),
            });
        };
        if !cc.verified || cc.effective_stage() != CapabilityVerificationStage::Verified {
            if cc.effective_stage() == CapabilityVerificationStage::Expired {
                return Err(CompositionConflict::ExpiredOrStaleEpoch {
                    primitive_id: pid.clone(),
                });
            }
            return Err(CompositionConflict::UnverifiedOrInvalidated {
                primitive_id: pid.clone(),
            });
        }
        if cc.is_epoch_bound() && cc.credential_epoch < current_epoch {
            return Err(CompositionConflict::ExpiredOrStaleEpoch {
                primitive_id: pid.clone(),
            });
        }
        if let Some(exp) = cc.expires_at_ms
            && now_ms > 0
            && exp <= now_ms
        {
            return Err(CompositionConflict::ExpiredOrStaleEpoch {
                primitive_id: pid.clone(),
            });
        }
        if !ct_trim.is_empty()
            && ct_trim != "*"
            && !scope_directly_covers_target(&cc.target_scope, ct_trim)
            && !single_hop_trust_edge_allows(&cc.family, &cc.target_scope, ct_trim, trust_edges)
        {
            return Err(CompositionConflict::OutOfScopeTarget {
                primitive_id: pid.clone(),
                target: ct_trim.to_string(),
            });
        }
        if is_mutating_sink
            && cc.attributes.get("fixture_ownership").map(String::as_str)
                == Some("foreign_read_only")
        {
            return Err(
                CompositionConflict::ForeignReadOnlyFixtureInDestructiveSink {
                    primitive_id: pid.clone(),
                    sink_method: method_upper,
                },
            );
        }
        resolved.push((pid.as_str(), cc));
    }

    // Pairwise context consistency (`tenant`, `object_id`/`file_id`, same-step `principal`/`role`).
    if resolved.len() == 2 {
        let (_, c1) = resolved[0];
        let (_, c2) = resolved[1];
        for ctx_key in ["tenant", "tenant_id", "org_id"] {
            if let (Some(v1), Some(v2)) = (c1.attributes.get(ctx_key), c2.attributes.get(ctx_key))
                && v1 != v2
            {
                return Err(CompositionConflict::ContextMismatch {
                    key: ctx_key.to_string(),
                    left: v1.clone(),
                    right: v2.clone(),
                });
            }
        }
        for obj_key in ["object_id", "file_id"] {
            if let (Some(o1), Some(o2)) = (c1.attributes.get(obj_key), c2.attributes.get(obj_key))
                && o1 != o2
            {
                return Err(CompositionConflict::ContextMismatch {
                    key: obj_key.to_string(),
                    left: o1.clone(),
                    right: o2.clone(),
                });
            }
        }
        let both_same_step = !contract_acts_solely_via_prepend_steps(c1)
            && !contract_acts_solely_via_prepend_steps(c2);
        if both_same_step {
            if let (Some(p1), Some(p2)) = (c1.principal.as_deref(), c2.principal.as_deref())
                && p1 != p2
            {
                return Err(CompositionConflict::ContextMismatch {
                    key: "principal".to_string(),
                    left: p1.to_string(),
                    right: p2.to_string(),
                });
            }
            for prin_key in ["principal", "role"] {
                if let (Some(p1), Some(p2)) =
                    (c1.attributes.get(prin_key), c2.attributes.get(prin_key))
                    && p1 != p2
                {
                    return Err(CompositionConflict::ContextMismatch {
                        key: prin_key.to_string(),
                        left: p1.clone(),
                        right: p2.clone(),
                    });
                }
            }
        }
    }

    // WireTransformOp conflict matrix & canonical ordering.
    let mut merged_headers: BTreeMap<String, (String, bool)> = BTreeMap::new(); // lc_name -> (orig_name_and_val_key, is_bypass)
    let mut header_exact: BTreeMap<String, (String, String)> = BTreeMap::new(); // lc_name -> (orig_name, val)
    let mut bypass_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut merged_query: BTreeMap<String, String> = BTreeMap::new();
    let mut merged_ptrs: Vec<(String, serde_json::Value)> = Vec::new();
    let mut merged_path_rewrite: Option<PathRewriteMode> = None;
    let mut merged_wire_method: Option<String> = None;
    let mut merged_override_header: Option<(String, String)> = None;
    let mut merged_content_type: Option<String> = None;
    let mut prepend_groups: Vec<Vec<HttpSequenceStep>> = Vec::new();

    for (_pid, cc) in &resolved {
        let is_bypass_fam = cc.family == CapabilityFamily::ClientIdentityOrFilterBypass;
        let Some(CapabilityMaterialRef::WireTransform { ref material }) = cc.material_ref else {
            continue;
        };
        for op in &material.ops {
            match op {
                WireTransformOp::InjectHeaders { headers } => {
                    for (hk, hv) in headers {
                        let lc = hk.trim().to_ascii_lowercase();
                        if let Some((_orig_k, prev_v)) = header_exact.get(&lc) {
                            if prev_v != hv {
                                return Err(CompositionConflict::ConflictingHeader {
                                    header: hk.clone(),
                                });
                            }
                        } else {
                            header_exact.insert(lc.clone(), (hk.clone(), hv.clone()));
                            merged_headers.insert(lc, (hk.clone(), is_bypass_fam));
                            if is_bypass_fam {
                                bypass_headers.insert(hk.clone(), hv.clone());
                            }
                        }
                    }
                }
                WireTransformOp::OverrideQueryOrJsonFields {
                    query_params,
                    json_pointers,
                } => {
                    for (qk, qv) in query_params {
                        if let Some(prev_qv) = merged_query.get(qk) {
                            if prev_qv != qv {
                                return Err(CompositionConflict::ConflictingField {
                                    field_or_pointer: qk.clone(),
                                });
                            }
                        } else {
                            merged_query.insert(qk.clone(), qv.clone());
                        }
                    }
                    for (ptr, val) in json_pointers {
                        for (existing_ptr, existing_val) in &merged_ptrs {
                            if existing_ptr == ptr {
                                if existing_val != val {
                                    return Err(CompositionConflict::ConflictingField {
                                        field_or_pointer: ptr.clone(),
                                    });
                                }
                            } else if json_pointers_overlap_hierarchically(existing_ptr, ptr) {
                                return Err(CompositionConflict::ConflictingField {
                                    field_or_pointer: format!("{existing_ptr} vs {ptr}"),
                                });
                            }
                        }
                        if !merged_ptrs.iter().any(|(ep, _)| ep == ptr) {
                            merged_ptrs.push((ptr.clone(), val.clone()));
                        }
                    }
                }
                WireTransformOp::RewritePath { rewrite } => {
                    if let Some(ref prev) = merged_path_rewrite {
                        if prev != rewrite {
                            return Err(CompositionConflict::ConflictingPathRewrite);
                        }
                    } else {
                        merged_path_rewrite = Some(rewrite.clone());
                    }
                }
                WireTransformOp::OverrideMethodOrContentType {
                    wire_method,
                    override_header,
                    content_type,
                } => {
                    if let Some(wm) = wire_method {
                        let norm = wm.trim().to_ascii_uppercase();
                        if let Some(ref prev) = merged_wire_method {
                            if prev != &norm {
                                return Err(CompositionConflict::ConflictingMethodOrContentType {
                                    field: "wire_method".into(),
                                });
                            }
                        } else {
                            merged_wire_method = Some(norm);
                        }
                    }
                    if let Some((hk, hv)) = override_header {
                        let norm = (hk.trim().to_ascii_lowercase(), hv.clone());
                        if let Some((ref pk, ref pv)) = merged_override_header {
                            if pk.to_ascii_lowercase() != norm.0 || pv != &norm.1 {
                                return Err(CompositionConflict::ConflictingMethodOrContentType {
                                    field: "override_header".into(),
                                });
                            }
                        } else {
                            merged_override_header = Some((hk.clone(), hv.clone()));
                        }
                    }
                    if let Some(ct) = content_type {
                        if let Some(ref prev) = merged_content_type {
                            if !prev.eq_ignore_ascii_case(ct) {
                                return Err(CompositionConflict::ConflictingMethodOrContentType {
                                    field: "content_type".into(),
                                });
                            }
                        } else {
                            merged_content_type = Some(ct.clone());
                        }
                    }
                }
                WireTransformOp::PrependWireSteps { steps } => {
                    for st in steps {
                        if is_session_revocation_or_destructive_setup_step(st) {
                            return Err(CompositionConflict::IncompatibleSideEffectOrNonce {
                                reason: format!(
                                    "setup step '{} {}' triggers session revocation or destructive deletion",
                                    st.method, st.url
                                ),
                            });
                        }
                    }
                    prepend_groups.push(steps.clone());
                }
            }
        }
    }

    if prepend_groups.len() >= 2 {
        // Two separate PrependWireSteps primitives require explicit variable dataflow or non-conflicting setup without static single-use nonces.
        let total_steps: usize = prepend_groups.iter().map(Vec::len).sum();
        if total_steps > 4 {
            return Err(CompositionConflict::IncompatibleSideEffectOrNonce {
                reason: format!(
                    "combined PrependWireSteps exceeds 4 setup steps (got {total_steps})"
                ),
            });
        }
        for grp in &prepend_groups {
            for st in grp {
                if step_consumes_static_single_use_nonce(st) && st.extract_json_pointers.is_empty()
                {
                    return Err(CompositionConflict::IncompatibleSideEffectOrNonce {
                        reason: format!(
                            "setup step '{} {}' consumes static single-use CSRF/nonce without dynamic extraction",
                            st.method, st.url
                        ),
                    });
                }
            }
        }
    }

    let mut out_ops: Vec<WireTransformOp> = Vec::new();
    if !prepend_groups.is_empty() {
        let mut combined_steps: Vec<HttpSequenceStep> =
            prepend_groups.into_iter().flatten().collect();
        // Layer compatible same-origin `ClientIdentityOrFilterBypass` headers onto setup steps!
        if !bypass_headers.is_empty() {
            for st in &mut combined_steps {
                for (bk, bv) in &bypass_headers {
                    if !is_sensitive_header_name(bk)
                        && !st.headers.keys().any(|ek| ek.eq_ignore_ascii_case(bk))
                    {
                        st.headers.insert(bk.clone(), bv.clone());
                    }
                }
            }
        }
        out_ops.push(WireTransformOp::PrependWireSteps {
            steps: combined_steps,
        });
    }
    if let Some(rewrite) = merged_path_rewrite {
        out_ops.push(WireTransformOp::RewritePath { rewrite });
    }
    if merged_wire_method.is_some()
        || merged_override_header.is_some()
        || merged_content_type.is_some()
    {
        out_ops.push(WireTransformOp::OverrideMethodOrContentType {
            wire_method: merged_wire_method,
            override_header: merged_override_header,
            content_type: merged_content_type,
        });
    }
    if !merged_query.is_empty() || !merged_ptrs.is_empty() {
        let ptr_map: BTreeMap<String, serde_json::Value> = merged_ptrs.into_iter().collect();
        out_ops.push(WireTransformOp::OverrideQueryOrJsonFields {
            query_params: merged_query,
            json_pointers: ptr_map,
        });
    }
    if !header_exact.is_empty() {
        let hdr_map: BTreeMap<String, String> = header_exact.into_values().collect();
        out_ops.push(WireTransformOp::InjectHeaders { headers: hdr_map });
    }
    Ok(out_ops)
}

/// Strongly-typed capability contract bound to a `Primitive` (`v4.5` Wave 2, extended in `v4.6.3`).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<BypassLayer>,
    /// Optional principal/role binding. `None` indicates an origin-level protocol/gateway contract
    /// that survives `credential_epoch` increments until explicitly revoked or expired (`v4.6.3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_stage: Option<CapabilityVerificationStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_kind: Option<CapabilityProofKind>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub proof_artifacts: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_proof: Option<Box<BypassProofSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tactical_recipe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_actor: Option<ActorRole>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub created_at_revision: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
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
    /// Construct a contract with legacy-compatible defaults for all `v4.6.3` optional fields.
    pub fn new(
        family: CapabilityFamily,
        target_scope: TargetScope,
        attributes: BTreeMap<String, String>,
        material_ref: Option<CapabilityMaterialRef>,
        verified: bool,
        credential_epoch: u64,
        expires_at_ms: Option<u64>,
    ) -> Self {
        Self {
            family,
            target_scope,
            attributes,
            material_ref,
            verified,
            credential_epoch,
            expires_at_ms,
            layer: None,
            principal: None,
            verification_stage: None,
            proof_kind: None,
            proof_artifacts: BTreeSet::new(),
            bypass_proof: None,
            tactical_recipe: None,
            revoked_reason: None,
            created_by_actor: None,
            created_at_revision: 0,
        }
    }

    pub fn effective_stage(&self) -> CapabilityVerificationStage {
        if self.revoked_reason.is_some() {
            return CapabilityVerificationStage::Revoked;
        }
        self.verification_stage.unwrap_or(if self.verified {
            CapabilityVerificationStage::Verified
        } else {
            CapabilityVerificationStage::Candidate
        })
    }

    pub fn is_epoch_bound(&self) -> bool {
        self.principal.is_some()
            || matches!(
                self.family,
                CapabilityFamily::AuthSession | CapabilityFamily::AdminPrivilege
            )
    }

    pub fn is_usable_at(&self, current_epoch: u64, now_ms: u64) -> bool {
        if !self.verified || self.effective_stage() != CapabilityVerificationStage::Verified {
            return false;
        }
        if self.is_epoch_bound() && self.credential_epoch < current_epoch {
            return false;
        }
        if let Some(exp) = self.expires_at_ms
            && now_ms > 0
            && exp <= now_ms
        {
            return false;
        }
        true
    }

    pub fn wire_ops(&self) -> &[WireTransformOp] {
        match &self.material_ref {
            Some(CapabilityMaterialRef::WireTransform { material }) => &material.ops,
            _ => &[],
        }
    }

    /// True when every attached wire op is strictly non-privileged and safe for ambient mounting:
    /// only `InjectHeaders` with non-credential, non-routing headers where any client-IP header
    /// uses `{{random_ipv4}}` dynamic rotation and contains no loopback/RFC1918/link-local literal.
    pub fn is_safe_ambient_perimeter_ops(&self) -> bool {
        let ops = self.wire_ops();
        if ops.is_empty() {
            return false;
        }
        for op in ops {
            let WireTransformOp::InjectHeaders { headers } = op else {
                return false;
            };
            for (k, v) in headers {
                if is_sensitive_header_name(k) || is_routing_or_override_header_name(k) {
                    return false;
                }
                if contains_reserved_or_private_ip_literal(v) {
                    return false;
                }
                if is_client_ip_header_name(k) {
                    if !v.contains("{{random_ipv4}}") {
                        return false;
                    }
                } else {
                    let kl = k.trim().to_ascii_lowercase();
                    let is_ambient_handshake = matches!(
                        kl.as_str(),
                        "user-agent"
                            | "origin"
                            | "referer"
                            | "accept"
                            | "accept-language"
                            | "x-requested-with"
                            | "dnt"
                            | "upgrade-insecure-requests"
                            | "cache-control"
                            | "pragma"
                    ) || kl.starts_with("sec-fetch-")
                        || kl.starts_with("sec-ch-ua");
                    if !is_ambient_handshake {
                        return false;
                    }
                }
            }
        }
        true
    }

    pub fn effective_layer(&self) -> BypassLayer {
        if let Some(layer) = self.layer {
            if layer == BypassLayer::AmbientPerimeter
                && !self.wire_ops().is_empty()
                && !self.is_safe_ambient_perimeter_ops()
            {
                return BypassLayer::RoutingAndAcl;
            }
            return layer;
        }
        match &self.family {
            CapabilityFamily::PathNormalizationBypass => BypassLayer::RoutingAndAcl,
            CapabilityFamily::CrossTenantStateWrite
            | CapabilityFamily::AdminPrivilege
            | CapabilityFamily::AuthSession
            | CapabilityFamily::RequestSigner
            | CapabilityFamily::SqlInjection
            | CapabilityFamily::CodeExecution
            | CapabilityFamily::SsrfPivot
            | CapabilityFamily::ArbitraryFileRead => BypassLayer::StateAndPrivilegePivot,
            CapabilityFamily::ClientIdentityOrFilterBypass => {
                if self.is_safe_ambient_perimeter_ops() {
                    BypassLayer::AmbientPerimeter
                } else {
                    BypassLayer::RoutingAndAcl
                }
            }
            CapabilityFamily::Custom(s) => {
                let lc = s.to_ascii_lowercase();
                if lc.contains("parser") || lc.contains("filter") || lc.contains("validator") {
                    BypassLayer::ParserAndFilter
                } else {
                    BypassLayer::RoutingAndAcl
                }
            }
            CapabilityFamily::CipherInfoLeak | CapabilityFamily::WorkflowHandle => {
                BypassLayer::StateAndPrivilegePivot
            }
        }
    }

    pub fn is_safe_ambient_perimeter(&self) -> bool {
        self.principal.is_none()
            && self.effective_layer() == BypassLayer::AmbientPerimeter
            && self.is_safe_ambient_perimeter_ops()
    }

    pub fn covers_origin_or_target(
        &self,
        target: &str,
        trust_edges: &BTreeMap<String, CrossOriginTrustEdge>,
    ) -> bool {
        scope_directly_covers_target(&self.target_scope, target)
            || single_hop_trust_edge_allows(&self.family, &self.target_scope, target, trust_edges)
    }

    pub fn matches_principal(&self, principal: Option<&str>) -> bool {
        match self.principal.as_deref() {
            None => true,
            Some(bound) => principal.is_some_and(|p| p.eq_ignore_ascii_case(bound)),
        }
    }

    pub fn satisfies_predicate(
        &self,
        pred: &CapabilityPredicate,
        fallback_target: Option<&str>,
        current_epoch: u64,
        now_ms: u64,
        trust_edges: &BTreeMap<String, CrossOriginTrustEdge>,
    ) -> bool {
        if matches!(
            self.effective_stage(),
            CapabilityVerificationStage::Revoked | CapabilityVerificationStage::Expired
        ) {
            return false;
        }
        if pred.require_verified
            && (!self.verified || self.effective_stage() != CapabilityVerificationStage::Verified)
        {
            return false;
        }
        if self.family != pred.family {
            return false;
        }
        if self.is_epoch_bound() && self.credential_epoch < current_epoch {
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
