//! Core domain models for Holmes v4: multi-domain targets, boundary policies,
//! automatic runtime execution receipts, risk approvals, crystallized tools,
//! and multi-domain verifiable security findings.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    MAX_ARTIFACT_REFS, MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure, valid_hash, valid_id,
    valid_text,
};

/// Actor identity class stamped on every ledger entry.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum ActorRole {
    /// Human operator via Web console or CLI.
    Operator,
    /// Native sandbox / proxy / broker runtime.
    Runtime,
    /// Primary interactive coordinating investigator.
    Lead,
    /// Parallel exploration or deep-dive specialist worker.
    Worker,
    /// Asynchronous slow-frequency deduplication / chaining / pruning brain.
    Strategist,
    /// On-demand finding triage, deduplication, and SRC report quality editor.
    Curator,
    /// Independent unbiased finding verifier.
    Verifier,
}

/// High-level lifecycle state of a Case.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaseOperationalState {
    Active,
    Paused,
    Stopped,
}

/// Fine-grained derived execution & completion posture of a Case (`#105`, `#106`).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaseExecutionPhase {
    #[default]
    Active,
    BlockedOnPrerequisites,
    Stalled,
    NeedsOperatorReview,
    Completed,
    Paused,
    Stopped,
}

pub const COMPLETION_GATE_SETTLED_NOTE_ID: &str = "sys-completion-gate-settled";
pub const PARTIAL_COMPLETION_GATE_NOTE_ID: &str = "sys-completion-gate-partial";
pub const CRITIC_INCONCLUSIVE_NOTE_ID: &str = "sys-critic-inconclusive";

/// First-class multi-domain security research target.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetSpec {
    /// SRC company, vendor, brand, or asset name that seeds OSINT asset discovery.
    Organization {
        id: String,
        name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        aliases: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icp_or_asn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
    /// Authorized wildcard domain scope (e.g. `*.example.com`) with optional out-of-scope exclusions.
    DomainWildcard {
        pattern: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_hosts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
    /// Web application or HTTP/HTTPS API origin (e.g. `https://app.example.test:8443`).
    WebOrigin {
        origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
    /// Network host or `host:port` service (TCP/UDP/custom protocol).
    HostPort {
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<String>,
    },
    /// IPv4/IPv6 CIDR network range (e.g. `10.0.0.0/24`).
    Cidr {
        cidr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
    /// Full source code repository mounted into the Case sandbox (no artificial file-count cap).
    RepoPath {
        id: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
    },
    /// Binary, mobile package, firmware image, or PCAP mounted into the sandbox.
    BinaryFile {
        id: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<String>,
    },
    /// Controlled local lab container or service target.
    ContainerLab {
        id: String,
        image: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notes: Option<String>,
    },
}

impl TargetSpec {
    /// Stable identifier used across cognitive objects, executions, and filters.
    pub fn canonical_key(&self) -> String {
        match self {
            Self::Organization { id, .. } => format!("org:{id}"),
            Self::DomainWildcard { pattern, .. } => pattern.trim().to_ascii_lowercase(),
            Self::WebOrigin { origin, .. } => origin.trim_end_matches('/').to_ascii_lowercase(),
            Self::HostPort { host, port, .. } => match port {
                Some(p) => format!("{}:{p}", host.to_ascii_lowercase()),
                None => host.to_ascii_lowercase(),
            },
            Self::Cidr { cidr, .. } => cidr.trim().to_ascii_lowercase(),
            Self::RepoPath { id, .. } => format!("repo:{id}"),
            Self::BinaryFile { id, .. } => format!("binary:{id}"),
            Self::ContainerLab { id, .. } => format!("lab:{id}"),
        }
    }

    /// Human-readable label for dashboards and operator views (preserves Organization display names).
    pub fn display_label(&self) -> String {
        match self {
            Self::Organization { name, .. } => name.clone(),
            Self::DomainWildcard { pattern, .. } => pattern.clone(),
            Self::WebOrigin { origin, .. } => origin.clone(),
            Self::HostPort { host, port, .. } => match port {
                Some(p) => format!("{host}:{p}"),
                None => host.clone(),
            },
            Self::Cidr { cidr, .. } => cidr.clone(),
            Self::RepoPath { id, .. } => format!("repo:{id}"),
            Self::BinaryFile { id, .. } => format!("binary:{id}"),
            Self::ContainerLab { id, .. } => format!("lab:{id}"),
        }
    }

    /// True if this target authorizes network traffic (eligible for OSINT auto-promotion).
    pub fn is_network_target(&self) -> bool {
        matches!(
            self,
            Self::DomainWildcard { .. }
                | Self::WebOrigin { .. }
                | Self::HostPort { .. }
                | Self::Cidr { .. }
        )
    }

    /// True if this target explicitly excludes `host` via a `DomainWildcard::exclude_hosts` entry.
    pub fn excludes_host(&self, host: &str) -> bool {
        let host_lc = host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        match self {
            Self::DomainWildcard { exclude_hosts, .. } => exclude_hosts
                .iter()
                .any(|ex| host_matches_domain_rule(&host_lc, ex)),
            _ => false,
        }
    }

    /// Extract the primary hostname of a concrete network target (if applicable).
    pub fn primary_host(&self) -> Option<String> {
        match self {
            Self::WebOrigin { origin, .. } => Url::parse(origin).ok().and_then(|u| {
                u.host_str()
                    .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
            }),
            Self::HostPort { host, .. } => {
                Some(host.trim().trim_matches(['[', ']']).to_ascii_lowercase())
            }
            Self::DomainWildcard { pattern, .. } => pattern
                .trim()
                .strip_prefix("*.")
                .map(|s| s.to_ascii_lowercase()),
            _ => None,
        }
    }

    /// Auto-correct common operator UI misclassifications when an entry typed under
    /// `Organization` (`公司 / 品牌名`) is actually a `*.example.com` wildcard domain,
    /// an `http(s)://...` web origin, a CIDR block, or a `host:port` endpoint.
    pub fn normalize_user_input(self) -> Self {
        match self {
            Self::Organization {
                id,
                name,
                aliases,
                icp_or_asn,
                notes,
            } => {
                let trimmed = name.trim();
                let maybe_wc = trimmed
                    .strip_prefix("https://")
                    .or_else(|| trimmed.strip_prefix("http://"))
                    .unwrap_or(trimmed)
                    .trim_end_matches('/');
                if let Some(suffix) = maybe_wc.to_ascii_lowercase().strip_prefix("*.")
                    && is_valid_domain_label_sequence(suffix)
                    && suffix.contains('.')
                {
                    return Self::DomainWildcard {
                        pattern: format!("*.{suffix}"),
                        exclude_hosts: Vec::new(),
                        notes,
                    };
                }
                if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                    && let Ok(parsed) = Url::parse(trimmed)
                    && matches!(parsed.scheme(), "http" | "https")
                    && parsed.host_str().is_some()
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                {
                    let mut bare = parsed;
                    bare.set_path("");
                    bare.set_query(None);
                    bare.set_fragment(None);
                    let origin_str = bare.to_string().trim_end_matches('/').to_string();
                    return Self::WebOrigin {
                        origin: origin_str,
                        notes,
                    };
                }
                if let Ok(expanded) = expand_cidr_or_ip_range_spec(trimmed)
                    && expanded.len() == 1
                {
                    return Self::Cidr {
                        cidr: expanded.into_iter().next().unwrap_or_default(),
                        notes,
                    };
                }
                if !trimmed.contains(char::is_whitespace)
                    && !trimmed.contains('/')
                    && !trimmed.contains("://")
                {
                    if let Some(rest) = trimmed.strip_prefix('[')
                        && let Some((ipv6_host, after)) = rest.split_once(']')
                        && let Some(port_s) = after.strip_prefix(':')
                        && let Ok(p) = port_s.parse::<u16>()
                        && p > 0
                        && ipv6_host.parse::<IpAddr>().is_ok()
                    {
                        return Self::HostPort {
                            host: ipv6_host.to_string(),
                            port: Some(p),
                            protocol: None,
                        };
                    } else if trimmed.parse::<IpAddr>().is_err()
                        && let Some((h, port_s)) = trimmed.rsplit_once(':')
                        && !h.contains(':')
                        && !h.is_empty()
                        && h.len() <= 253
                        && let Ok(p) = port_s.parse::<u16>()
                        && p > 0
                    {
                        return Self::HostPort {
                            host: h.to_string(),
                            port: Some(p),
                            protocol: None,
                        };
                    }
                }
                Self::Organization {
                    id,
                    name,
                    aliases,
                    icp_or_asn,
                    notes,
                }
            }
            Self::Cidr { cidr, notes } => {
                if let Ok(expanded) = expand_cidr_or_ip_range_spec(&cidr)
                    && expanded.len() == 1
                {
                    return Self::Cidr {
                        cidr: expanded.into_iter().next().unwrap_or(cidr),
                        notes,
                    };
                }
                Self::Cidr { cidr, notes }
            }
            other => other,
        }
    }

    /// Normalize legacy target fields recorded by older binaries (`7230ae3` and earlier) during
    /// ledger replay so historical `events.jsonl` entries never fail `Corrupt` after validation
    /// tightening (`#57`).
    pub fn normalize_for_replay(&self) -> Self {
        match self {
            Self::DomainWildcard {
                pattern,
                exclude_hosts,
                notes,
            } => {
                let norm_excl = exclude_hosts
                    .iter()
                    .map(|ex| {
                        let s = ex.trim().to_ascii_lowercase();
                        if let Some(rest) = s.strip_prefix("*.") {
                            let h = normalize_rule_host(rest);
                            if h.is_empty() {
                                String::new()
                            } else {
                                format!("*.{h}")
                            }
                        } else {
                            normalize_rule_host(&s)
                        }
                    })
                    .filter(|ex| {
                        let check = ex.strip_prefix("*.").unwrap_or(ex.as_str());
                        is_valid_domain_label_sequence(check)
                    })
                    .take(128)
                    .collect();
                Self::DomainWildcard {
                    pattern: pattern.trim().to_ascii_lowercase(),
                    exclude_hosts: norm_excl,
                    notes: notes.clone(),
                }
            }
            Self::HostPort {
                host,
                port,
                protocol,
            } => {
                let trimmed = host.trim();
                if let Some(rest) = trimmed.strip_prefix('[')
                    && let Some((ipv6_part, after)) = rest.split_once(']')
                {
                    let parsed_port = after
                        .strip_prefix(':')
                        .and_then(|p| p.parse::<u16>().ok())
                        .filter(|p| *p > 0)
                        .or(*port);
                    return Self::HostPort {
                        host: ipv6_part.to_string(),
                        port: parsed_port,
                        protocol: protocol.clone(),
                    };
                }
                if let Some((h, port_s)) = trimmed.rsplit_once(':')
                    && !h.contains(':')
                    && let Ok(p) = port_s.parse::<u16>()
                    && p > 0
                {
                    return Self::HostPort {
                        host: h.to_string(),
                        port: port.or(Some(p)),
                        protocol: protocol.clone(),
                    };
                }
                Self::HostPort {
                    host: trimmed.trim_matches(['[', ']']).to_string(),
                    port: *port,
                    protocol: protocol.clone(),
                }
            }
            other => other.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Organization {
                id,
                name,
                aliases,
                icp_or_asn,
                notes,
            } => {
                ensure(valid_id(id), "organization target id is invalid")?;
                ensure(
                    valid_text(name, 256),
                    "organization name must be non-empty and <= 256 bytes",
                )?;
                ensure(aliases.len() <= 32, "organization aliases exceed 32 limit")?;
                for alias in aliases {
                    ensure(valid_text(alias, 128), "organization alias is invalid")?;
                }
                if let Some(meta) = icp_or_asn {
                    ensure(
                        valid_text(meta, 256),
                        "organization icp_or_asn hint is invalid",
                    )?;
                }
                if let Some(n) = notes {
                    ensure(n.len() <= MAX_SUMMARY_BYTES, "target notes exceed limit")?;
                }
            }
            Self::DomainWildcard {
                pattern,
                exclude_hosts,
                notes,
            } => {
                let norm = pattern.trim().to_ascii_lowercase();
                let suffix = norm.strip_prefix("*.").ok_or_else(|| {
                    crate::Error::Denied(format!(
                        "domain_wildcard '{pattern}' must start with '*.' (e.g. *.example.com)"
                    ))
                })?;
                ensure(
                    is_valid_domain_label_sequence(suffix) && suffix.contains('.'),
                    "domain_wildcard suffix must be a valid domain with at least one dot (e.g. *.example.com)",
                )?;
                ensure(
                    exclude_hosts.len() <= 128,
                    "domain_wildcard exclude_hosts exceeds 128 limit",
                )?;
                for ex in exclude_hosts {
                    let ex_norm = ex.trim().to_ascii_lowercase();
                    let check = ex_norm.strip_prefix("*.").unwrap_or(&ex_norm);
                    ensure(
                        is_valid_domain_label_sequence(check),
                        "domain_wildcard exclude_hosts entry must be a valid hostname or *.domain",
                    )?;
                }
                if let Some(n) = notes {
                    ensure(n.len() <= MAX_SUMMARY_BYTES, "target notes exceed limit")?;
                }
            }
            Self::WebOrigin { origin, notes } => {
                let parsed = Url::parse(origin)
                    .map_err(|_| crate::Error::Denied(format!("invalid web origin '{origin}'")))?;
                ensure(
                    matches!(parsed.scheme(), "http" | "https")
                        && parsed.host_str().is_some()
                        && parsed.username().is_empty()
                        && parsed.password().is_none()
                        && parsed.query().is_none()
                        && parsed.fragment().is_none()
                        && matches!(parsed.path(), "" | "/"),
                    "web_origin must be a bare http(s)://host[:port] origin without credentials, path, or query",
                )?;
                if let Some(n) = notes {
                    ensure(n.len() <= MAX_SUMMARY_BYTES, "target notes exceed limit")?;
                }
            }
            Self::HostPort {
                host,
                port,
                protocol,
            } => {
                let host_clean = host.trim();
                let valid_host_or_ip = if host_clean.contains(':') {
                    !host_clean.contains('[')
                        && !host_clean.contains(']')
                        && host_clean.parse::<IpAddr>().is_ok()
                } else {
                    !host_clean.contains('[')
                        && !host_clean.contains(']')
                        && (host_clean.parse::<IpAddr>().is_ok()
                            || is_valid_domain_label_sequence(&host_clean.to_ascii_lowercase()))
                };
                ensure(
                    !host_clean.is_empty()
                        && host_clean.len() <= 253
                        && !host_clean.contains("://")
                        && !host_clean.contains('/')
                        && !host_clean.chars().any(char::is_whitespace)
                        && valid_host_or_ip,
                    "host_port host must be a bare hostname or IP without scheme, brackets, port suffix, path, or whitespace",
                )?;
                if let Some(p) = port {
                    ensure(*p > 0, "port must be 1..=65535")?;
                }
                if let Some(proto) = protocol {
                    ensure(valid_text(proto, 32), "protocol label is invalid")?;
                }
            }
            Self::Cidr { cidr, notes } => {
                let trimmed = cidr.trim();
                if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
                    let ip: IpAddr = strip_ip_brackets(addr_str).parse().map_err(|_| {
                        crate::Error::Denied(format!("invalid CIDR IP '{addr_str}'"))
                    })?;
                    let prefix: u8 = prefix_str.parse().map_err(|_| {
                        crate::Error::Denied(format!("invalid CIDR prefix '{prefix_str}'"))
                    })?;
                    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
                    ensure(prefix <= max_prefix, "CIDR prefix out of range")?;
                } else {
                    let _: IpAddr = strip_ip_brackets(trimmed).parse().map_err(|_| {
                        crate::Error::Denied(format!(
                            "invalid CIDR or IP '{cidr}': expected IP, start-end range, or IP/prefix"
                        ))
                    })?;
                }
                if let Some(n) = notes {
                    ensure(n.len() <= MAX_SUMMARY_BYTES, "target notes exceed limit")?;
                }
            }
            Self::RepoPath { id, path, commit } => {
                ensure(valid_id(id), "repo target id is invalid")?;
                ensure(valid_text(path, 1024), "repo target path is invalid")?;
                if let Some(c) = commit {
                    ensure(valid_text(c, 128), "repo commit reference is invalid")?;
                }
            }
            Self::BinaryFile {
                id,
                path,
                sha256,
                format,
            } => {
                ensure(valid_id(id), "binary target id is invalid")?;
                ensure(valid_text(path, 1024), "binary target path is invalid")?;
                if let Some(digest) = sha256 {
                    ensure(valid_hash(digest), "binary sha256 must be 64 hex chars")?;
                }
                if let Some(fmt) = format {
                    ensure(valid_text(fmt, 64), "binary format label is invalid")?;
                }
            }
            Self::ContainerLab {
                id,
                image,
                network,
                notes,
            } => {
                ensure(valid_id(id), "container lab id is invalid")?;
                ensure(valid_text(image, 256), "container lab image is invalid")?;
                if let Some(net) = network {
                    ensure(valid_text(net, 128), "container lab network is invalid")?;
                }
                if let Some(n) = notes {
                    ensure(n.len() <= MAX_SUMMARY_BYTES, "target notes exceed limit")?;
                }
            }
        }
        Ok(())
    }

    /// Check whether a network `(host, port)` falls within this target.
    pub fn matches_network(&self, host: &str, port: Option<u16>) -> bool {
        let host_lc = host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        match self {
            Self::Organization { name, .. } => {
                let norm = name.trim().to_ascii_lowercase();
                if let Some(suffix) = norm.strip_prefix("*.")
                    && is_valid_domain_label_sequence(suffix)
                    && suffix.contains('.')
                {
                    host_matches_domain_rule(&host_lc, &norm)
                } else {
                    false
                }
            }
            Self::DomainWildcard {
                pattern,
                exclude_hosts,
                ..
            } => {
                if exclude_hosts
                    .iter()
                    .any(|ex| host_matches_domain_rule(&host_lc, ex))
                {
                    return false;
                }
                host_matches_domain_rule(&host_lc, pattern)
            }
            Self::WebOrigin { origin, .. } => {
                let Ok(parsed) = Url::parse(origin) else {
                    return false;
                };
                let Some(origin_host) = parsed.host_str() else {
                    return false;
                };
                let origin_lc = origin_host.trim_matches(['[', ']']).to_ascii_lowercase();
                if origin_lc != host_lc {
                    return false;
                }
                let explicit_port = parsed.port();
                match (explicit_port, parsed.port_or_known_default(), port) {
                    (Some(ep), _, Some(p)) => ep == p,
                    (None, Some(80 | 443), Some(p)) => matches!(p, 80 | 443),
                    (_, Some(op), Some(p)) => op == p,
                    _ => true,
                }
            }
            Self::HostPort {
                host: target_host,
                port: target_port,
                ..
            } => {
                let target_lc = target_host
                    .trim()
                    .trim_matches(['[', ']'])
                    .to_ascii_lowercase();
                if target_lc != host_lc {
                    return false;
                }
                match (target_port, port) {
                    (Some(tp), Some(p)) => *tp == p,
                    (Some(_), None) => false,
                    (None, _) => true,
                }
            }
            Self::Cidr { cidr, .. } => {
                let Ok(candidate) = host_lc.parse::<IpAddr>() else {
                    return false;
                };
                ip_in_cidr(candidate, cidr)
            }
            Self::RepoPath { .. } | Self::BinaryFile { .. } | Self::ContainerLab { .. } => false,
        }
    }
}

fn is_valid_domain_label_sequence(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

pub fn host_matches_domain_rule(host_lc: &str, rule: &str) -> bool {
    let norm = rule.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if let Some(base) = norm.strip_prefix("*.") {
        host_lc == base || host_lc.ends_with(&format!(".{base}"))
    } else {
        host_lc == norm
    }
}

/// Attribution confidence of an OSINT-discovered asset.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetConfidence {
    High,
    Medium,
    Low,
}

/// Lifecycle status of an OSINT-discovered candidate asset.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetPromotionStatus {
    Pending,
    Promoted,
    Rejected,
}

/// Candidate asset discovered via OSINT (crt.sh, DNS/DoH, RDAP, ICP, FOFA/MCP, etc.).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DiscoveredAsset {
    pub id: String,
    pub source_target_key: String,
    pub target: TargetSpec,
    pub confidence: AssetConfidence,
    pub attribution_evidence: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub artifact_hashes: BTreeSet<String>,
    pub status: AssetPromotionStatus,
    pub discovered_by: String,
    pub discovered_at_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
}

impl DiscoveredAsset {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "discovered asset id is invalid")?;
        ensure(
            valid_text(&self.source_target_key, 256),
            "source_target_key is required",
        )?;
        self.target.validate()?;
        ensure(
            valid_text(&self.attribution_evidence, MAX_TEXT_BYTES),
            "attribution_evidence is required",
        )?;
        ensure(
            valid_text(&self.source, 128),
            "discovery source is required",
        )?;
        ensure(
            self.artifact_hashes.len() <= MAX_ARTIFACT_REFS,
            "discovered asset artifact_hashes exceeds limit",
        )?;
        for h in &self.artifact_hashes {
            ensure(
                valid_hash(h),
                "discovered asset artifact hash must be 64 hex chars",
            )?;
        }
        Ok(())
    }
}

fn strip_ip_brackets(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(t)
}

/// Decompose an inclusive IPv4 address interval `[start..=end]` into the exact minimal
/// aligned CIDR cover (`#97`).
pub fn ipv4_range_to_minimal_cidrs(start: u32, end: u32) -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    if start > end {
        return out;
    }
    let mut cur = u64::from(start);
    let end_u64 = u64::from(end);
    while cur <= end_u64 {
        let align_bits = if cur == 0 {
            32
        } else {
            (cur as u32).trailing_zeros().min(32)
        };
        let rem_count = end_u64 - cur + 1;
        let span_bits = (63 - rem_count.leading_zeros()).min(32);
        let host_bits = align_bits.min(span_bits) as u8;
        let prefix = 32 - host_bits;
        out.push((Ipv4Addr::from(cur as u32), prefix));
        cur += 1u64 << host_bits;
    }
    out
}

/// Decompose an inclusive IPv6 address interval `[start..=end]` into the exact minimal
/// aligned CIDR cover (`#97`).
pub fn ipv6_range_to_minimal_cidrs(start: u128, end: u128) -> Vec<(Ipv6Addr, u8)> {
    let mut out = Vec::new();
    if start > end {
        return out;
    }
    if start == 0 && end == u128::MAX {
        out.push((Ipv6Addr::UNSPECIFIED, 0));
        return out;
    }
    let mut cur = start;
    loop {
        let align_bits = if cur == 0 {
            128
        } else {
            cur.trailing_zeros().min(128)
        };
        let diff = end - cur;
        let span_bits = if diff == u128::MAX {
            128
        } else {
            let rem_count = diff + 1;
            127 - rem_count.leading_zeros()
        };
        let host_bits = align_bits.min(span_bits) as u8;
        let prefix = 128 - host_bits;
        out.push((Ipv6Addr::from(cur), prefix));
        let step_minus_one = if host_bits == 0 {
            0u128
        } else {
            (1u128 << host_bits) - 1
        };
        if end - cur <= step_minus_one {
            break;
        }
        cur += step_minus_one + 1;
    }
    out
}

fn merge_u32_intervals(mut intervals: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged = Vec::with_capacity(intervals.len());
    let (mut cur_s, mut cur_e) = intervals[0];
    for &(s, e) in &intervals[1..] {
        if cur_e == u32::MAX || s <= cur_e + 1 {
            cur_e = cur_e.max(e);
        } else {
            merged.push((cur_s, cur_e));
            cur_s = s;
            cur_e = e;
        }
    }
    merged.push((cur_s, cur_e));
    merged
}

fn merge_u128_intervals(mut intervals: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged = Vec::with_capacity(intervals.len());
    let (mut cur_s, mut cur_e) = intervals[0];
    for &(s, e) in &intervals[1..] {
        if cur_e == u128::MAX || s <= cur_e + 1 {
            cur_e = cur_e.max(e);
        } else {
            merged.push((cur_s, cur_e));
            cur_s = s;
            cur_e = e;
        }
    }
    merged.push((cur_s, cur_e));
    merged
}

fn tokenize_cidr_or_range_list(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for line in raw.lines() {
        let mut clean_line = line.trim();
        for bullet in ["• ", "* ", "- "] {
            if let Some(rest) = clean_line.strip_prefix(bullet) {
                clean_line = rest.trim_start();
                break;
            }
        }
        if clean_line.is_empty() {
            continue;
        }
        // Collapse inline spaces around `-` / `~` / `–` / `—` range operators so
        // `"192.168.1.10 ~ 192.168.1.20"` stays one range token before splitting delimiters.
        let chars: Vec<char> = clean_line.chars().collect();
        let mut collapsed = String::with_capacity(clean_line.len());
        let mut i = 0usize;
        while i < chars.len() {
            let c = chars[i];
            if c == ' ' || c == '\t' {
                let mut j = i;
                while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
                    j += 1;
                }
                if j < chars.len() && matches!(chars[j], '-' | '~' | '–' | '—') {
                    let sep = chars[j];
                    let mut k = j + 1;
                    while k < chars.len() && (chars[k] == ' ' || chars[k] == '\t') {
                        k += 1;
                    }
                    if !collapsed.is_empty()
                        && !collapsed.ends_with([',', ';', '，', '；', ' '])
                        && k < chars.len()
                    {
                        collapsed.push(sep);
                        i = k;
                        continue;
                    }
                }
                collapsed.push(' ');
                i = j;
                continue;
            }
            if matches!(c, '-' | '~' | '–' | '—') {
                collapsed.push(if c == '~' { '~' } else { '-' });
                let mut k = i + 1;
                while k < chars.len() && (chars[k] == ' ' || chars[k] == '\t') {
                    k += 1;
                }
                i = k;
                continue;
            }
            collapsed.push(c);
            i += 1;
        }
        for part in
            collapsed.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '，' | '；'))
        {
            let p = part.trim();
            if !p.is_empty() {
                tokens.push(p.to_string());
            }
        }
    }
    tokens
}

/// Parse bare IPs (`192.168.1.10`, `2001:db8::1`), explicit `start-end` / `start~end` ranges
/// (`192.168.1.10-192.168.1.20`, `192.168.1.10-20`, `2001:db8::1-2001:db8::5`), standard CIDRs
/// (`10.0.0.0/24`), or multi-line / comma-separated mixed lists into the minimal canonical CIDR
/// list (`#97`).
pub fn expand_cidr_or_ip_range_spec(raw: &str) -> Result<Vec<String>> {
    let tokens = tokenize_cidr_or_range_list(raw);
    ensure(
        !tokens.is_empty(),
        "CIDR / IP range specification cannot be empty",
    )?;
    let mut v4_intervals: Vec<(u32, u32)> = Vec::new();
    let mut v6_intervals: Vec<(u128, u128)> = Vec::new();

    for tok in tokens {
        if let Some((addr_s, pref_s)) = tok.split_once('/') {
            let ip: IpAddr = strip_ip_brackets(addr_s)
                .parse()
                .map_err(|_| crate::Error::Denied(format!("invalid CIDR IP '{addr_s}'")))?;
            let prefix: u8 = pref_s
                .parse()
                .map_err(|_| crate::Error::Denied(format!("invalid CIDR prefix '{pref_s}'")))?;
            match ip {
                IpAddr::V4(v4) => {
                    ensure(prefix <= 32, "CIDR prefix out of range")?;
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    let start = u32::from(v4) & mask;
                    let end = start | !mask;
                    v4_intervals.push((start, end));
                }
                IpAddr::V6(v6) => {
                    ensure(prefix <= 128, "CIDR prefix out of range")?;
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    let start = u128::from(v6) & mask;
                    let end = start | !mask;
                    v6_intervals.push((start, end));
                }
            }
        } else if let Some((lhs_raw, rhs_raw)) = tok.split_once('~').or_else(|| tok.split_once('-'))
        {
            let lhs = strip_ip_brackets(lhs_raw);
            let rhs = strip_ip_brackets(rhs_raw);
            let start_ip: IpAddr = lhs.parse().map_err(|_| {
                crate::Error::Denied(format!("invalid range start IP '{lhs}' in '{tok}'"))
            })?;
            match start_ip {
                IpAddr::V4(v4_start) => {
                    let v4_end: Ipv4Addr = if let Ok(full) = rhs.parse::<Ipv4Addr>() {
                        full
                    } else if let Ok(last_octet) = rhs.parse::<u8>() {
                        let [a, b, c, _] = v4_start.octets();
                        Ipv4Addr::new(a, b, c, last_octet)
                    } else {
                        return Err(crate::Error::Denied(format!(
                            "invalid IPv4 range end '{rhs}' in '{tok}'"
                        )));
                    };
                    let s = u32::from(v4_start);
                    let e = u32::from(v4_end);
                    ensure(
                        s <= e,
                        format!("IP range start '{v4_start}' must be <= end '{v4_end}'"),
                    )?;
                    v4_intervals.push((s, e));
                }
                IpAddr::V6(v6_start) => {
                    let v6_end: Ipv6Addr = rhs.parse().map_err(|_| {
                        crate::Error::Denied(format!("invalid IPv6 range end '{rhs}' in '{tok}'"))
                    })?;
                    let s = u128::from(v6_start);
                    let e = u128::from(v6_end);
                    ensure(
                        s <= e,
                        format!("IPv6 range start '{v6_start}' must be <= end '{v6_end}'"),
                    )?;
                    v6_intervals.push((s, e));
                }
            }
        } else {
            let ip: IpAddr = strip_ip_brackets(&tok).parse().map_err(|_| {
                crate::Error::Denied(format!("invalid CIDR, bare IP, or IP range token '{tok}'"))
            })?;
            match ip {
                IpAddr::V4(v4) => {
                    let v = u32::from(v4);
                    v4_intervals.push((v, v));
                }
                IpAddr::V6(v6) => {
                    let v = u128::from(v6);
                    v6_intervals.push((v, v));
                }
            }
        }
    }

    let mut out = Vec::new();
    for (s, e) in merge_u32_intervals(v4_intervals) {
        for (addr, prefix) in ipv4_range_to_minimal_cidrs(s, e) {
            out.push(format!("{addr}/{prefix}"));
        }
    }
    for (s, e) in merge_u128_intervals(v6_intervals) {
        for (addr, prefix) in ipv6_range_to_minimal_cidrs(s, e) {
            out.push(format!("{addr}/{prefix}"));
        }
    }
    Ok(out)
}

/// Normalize user-supplied `TargetSpec` entries and expand/coalesce bare IPs, `start-end` IP
/// ranges, and mixed multiline/comma-separated CIDR lists into minimal canonical `TargetSpec::Cidr`
/// entries (`#97`).
pub fn expand_target_specs(specs: Vec<TargetSpec>) -> Result<Vec<TargetSpec>> {
    let mut expanded_raw: Vec<TargetSpec> = Vec::with_capacity(specs.len());
    for spec in specs {
        match spec {
            TargetSpec::Cidr { cidr, notes } => {
                let cidrs = expand_cidr_or_ip_range_spec(&cidr)?;
                for c in cidrs {
                    expanded_raw.push(TargetSpec::Cidr {
                        cidr: c,
                        notes: notes.clone(),
                    });
                }
            }
            TargetSpec::Organization {
                id,
                name,
                aliases,
                icp_or_asn,
                notes,
            } => {
                if aliases.is_empty()
                    && icp_or_asn.is_none()
                    && let Ok(cidrs) = expand_cidr_or_ip_range_spec(&name)
                {
                    for c in cidrs {
                        expanded_raw.push(TargetSpec::Cidr {
                            cidr: c,
                            notes: notes.clone(),
                        });
                    }
                } else {
                    expanded_raw.push(
                        TargetSpec::Organization {
                            id,
                            name,
                            aliases,
                            icp_or_asn,
                            notes,
                        }
                        .normalize_user_input(),
                    );
                }
            }
            other => expanded_raw.push(other.normalize_user_input()),
        }
    }

    // Coalesce sibling `TargetSpec::Cidr` entries that share identical `notes` (`None` with `None`, etc.)
    // so e.g. `[Cidr("192.168.1.10"), Cidr("192.168.1.11"), Cidr("192.168.1.12-20")]` collapses into
    // the exact minimal CIDR set while preserving non-CIDR target ordering.
    let mut cidr_groups: BTreeMap<Option<String>, Vec<String>> = BTreeMap::new();
    let mut group_order: Vec<Option<String>> = Vec::new();
    let mut slots: Vec<Option<TargetSpec>> = Vec::with_capacity(expanded_raw.len());

    for item in expanded_raw {
        match item {
            TargetSpec::Cidr { cidr, notes } => {
                if !cidr_groups.contains_key(&notes) {
                    group_order.push(notes.clone());
                    slots.push(None); // placeholder where this notes-group's coalesced CIDRs will be emitted
                }
                cidr_groups.entry(notes).or_default().push(cidr);
            }
            non_cidr => slots.push(Some(non_cidr)),
        }
    }

    let mut group_iter = group_order.into_iter();
    let mut out = Vec::with_capacity(slots.len());
    for slot in slots {
        match slot {
            Some(non_cidr) => out.push(non_cidr),
            None => {
                if let Some(notes_key) = group_iter.next()
                    && let Some(raw_list) = cidr_groups.remove(&notes_key)
                {
                    let merged_cidrs = expand_cidr_or_ip_range_spec(&raw_list.join(","))?;
                    for c in merged_cidrs {
                        out.push(TargetSpec::Cidr {
                            cidr: c,
                            notes: notes_key.clone(),
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let trimmed = cidr.trim();
    let Some((net_str, prefix_str)) = trimmed.split_once('/') else {
        return strip_ip_brackets(trimmed)
            .parse::<IpAddr>()
            .is_ok_and(|net_ip| net_ip == ip);
    };
    let (Ok(net_ip), Ok(prefix)) = (
        strip_ip_brackets(net_str).parse::<IpAddr>(),
        prefix_str.parse::<u32>(),
    ) else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Execution sandbox backend selected for a Case.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
#[derive(Default)]
pub enum SandboxMode {
    /// Default zero-setup isolated local workspace jail under `cases/<id>/workspace/`.
    #[default]
    LocalWorkspace,
    /// Optional Docker container sandbox with configurable image and network mode.
    Docker {
        image: String,
        #[serde(default)]
        network_enabled: bool,
    },
}

/// Risk gate classification for runtime actions.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Allowed automatically (still captured into immutable artifacts).
    Auto,
    /// Pauses execution and pushes a live `ApprovalRequest` to the operator.
    Approve,
    /// Hard-blocked at the runtime boundary.
    Deny,
}

/// Broad risk category evaluated by the Runtime Broker before executing an action.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskActionClass {
    /// Local sandbox analysis: code reading, decompiling, debugging, offline scripts, local lab.
    LocalAnalysis,
    /// Passive OSINT intelligence query to approved third-party lookup sources (crt.sh, DoH, RDAP, TI).
    OsintQuery,
    /// Read-only in-scope network probing (GET/HEAD, passive enumeration).
    NetworkRead,
    /// Mutating in-scope network requests (POST/PUT/PATCH/DELETE, state changes, uploads).
    NetworkWrite,
    /// Active exploit payload delivery or high-rate fuzzing against live targets.
    ExploitDelivery,
    /// Using operator-supplied credentials or authenticated sessions.
    CredentialUse,
    /// Any network egress to a host/IP outside declared Case targets.
    OutOfScopeEgress,
    /// Potentially destructive or irreversible operations.
    DestructiveOp,
}

/// Operator-issued hard deny rule (Risk Gate #1, evaluated before any risk tier).
///
/// Binding on **every** actor — `Worker`, `Verifier` replays, and the operator's own
/// repeater alike — so "stop touching `/sso/sendSms`" is enforced where the packets
/// leave, not only where intents are planned. Lifted rules stay in the policy with
/// `active = false` so re-scanning the chat that created them never resurrects them.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DenyRule {
    pub id: String,
    /// Human-readable label shown in the console (usually the banned path).
    pub label: String,
    /// Exact host (lowercase). `None` = every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Absolute path. `/a/b` matches `/a/b` and `/a/b/...`; `/a/b*` matches any path
    /// starting with `/a/b`; `/*` bans a whole host.
    pub path_pattern: String,
    pub reason: String,
    /// `"chat"` (derived from an operator message) or `"api"` (explicit console/API ban).
    #[serde(default)]
    pub source: String,
    /// Creation time of the ban that put this rule in force (see `add_deny_rule_from_chat`).
    pub created_at_ms: u64,
    /// `false` = lifted by the operator.
    #[serde(default = "default_deny_rule_active")]
    pub active: bool,
}

fn default_deny_rule_active() -> bool {
    true
}

pub(crate) fn normalize_rule_host(host: &str) -> String {
    let mut s = host.trim();
    if let Some(after) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = after.split('/').next().unwrap_or(after);
    }
    if let Some(rest) = s.strip_prefix('[')
        && let Some((ipv6, _)) = rest.split_once(']')
    {
        return ipv6.trim_end_matches('.').to_ascii_lowercase();
    }
    if let Some((h, port_s)) = s.rsplit_once(':')
        && !h.contains(':')
        && port_s.parse::<u16>().is_ok()
    {
        s = h;
    }
    let cleaned = s.trim_matches(['[', ']']).trim_end_matches('.');
    if let Ok(parsed_host) = url::Host::parse(cleaned) {
        match parsed_host {
            url::Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
            url::Host::Ipv4(ip) => ip.to_string(),
            url::Host::Ipv6(ip) => ip.to_string(),
        }
    } else {
        cleaned.to_ascii_lowercase()
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0 {
            i += 1;
            continue;
        }
        // IIS-style `%uXXXX` / `%UXXXX` Unicode escapes (`#69.5`).
        if bytes[i] == b'%'
            && i + 5 < bytes.len()
            && matches!(bytes[i + 1], b'u' | b'U')
            && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                (bytes[i + 2] as char).to_digit(16),
                (bytes[i + 3] as char).to_digit(16),
                (bytes[i + 4] as char).to_digit(16),
                (bytes[i + 5] as char).to_digit(16),
            )
        {
            let code = (d0 << 12) | (d1 << 8) | (d2 << 4) | d3;
            if code != 0
                && let Some(ch) = char::from_u32(code)
            {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            i += 6;
            continue;
        }
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            let decoded = ((hi << 4) | lo) as u8;
            // Strip decoded NUL (`%00`) so `/sso/sendSms%00` cannot evade an exact `/sso/sendSms` ban (`#69.5`).
            if decoded != 0 {
                out.push(decoded);
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn canonicalize_single_path(raw: &str, resolve_dots: bool) -> String {
    let before_qf = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    let unified = before_qf.replace('\\', "/");
    let mut stack: Vec<String> = Vec::new();
    for seg in unified.split('/') {
        let bare = seg.split(';').next().unwrap_or(seg);
        if bare.is_empty() {
            continue;
        }
        if resolve_dots {
            if bare == "." {
                continue;
            }
            if bare == ".." {
                let _ = stack.pop();
                continue;
            }
        }
        stack.push(bare.to_ascii_lowercase());
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Produce normalized path forms across iterative percent-decoding layers (`%73`, `%2573`,
/// `%2f`), collapsed duplicate slashes (`//`), matrix parameters (`;jsessionid=`), and dot
/// segments (`./`, `../`) so no encoding variant can slip past a `DenyRule`.
pub fn canonical_path_variants(raw_path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |p: String| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let mut cur = raw_path.to_string();
    for _ in 0..=3 {
        push_unique(normalize_rule_path(&cur));
        push_unique(canonicalize_single_path(&cur, false));
        push_unique(canonicalize_single_path(&cur, true));
        let next = percent_decode_once(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }
    out
}

/// Lowercase, percent-decoded, leading `/`, no trailing `/` (a bare root stays `/`).
pub fn normalize_rule_path(path: &str) -> String {
    let trimmed = path.trim();
    let has_glob = trimmed.ends_with('*') && trimmed != "*";
    let raw_core = if has_glob {
        trimmed.trim_end_matches('*')
    } else {
        trimmed
    };
    let mut decoded_core = raw_core.replace('\0', "");
    for _ in 0..3 {
        let next = percent_decode_once(&decoded_core);
        if next == decoded_core {
            break;
        }
        decoded_core = next;
    }
    let canon = canonicalize_single_path(&decoded_core, true);
    if has_glob {
        if canon == "/" {
            "/*".to_string()
        } else {
            format!("{canon}*")
        }
    } else {
        canon
    }
}

/// True iff `pat` is a well-formed HTTP pattern grant (`<METHOD> http(s)://host[:port]/...`),
/// preventing arbitrary shell commands or freeform text from entering `approved_patterns` (`#41.2`).
pub fn is_valid_http_approval_pattern(pat: &str) -> bool {
    let s = pat.trim();
    if s.is_empty() || s.len() > 256 || s != pat {
        return false;
    }
    let Some((method, url_part)) = s.split_once(' ') else {
        return false;
    };
    if method.is_empty()
        || method.len() > 16
        || !method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
    {
        return false;
    }
    let bare = url_part.trim_end_matches('*');
    if bare.chars().any(char::is_whitespace)
        || !(bare.starts_with("http://") || bare.starts_with("https://"))
    {
        return false;
    }
    Url::parse(bare)
        .ok()
        .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

/// Segment-aware matching: an exact rule never bleeds into a longer sibling
/// (`/sso/sendSms` does not match `/sso/sendSmsV2`).
pub(crate) fn path_pattern_matches(rule: &str, path: &str) -> bool {
    if rule.is_empty() {
        return false;
    }
    if let Some(prefix) = rule.strip_suffix('*') {
        return !prefix.is_empty() && path.starts_with(prefix);
    }
    path == rule || path.starts_with(&format!("{rule}/"))
}

impl DenyRule {
    /// `host` and `path` must already be normalized. The rule's own pattern is normalized
    /// here as well: policies also arrive through `PATCH /policy` and hand-typed rules must
    /// not silently fail to match because of letter case or a trailing slash.
    pub(crate) fn matches_normalized(&self, host: &str, path: &str) -> bool {
        if let Some(rule_host) = &self.host {
            let rh = normalize_rule_host(rule_host);
            if !host_matches_domain_rule(host, &rh) && rh != host {
                return false;
            }
        }
        path_pattern_matches(&normalize_rule_path(&self.path_pattern), path)
    }
}

/// Lowercase the host and normalize the path of a rule before it is stored.
pub fn normalize_deny_rule(mut rule: DenyRule) -> DenyRule {
    rule.path_pattern = normalize_rule_path(&rule.path_pattern);
    rule.host = rule
        .host
        .map(|h| normalize_rule_host(&h))
        .filter(|h| !h.is_empty());
    rule
}

/// Operational posture governing GraphReactor topology (`#107`).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MissionMode {
    /// Full autonomous hunt: E0 recon seed + Lead supervisor + Strategist + Worker pool + E8 full-surface sweep & Critic.
    #[default]
    Autonomous,
    /// Operator/Lead-directed strike: no blind E0 site-wide explore seed and no E5 autonomous expansion;
    /// Lead supervisor + Worker pool + E8 targeted verdict/Critic audit on assigned intents only.
    Directed,
    /// Single-operator interactive copilot: Lead full-tool direct execution, no Worker pool, no Strategist, no E0 seed.
    Solo,
}

impl MissionMode {
    pub fn enables_swarm(self) -> bool {
        matches!(self, Self::Autonomous | Self::Directed)
    }
    pub fn enables_strategist(self) -> bool {
        matches!(self, Self::Autonomous)
    }
    pub fn enables_auto_tier0_seed(self) -> bool {
        matches!(self, Self::Autonomous)
    }
    pub fn enables_e8_gate(self) -> bool {
        matches!(self, Self::Autonomous | Self::Directed)
    }
}

/// Case-level security boundary enforced by `holmes-runtime` (Risk Gate #1).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BoundaryPolicy {
    #[serde(default)]
    pub sandbox: SandboxMode,
    #[serde(default = "default_risk_rules")]
    pub risk_rules: BTreeMap<RiskActionClass, RiskTier>,
    /// Pattern strings pre-approved by the operator (e.g. `POST https://api.test/v1/*`).
    #[serde(default)]
    pub approved_patterns: BTreeSet<String>,
    /// Minimum delay in ms between live network requests to the same host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_ms: Option<u64>,
    /// Maximum parallel worker agents for this Case (`1..=32`).
    #[serde(default = "default_max_workers")]
    pub max_concurrent_workers: u32,
    /// Optional total execution budget (`None` = unbounded research).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_executions: Option<u64>,
    /// Automatically promote High-confidence OSINT-discovered network assets into active scope.
    #[serde(default = "default_auto_promote_assets")]
    pub auto_promote_high_confidence_assets: bool,
    /// Passive OSINT intelligence host allowlist (exact hosts or `*.domain` patterns).
    #[serde(default = "default_osint_allowed_hosts")]
    pub osint_allowed_hosts: Vec<String>,
    /// Optional upstream HTTP/HTTPS/SOCKS5 proxy (e.g. `http://127.0.0.1:8080` for Burp Suite / corp VPN)
    /// applied uniformly across native `http_request`, `Verifier`, `EgressProxy`, and sandbox subprocesses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<String>,
    /// Structured upstream proxy configuration supporting account authentication (`Basic` / RFC 1929 /
    /// custom `Proxy-Authorization` header), special-character passwords, `NO_PROXY` bypass hosts/CIDRs,
    /// MITM TLS certificate trust, and remote proxy DNS resolution.
    /// `None` inherits the system global proxy (when enabled); `Some(cfg)` with `enabled == false`
    /// forces direct egress for this Case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy_config: Option<UpstreamProxyConfig>,
    /// Operator-issued hard deny rules. Missing on ledgers written before this field
    /// existed (`serde(default)`), so historical `events.jsonl` replays unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_rules: Vec<DenyRule>,
    /// External vulnerability-intelligence retrieval (`#90`): `web_search` / `web_fetch` plus
    /// the guards that keep third-party content from becoming evidence or instructions.
    /// Off unless the Operator opts in; missing on ledgers written before it existed.
    #[serde(default)]
    pub web_intel: WebIntelPolicy,
    /// Operator risk-acceptance override: when `true`, automatically passes every Risk Gate #1
    /// tier (including `ExploitDelivery`, `DestructiveOp`, `NetworkWrite`, `CredentialUse`,
    /// Verifier non-idempotent replays, and `#90` post-intel fallbacks), while STILL strictly
    /// enforcing authorized target Scope (`OutOfScopeEgress` = `Deny`) and explicit `deny_rules`.
    #[serde(default)]
    pub ignore_risk_approvals: bool,
    /// Operational posture governing `GraphReactor` topology (`#107`).
    #[serde(default)]
    pub mission_mode: MissionMode,
    /// Whether to start the Case egress sandbox proxy when launching a mission (`#107`).
    #[serde(default = "default_enable_sandbox_proxy")]
    pub enable_sandbox_proxy: bool,
    /// Sticky LLM provider selection persisted per Case (`#107`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_provider_id: Option<String>,
}

fn default_enable_sandbox_proxy() -> bool {
    true
}

fn default_max_workers() -> u32 {
    4
}

fn default_auto_promote_assets() -> bool {
    false
}

fn default_proxy_scheme() -> String {
    "http".into()
}

fn default_proxy_port() -> u16 {
    8080
}

fn default_proxy_tls_insecure() -> bool {
    true
}

fn percent_decode_utf8_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Mask any embedded `user:pass@` credentials in a proxy URL string for safe display in logs,
/// LLM system prompts, artifacts, and UI summaries.
pub fn mask_proxy_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(cfg) = UpstreamProxyConfig::parse_smart(trimmed) {
        if !cfg.has_credentials() && !trimmed.contains('@') {
            return trimmed.to_string();
        }
        if let Some(masked) = cfg.to_masked_display_url() {
            return masked;
        }
    }
    if let Some((scheme, rest)) = trimmed.split_once("://")
        && let Some((userinfo, hostpart)) = rest.rsplit_once('@')
    {
        let user = userinfo.split(':').next().unwrap_or("");
        if user.is_empty() {
            return format!("{scheme}://***@{hostpart}");
        }
        return format!("{scheme}://{user}:***@{hostpart}");
    }
    trimmed.to_string()
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProxyAuthMode {
    #[default]
    None,
    /// Username + Password (`Proxy-Authorization: Basic` for HTTP/HTTPS; RFC 1929 for SOCKS5/SOCKS5h).
    Basic,
    /// Custom `Proxy-Authorization` header value (e.g. `Bearer <jwt>` or corporate gateway token) on HTTP/HTTPS proxies.
    CustomHeader,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct UpstreamProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_proxy_scheme")]
    pub scheme: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub auth_mode: UpstreamProxyAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_hosts: Vec<String>,
    #[serde(default = "default_proxy_tls_insecure")]
    pub tls_insecure: bool,
    #[serde(default)]
    pub trust_proxy_dns: bool,
}

impl Default for UpstreamProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scheme: default_proxy_scheme(),
            host: String::new(),
            port: default_proxy_port(),
            auth_mode: UpstreamProxyAuthMode::None,
            username: None,
            password: None,
            custom_auth_header: None,
            bypass_hosts: Vec::new(),
            tls_insecure: true,
            trust_proxy_dns: false,
        }
    }
}

impl UpstreamProxyConfig {
    pub fn normalized_scheme(&self) -> String {
        self.scheme.trim().to_ascii_lowercase()
    }

    pub fn clean_host(&self) -> String {
        self.host.trim().trim_matches(['[', ']']).to_string()
    }

    pub fn bracketed_host(&self) -> String {
        let h = self.clean_host();
        if h.contains(':') { format!("[{h}]") } else { h }
    }

    pub fn has_credentials(&self) -> bool {
        match self.auth_mode {
            UpstreamProxyAuthMode::None => false,
            UpstreamProxyAuthMode::Basic => {
                self.username
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty())
                    || self.password.as_deref().is_some_and(|p| !p.is_empty())
            }
            UpstreamProxyAuthMode::CustomHeader => self
                .custom_auth_header
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty()),
        }
    }

    /// Parse standard proxy URLs (`scheme://[user:pass@]host[:port]`), passwords containing unescaped
    /// `@` or `:` (`http://user:p@ss:123@proxy:8080`), bare `host:port`, or residential `host:port:user:pass`.
    pub fn parse_smart(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        ensure(!trimmed.is_empty(), "upstream proxy URL cannot be empty")?;

        // Shorthand residential format `host:port:user:pass` (no `://`, not IPv6; password may contain `@` or `:`).
        if !trimmed.contains("://") && !trimmed.starts_with('[') {
            let parts: Vec<&str> = trimmed.splitn(4, ':').collect();
            let h0 = parts.first().copied().unwrap_or("").trim();
            if parts.len() == 4
                && !h0.is_empty()
                && !h0.contains('@')
                && (h0.contains('.') || h0.eq_ignore_ascii_case("localhost"))
                && let Ok(port) = parts[1].trim().parse::<u16>()
                && port > 0
            {
                let u = parts[2].trim().to_string();
                let p = parts[3].to_string();
                let auth_mode = if !u.is_empty() || !p.is_empty() {
                    UpstreamProxyAuthMode::Basic
                } else {
                    UpstreamProxyAuthMode::None
                };
                let cfg = Self {
                    enabled: true,
                    scheme: "http".into(),
                    host: parts[0].trim().to_string(),
                    port,
                    auth_mode,
                    username: (!u.is_empty()).then_some(u),
                    password: (!p.is_empty()).then_some(p),
                    ..Self::default()
                };
                cfg.validate()?;
                return Ok(cfg);
            }
        }

        let (scheme_raw, after_scheme) = match trimmed.split_once("://") {
            Some((sch, rest)) => (sch.trim().to_ascii_lowercase(), rest),
            None => ("http".to_string(), trimmed),
        };
        ensure(
            matches!(scheme_raw.as_str(), "http" | "https" | "socks5" | "socks5h"),
            "upstream_proxy must use http, https, socks5, or socks5h scheme",
        )?;
        let authority = after_scheme.split('/').next().unwrap_or("").trim();
        ensure(!authority.is_empty(), "upstream_proxy missing host")?;

        let (userinfo_opt, hostport) = match authority.rsplit_once('@') {
            Some((ui, hp)) => (Some(ui), hp.trim()),
            None => (None, authority),
        };

        let default_port = match scheme_raw.as_str() {
            "https" => 443,
            "socks5" | "socks5h" => 1080,
            _ => 8080,
        };

        let (host_str, port) = if let Some(rest_v6) = hostport.strip_prefix('[') {
            let Some((v6, after_v6)) = rest_v6.split_once(']') else {
                return Err(crate::Error::Denied(format!(
                    "invalid IPv6 host in upstream_proxy '{raw}'"
                )));
            };
            let p = if after_v6.is_empty() {
                default_port
            } else if let Some(ps) = after_v6.strip_prefix(':') {
                ps.parse::<u16>().map_err(|_| {
                    crate::Error::Denied(format!("invalid port in upstream_proxy '{raw}'"))
                })?
            } else {
                return Err(crate::Error::Denied(format!(
                    "invalid host:port in upstream_proxy '{raw}'"
                )));
            };
            (v6.trim().to_string(), p)
        } else if let Some((h, ps)) = hostport.rsplit_once(':') {
            if h.contains(':') {
                // Unbracketed IPv6 without port
                (hostport.to_string(), default_port)
            } else {
                let p = ps.parse::<u16>().map_err(|_| {
                    crate::Error::Denied(format!("invalid port in upstream_proxy '{raw}'"))
                })?;
                (h.trim().to_string(), p)
            }
        } else {
            (hostport.to_string(), default_port)
        };

        let (auth_mode, username, password) = if let Some(ui) = userinfo_opt {
            let (u_raw, p_raw) = match ui.split_once(':') {
                Some((u, p)) => (u, Some(p)),
                None => (ui, None),
            };
            let u_dec = percent_decode_utf8_lossy(u_raw);
            let p_dec = p_raw.map(percent_decode_utf8_lossy);
            if u_dec.is_empty() && p_dec.as_deref().unwrap_or("").is_empty() {
                (UpstreamProxyAuthMode::None, None, None)
            } else {
                (UpstreamProxyAuthMode::Basic, Some(u_dec), p_dec)
            }
        } else {
            (UpstreamProxyAuthMode::None, None, None)
        };

        let trust_dns = scheme_raw == "socks5h";
        let cfg = Self {
            enabled: true,
            scheme: scheme_raw,
            host: host_str,
            port,
            auth_mode,
            username,
            password,
            custom_auth_header: None,
            bypass_hosts: Vec::new(),
            tls_insecure: true,
            trust_proxy_dns: trust_dns,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let sch = self.normalized_scheme();
        ensure(
            matches!(sch.as_str(), "http" | "https" | "socks5" | "socks5h"),
            "upstream_proxy must use http, https, socks5, or socks5h scheme",
        )?;
        let h = self.clean_host();
        ensure(
            !h.is_empty()
                && h.len() <= 253
                && !h
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '?')),
            "upstream_proxy host is invalid",
        )?;
        ensure(self.port >= 1, "upstream_proxy port must be in 1..=65535")?;
        // Verify base URL parses cleanly via `url::Url`.
        let base = format!("{sch}://{}:{}", self.bracketed_host(), self.port);
        let parsed = Url::parse(&base)
            .map_err(|_| crate::Error::Denied(format!("invalid upstream_proxy host '{h}'")))?;
        ensure(parsed.host_str().is_some(), "upstream_proxy missing host")?;

        match self.auth_mode {
            UpstreamProxyAuthMode::None => {}
            UpstreamProxyAuthMode::Basic => {
                let u = self.username.as_deref().unwrap_or("");
                let p = self.password.as_deref().unwrap_or("");
                ensure(
                    !u.chars().any(char::is_control) && !p.chars().any(char::is_control),
                    "proxy username/password cannot contain control characters",
                )?;
                if matches!(sch.as_str(), "socks5" | "socks5h") {
                    ensure(
                        u.len() <= 255 && p.len() <= 255,
                        "SOCKS5 username and password must each be <= 255 bytes (RFC 1929)",
                    )?;
                }
            }
            UpstreamProxyAuthMode::CustomHeader => {
                ensure(
                    matches!(sch.as_str(), "http" | "https"),
                    "custom Proxy-Authorization header is only supported on http/https proxies",
                )?;
                let hdr = self.custom_auth_header.as_deref().unwrap_or("").trim();
                ensure(
                    !hdr.is_empty() && !hdr.contains('\r') && !hdr.contains('\n'),
                    "custom Proxy-Authorization header value cannot be empty or contain CR/LF",
                )?;
            }
        }
        ensure(
            self.bypass_hosts.len() <= 128,
            "proxy bypass_hosts exceeds 128 entries",
        )?;
        Ok(())
    }

    pub fn to_base_proxy_url_without_auth(&self) -> Option<String> {
        if !self.enabled || self.clean_host().is_empty() || self.port == 0 {
            return None;
        }
        Some(format!(
            "{}://{}:{}",
            self.normalized_scheme(),
            self.bracketed_host(),
            self.port
        ))
    }

    pub fn to_proxy_url(&self) -> Option<String> {
        let base = self.to_base_proxy_url_without_auth()?;
        let mut parsed = Url::parse(&base).ok()?;
        if self.auth_mode == UpstreamProxyAuthMode::Basic {
            let u = self.username.as_deref().unwrap_or("");
            let p = self.password.as_deref();
            if !u.is_empty() || p.is_some_and(|s| !s.is_empty()) {
                let _ = parsed.set_username(u);
                if let Some(pw) = p.filter(|s| !s.is_empty()) {
                    let _ = parsed.set_password(Some(pw));
                }
            }
        }
        Some(parsed.as_str().trim_end_matches('/').to_string())
    }

    pub fn to_masked_display_url(&self) -> Option<String> {
        let base = self.to_base_proxy_url_without_auth()?;
        let sch = self.normalized_scheme();
        let hp = format!("{}:{}", self.bracketed_host(), self.port);
        match self.auth_mode {
            UpstreamProxyAuthMode::None => Some(base),
            UpstreamProxyAuthMode::Basic => {
                let u = self.username.as_deref().unwrap_or("").trim();
                let has_p = self.password.as_deref().is_some_and(|s| !s.is_empty());
                if u.is_empty() && !has_p {
                    Some(base)
                } else if u.is_empty() {
                    Some(format!("{sch}://***@{hp}"))
                } else {
                    Some(format!("{sch}://{u}:***@{hp}"))
                }
            }
            UpstreamProxyAuthMode::CustomHeader => Some(format!("{sch}://[header-auth]@{hp}")),
        }
    }

    pub fn masked_for_api(&self) -> Self {
        let mut c = self.clone();
        if c.password.as_deref().is_some_and(|s| !s.is_empty()) {
            c.password = Some("***".into());
        }
        if c.custom_auth_header
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            c.custom_auth_header = Some("***".into());
        }
        c
    }

    pub fn restore_masked_secrets_from(&mut self, prev: &Self) {
        let is_mask = |s: &str| {
            let t = s.trim();
            t == "***" || t.contains("<redacted>")
        };
        if self.password.as_deref().is_some_and(is_mask) {
            self.password = prev.password.clone();
        }
        if self.custom_auth_header.as_deref().is_some_and(is_mask) {
            self.custom_auth_header = prev.custom_auth_header.clone();
        }
    }

    /// True if `target_host` should bypass this upstream proxy and connect directly.
    pub fn should_bypass_host(&self, target_host: &str) -> bool {
        let clean = target_host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        let allow_loopback_proxy = self
            .bypass_hosts
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case("<-loopback>"));
        if !allow_loopback_proxy && matches!(clean.as_str(), "127.0.0.1" | "localhost" | "::1") {
            return true;
        }
        let target_ip = clean.parse::<IpAddr>().ok();
        for raw_rule in &self.bypass_hosts {
            for tok in raw_rule.split([',', ';']) {
                let pat = tok.trim().to_ascii_lowercase();
                if pat.is_empty() || pat == "<-loopback>" {
                    continue;
                }
                if pat == "*" {
                    return true;
                }
                if let (Some(IpAddr::V4(ip4)), Some((net_s, mask_s))) =
                    (target_ip, pat.split_once('/'))
                    && let (Ok(net_ip), Ok(prefix)) = (
                        net_s.trim().parse::<Ipv4Addr>(),
                        mask_s.trim().parse::<u8>(),
                    )
                    && prefix <= 32
                {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    if (u32::from(ip4) & mask) == (u32::from(net_ip) & mask) {
                        return true;
                    }
                }
                let pat_no_port = pat.split(':').next().unwrap_or(&pat);
                if let Some(sfx) = pat_no_port
                    .strip_prefix("*.")
                    .or_else(|| pat_no_port.strip_prefix('.'))
                {
                    if clean == sfx || clean.ends_with(&format!(".{sfx}")) {
                        return true;
                    }
                } else if clean == pat_no_port {
                    return true;
                }
            }
        }
        false
    }
}

/// Built-in passive OSINT endpoints permitted under `RiskActionClass::OsintQuery`.
pub fn default_osint_allowed_hosts() -> Vec<String> {
    [
        "crt.sh",
        "dns.alidns.com",
        "doh.pub",
        "dns.google",
        "cloudflare-dns.com",
        "rdap.org",
        "rdap.iana.org",
        "rdap.arin.net",
        "rdap.apnic.net",
        "rdap.ripe.net",
        "api.hackertarget.com",
        "otx.alienvault.com",
        "urlscan.io",
        "web.archive.org",
        "api.github.com",
        "*.oast.fun",
        "*.oast.me",
        "*.oast.pro",
        "*.oast.live",
        "*.oast.site",
        "*.interact.sh",
        "webhook.site",
        "api.ceye.io",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

pub fn default_risk_rules() -> BTreeMap<RiskActionClass, RiskTier> {
    use RiskActionClass::*;
    use RiskTier::*;
    [
        (LocalAnalysis, Auto),
        (OsintQuery, Auto),
        (NetworkRead, Auto),
        (NetworkWrite, Approve),
        (ExploitDelivery, Approve),
        (CredentialUse, Approve),
        (OutOfScopeEgress, Deny),
        (DestructiveOp, Deny),
    ]
    .into_iter()
    .collect()
}

/// Public technical / vulnerability sources `web_fetch` may retrieve by default (`#90`).
/// Deliberately excludes the OAST / webhook hosts from `default_osint_allowed_hosts`: those let
/// any URL path carry data out, so they are never valid intel sources.
pub fn default_intel_fetch_allowed_hosts() -> Vec<String> {
    [
        "github.com",
        "raw.githubusercontent.com",
        "osv.dev",
        "nvd.nist.gov",
        "cve.org",
        "cveawg.mitre.org",
        "services.nvd.nist.gov",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_intel_max_searches() -> u32 {
    32
}

fn default_intel_max_fetches() -> u32 {
    48
}

/// External vulnerability-intelligence retrieval policy (`#90`).
///
/// Every knob here is Operator-only (agents have no tool that edits Case policy). The defaults
/// are the closed position: nothing leaves the host until `enabled` is set, and once external
/// intel has been ingested the two risk-acceptance switches stay off unless the Operator
/// turns them on knowingly.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(default)]
pub struct WebIntelPolicy {
    /// Opt-in switch for `web_search` / `web_fetch` (default off).
    pub enabled: bool,
    /// Also mount xAI `x_search` (billed per fetched post; no domain filtering).
    pub enable_x_search: bool,
    /// Risk acceptance: keep non-Operator command execution available in a host-side sandbox
    /// after external intel has been ingested.
    pub allow_local_exec_after_intel: bool,
    /// Risk acceptance: keep `NetworkWrite` / `CredentialUse` on `Auto` after ingestion.
    pub allow_auto_write_after_intel: bool,
    /// Search-side model override for providers that expose one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_model: Option<String>,
    /// Authoritative domain allowlist for search results (policy wins over per-call arguments).
    pub allowed_domains: Vec<String>,
    /// Authoritative domain blocklist for search results.
    pub excluded_domains: Vec<String>,
    /// Hosts `web_fetch` may retrieve without a prior search citation (exact host or `*.domain`).
    pub fetch_allowed_hosts: Vec<String>,
    /// Per-Case budget of successful `web_search` calls (folded from the ledger).
    pub max_searches_per_case: u32,
    /// Per-Case budget of successful `web_fetch` calls (folded from the ledger).
    pub max_fetches_per_case: u32,
}

impl Default for WebIntelPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            enable_x_search: false,
            allow_local_exec_after_intel: false,
            allow_auto_write_after_intel: false,
            search_model: None,
            allowed_domains: Vec::new(),
            excluded_domains: Vec::new(),
            fetch_allowed_hosts: default_intel_fetch_allowed_hosts(),
            max_searches_per_case: default_intel_max_searches(),
            max_fetches_per_case: default_intel_max_fetches(),
        }
    }
}

impl WebIntelPolicy {
    /// Format and bound checks shared by every search channel. Channel-specific limits (xAI
    /// accepts at most 5 domains and forbids combining both lists) live in that adapter.
    pub fn validate(&self) -> Result<()> {
        for (name, list) in [
            ("allowed_domains", &self.allowed_domains),
            ("excluded_domains", &self.excluded_domains),
            ("fetch_allowed_hosts", &self.fetch_allowed_hosts),
        ] {
            ensure(
                list.len() <= 100,
                format!("web_intel.{name} exceeds 100 limit"),
            )?;
            for rule in list {
                let norm = rule.trim().to_ascii_lowercase();
                let check = norm.strip_prefix("*.").unwrap_or(&norm);
                ensure(
                    !check.is_empty() && is_valid_domain_label_sequence(check),
                    format!("web_intel.{name} entry must be a valid hostname or *.domain"),
                )?;
            }
        }
        ensure(
            (1..=10_000).contains(&self.max_searches_per_case),
            "web_intel.max_searches_per_case must be in 1..=10000",
        )?;
        ensure(
            (1..=10_000).contains(&self.max_fetches_per_case),
            "web_intel.max_fetches_per_case must be in 1..=10000",
        )?;
        if let Some(model) = &self.search_model {
            ensure(
                valid_text(model, 128) && !model.chars().any(char::is_whitespace),
                "web_intel.search_model is invalid",
            )?;
        }
        Ok(())
    }

    /// True for a plain host name (no wildcard, scheme, port or path): what a per-call
    /// `allowed_domains` entry must look like.
    pub fn valid_domain_entry(rule: &str) -> bool {
        let norm = rule.trim().to_ascii_lowercase();
        norm.contains('.') && is_valid_domain_label_sequence(&norm)
    }

    /// True when `host` may be fetched without a prior citation (allowlist hit, not excluded).
    pub fn fetch_host_allowed(&self, host: &str, excluded_by_deny_rules: bool) -> bool {
        if excluded_by_deny_rules {
            return false;
        }
        let host_lc = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if self
            .excluded_domains
            .iter()
            .any(|rule| host_matches_domain_rule(&host_lc, rule))
        {
            return false;
        }
        self.fetch_allowed_hosts
            .iter()
            .any(|rule| host_matches_domain_rule(&host_lc, rule))
    }

    /// True when a search citation from `host` survives the policy domain lists. A plain
    /// domain entry covers its subdomains too (`github.com` behaves like `*.github.com`): this
    /// only decides which results are shown, whereas [`Self::fetch_host_allowed`] decides where
    /// a connection is made and stays exact.
    pub fn citation_domain_allowed(&self, host: &str) -> bool {
        let host_lc = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        let covers = |rule: &str| {
            let norm = rule.trim().trim_start_matches("*.").to_ascii_lowercase();
            !norm.is_empty() && (host_lc == norm || host_lc.ends_with(&format!(".{norm}")))
        };
        if self.excluded_domains.iter().any(|rule| covers(rule)) {
            return false;
        }
        self.allowed_domains.is_empty() || self.allowed_domains.iter().any(|rule| covers(rule))
    }
}

impl Default for BoundaryPolicy {
    fn default() -> Self {
        Self {
            sandbox: SandboxMode::LocalWorkspace,
            risk_rules: default_risk_rules(),
            approved_patterns: BTreeSet::new(),
            rate_limit_ms: None,
            max_concurrent_workers: default_max_workers(),
            max_executions: None,
            auto_promote_high_confidence_assets: default_auto_promote_assets(),
            osint_allowed_hosts: default_osint_allowed_hosts(),
            upstream_proxy: None,
            upstream_proxy_config: None,
            deny_rules: Vec::new(),
            web_intel: WebIntelPolicy::default(),
            ignore_risk_approvals: false,
            mission_mode: MissionMode::Autonomous,
            enable_sandbox_proxy: true,
            preferred_provider_id: None,
        }
    }
}

impl BoundaryPolicy {
    /// Practical default policy for authorized SRC / penetration Cases created via the platform:
    /// allows in-scope `POST/PUT/PATCH` (`NetworkWrite`) and `auth_profiles.json` (`CredentialUse`)
    /// without stalling every API query on manual approval, while still gating `ExploitDelivery`
    /// (including `HTTP DELETE`) and strictly denying `OutOfScopeEgress` & `DestructiveOp`.
    pub fn authorized_assessment_default() -> Self {
        let mut pol = Self::default();
        pol.risk_rules
            .insert(RiskActionClass::NetworkWrite, RiskTier::Auto);
        pol.risk_rules
            .insert(RiskActionClass::CredentialUse, RiskTier::Auto);
        pol
    }
    pub fn validate(&self) -> Result<()> {
        if let SandboxMode::Docker { image, .. } = &self.sandbox {
            ensure(valid_text(image, 256), "docker sandbox image is invalid")?;
        }
        ensure(
            (1..=32).contains(&self.max_concurrent_workers),
            "max_concurrent_workers must be in 1..=32",
        )?;
        if let Some(rate) = self.rate_limit_ms {
            ensure(rate <= 60_000, "rate_limit_ms must be <= 60000")?;
        }
        if let Some(budget) = self.max_executions {
            ensure(budget >= 1, "max_executions must be >= 1 when set")?;
        }
        ensure(
            self.approved_patterns.len() <= 256,
            "approved_patterns exceeds 256 limit",
        )?;
        for pat in &self.approved_patterns {
            ensure(
                valid_text(pat, 256) && is_valid_http_approval_pattern(pat),
                "approved pattern must be '<METHOD> http(s)://host[:port]/path[*]' (<= 256 bytes)",
            )?;
        }
        ensure(
            self.osint_allowed_hosts.len() <= 128,
            "osint_allowed_hosts exceeds 128 limit",
        )?;
        for host in &self.osint_allowed_hosts {
            let norm = host.trim().to_ascii_lowercase();
            let check = norm.strip_prefix("*.").unwrap_or(&norm);
            ensure(
                is_valid_domain_label_sequence(check),
                "osint_allowed_hosts entry must be a valid hostname or *.domain",
            )?;
        }
        if let Some(ref cfg) = self.upstream_proxy_config {
            cfg.validate()?;
        }
        if let Some(raw) = self
            .upstream_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = UpstreamProxyConfig::parse_smart(raw)?;
        }
        ensure(self.deny_rules.len() <= 128, "deny_rules exceeds 128 limit")?;
        let mut rule_ids = BTreeSet::new();
        for rule in &self.deny_rules {
            ensure(valid_id(&rule.id), "deny rule id is invalid")?;
            ensure(
                rule_ids.insert(rule.id.as_str()),
                "deny rule ids must be unique",
            )?;
            ensure(valid_text(&rule.label, 256), "deny rule label is invalid")?;
            ensure(
                valid_text(&rule.reason, MAX_SUMMARY_BYTES),
                "deny rule reason is invalid",
            )?;
            if let Some(host) = &rule.host {
                let h_trim = host.trim();
                let valid_host =
                    if let Some(suffix) = h_trim.to_ascii_lowercase().strip_prefix("*.") {
                        is_valid_domain_label_sequence(suffix) && suffix.contains('.')
                    } else if h_trim.contains(':') {
                        !h_trim.contains('[')
                            && !h_trim.contains(']')
                            && h_trim.parse::<IpAddr>().is_ok()
                    } else {
                        h_trim.parse::<IpAddr>().is_ok()
                            || is_valid_domain_label_sequence(&h_trim.to_ascii_lowercase())
                            || url::Host::parse(h_trim).ok().is_some_and(|uh| match uh {
                                url::Host::Domain(d) => is_valid_domain_label_sequence(&d),
                                _ => true,
                            })
                    };
                ensure(
                    valid_text(h_trim, 253) && !h_trim.contains('/') && valid_host,
                    "deny rule host must be a bare hostname, *.domain, or IP address (without port, scheme, or path)",
                )?;
            }
            ensure(
                rule.path_pattern.starts_with('/')
                    && rule.path_pattern.len() <= 256
                    && !rule
                        .path_pattern
                        .chars()
                        .any(|c| c.is_whitespace() || c == '?' || c == '#'),
                "deny rule path_pattern must be an absolute path without whitespace, query, or fragment",
            )?;
            ensure(
                !rule.path_pattern.trim_end_matches('*').contains('*'),
                "deny rule path_pattern may only end with a single '*' glob",
            )?;
        }
        if let Some(pid) = &self.preferred_provider_id {
            ensure(
                !pid.trim().is_empty() && pid.len() <= 128,
                "preferred_provider_id must be non-empty and <= 128 bytes",
            )?;
        }
        self.web_intel.validate()?;
        Ok(())
    }

    /// Active deny rule that blocks `(host, path)`, if any (checks raw, slash-collapsed,
    /// dot-resolved, matrix-stripped, and iteratively percent-decoded path variants).
    pub fn denied_by(&self, host: &str, path: &str) -> Option<&DenyRule> {
        let host = normalize_rule_host(host);
        let variants = canonical_path_variants(path);
        self.deny_rules
            .iter()
            .find(|rule| rule.active && variants.iter().any(|v| rule.matches_normalized(&host, v)))
    }

    /// Normalize legacy policy fields during historical ledger replay (`#57`).
    pub fn normalize_for_replay(&self) -> Self {
        let mut pol = self.clone();
        pol.max_concurrent_workers = pol.max_concurrent_workers.clamp(1, 32);
        if let Some(rate) = pol.rate_limit_ms {
            pol.rate_limit_ms = Some(rate.min(60_000));
        }
        pol.approved_patterns
            .retain(|p| valid_text(p, 256) && is_valid_http_approval_pattern(p));
        if pol.approved_patterns.len() > 256 {
            pol.approved_patterns = pol.approved_patterns.iter().take(256).cloned().collect();
        }
        pol.osint_allowed_hosts = pol
            .osint_allowed_hosts
            .iter()
            .map(|h| {
                let s = h.trim().to_ascii_lowercase();
                if let Some(rest) = s.strip_prefix("*.") {
                    let clean = normalize_rule_host(rest);
                    if clean.is_empty() {
                        String::new()
                    } else {
                        format!("*.{clean}")
                    }
                } else {
                    normalize_rule_host(&s)
                }
            })
            .filter(|h| {
                let check = h.strip_prefix("*.").unwrap_or(h.as_str());
                is_valid_domain_label_sequence(check)
            })
            .take(128)
            .collect();
        let mut seen_ids = BTreeSet::new();
        let mut norm_rules = Vec::with_capacity(pol.deny_rules.len().min(128));
        for raw_rule in &pol.deny_rules {
            if norm_rules.len() >= 128 {
                break;
            }
            let mut r = normalize_deny_rule(raw_rule.clone());
            if !valid_id(&r.id) || !seen_ids.insert(r.id.clone()) {
                continue;
            }
            if !r.path_pattern.starts_with('/') {
                r.path_pattern = format!("/{}", r.path_pattern);
            }
            norm_rules.push(r);
        }
        pol.deny_rules = norm_rules;
        pol.preferred_provider_id = pol
            .preferred_provider_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 128);
        pol
    }

    /// Active rule that bans every path of `host` (`/*`), if any. Used where only the
    /// host is visible, e.g. an HTTPS `CONNECT` tunnel.
    pub fn denies_host(&self, host: &str) -> Option<&DenyRule> {
        self.denied_by(host, "/")
            .filter(|rule| rule.path_pattern == "/*")
    }

    /// Active host-wide (any-host) rule whose path appears in `text` (even if percent-encoded
    /// or written with duplicate slashes).
    pub fn deny_rule_mentioned_in(&self, text: &str) -> Option<&DenyRule> {
        let mut variants = vec![text.to_ascii_lowercase()];
        let mut cur = text.to_string();
        for _ in 0..2 {
            let dec = percent_decode_once(&cur);
            if dec == cur {
                break;
            }
            cur = dec;
            variants.push(cur.to_ascii_lowercase());
        }
        // Also collapse repeated slashes and `/./` inside each candidate string.
        let normalized_texts: Vec<String> = variants
            .into_iter()
            .flat_map(|s| {
                let mut collapsed = s.replace("\\/", "/").replace("/./", "/");
                while collapsed.contains("//") {
                    collapsed = collapsed.replace("//", "/");
                }
                [s, collapsed]
            })
            .collect();
        self.deny_rules.iter().find(|rule| {
            if !rule.active || rule.host.is_some() {
                return false;
            }
            let needle = normalize_rule_path(rule.path_pattern.trim_end_matches('*'));
            needle.len() > 1 && normalized_texts.iter().any(|hay| hay.contains(&needle))
        })
    }

    /// Return structured `UpstreamProxyConfig` if configured and enabled on this Case.
    pub fn effective_proxy_config(&self) -> Option<UpstreamProxyConfig> {
        if let Some(ref cfg) = self.upstream_proxy_config {
            if cfg.enabled && !cfg.clean_host().is_empty() {
                return Some(cfg.clone());
            }
            return None;
        }
        let raw = self.upstream_proxy.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        UpstreamProxyConfig::parse_smart(raw).ok()
    }

    /// True when this Case explicitly chose "Force Direct (Disable Global Proxy)" (`upstream_proxy_config.enabled == false`).
    pub fn has_explicit_direct_proxy_override(&self) -> bool {
        self.upstream_proxy_config
            .as_ref()
            .is_some_and(|c| !c.enabled)
            && self
                .upstream_proxy
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
    }

    /// Return normalized RFC 3986 `scheme://[user:pass@]host:port` upstream proxy URL if configured on this Case.
    pub fn normalized_upstream_proxy(&self) -> Option<String> {
        if let Some(ref cfg) = self.upstream_proxy_config {
            return cfg.to_proxy_url();
        }
        let raw = self.upstream_proxy.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        if let Ok(cfg) = UpstreamProxyConfig::parse_smart(raw)
            && let Some(u) = cfg.to_proxy_url()
        {
            return Some(u);
        }
        if raw.contains("://") {
            Some(raw.trim_end_matches('/').to_string())
        } else {
            Some(format!("http://{}", raw.trim_end_matches('/')))
        }
    }

    /// Masked display string (`scheme://user:***@host:port`) safe for LLM prompts, logs, and UI badges.
    pub fn masked_upstream_proxy_display(&self) -> Option<String> {
        if let Some(cfg) = self.effective_proxy_config() {
            return cfg.to_masked_display_url();
        }
        self.upstream_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(mask_proxy_url_credentials)
    }

    pub fn masked_for_api(&self) -> Self {
        let mut p = self.clone();
        if let Some(ref cfg) = p.upstream_proxy_config {
            p.upstream_proxy_config = Some(cfg.masked_for_api());
        }
        if let Some(ref raw) = p.upstream_proxy
            && !raw.trim().is_empty()
        {
            p.upstream_proxy = Some(mask_proxy_url_credentials(raw));
        }
        p
    }

    pub fn restore_masked_proxy_secrets_from(&mut self, prev: &Self) {
        if let (Some(cur_cfg), Some(prev_cfg)) = (
            self.upstream_proxy_config.as_mut(),
            prev.upstream_proxy_config.as_ref(),
        ) {
            cur_cfg.restore_masked_secrets_from(prev_cfg);
        } else if let Some(cur_cfg) = self.upstream_proxy_config.as_mut()
            && let Some(prev_derived) = prev.effective_proxy_config()
        {
            cur_cfg.restore_masked_secrets_from(&prev_derived);
        }
        if let Some(ref cur_raw) = self.upstream_proxy
            && (cur_raw.contains(":***@")
                || cur_raw.contains("//***@")
                || cur_raw.contains("//[header-auth]@")
                || prev
                    .upstream_proxy
                    .as_deref()
                    .is_some_and(|p| mask_proxy_url_credentials(p) == *cur_raw))
        {
            self.upstream_proxy = prev.upstream_proxy.clone();
        }
        if let Some(ref cfg) = self.upstream_proxy_config {
            self.upstream_proxy = cfg.to_proxy_url();
        }
    }

    /// True if `host` matches any declared passive OSINT lookup endpoint.
    pub fn is_osint_host(&self, host: &str) -> bool {
        let host_lc = host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        self.osint_allowed_hosts
            .iter()
            .any(|rule| host_matches_domain_rule(&host_lc, rule))
    }

    /// True when `pattern_key` matches any operator-approved pattern in `self.approved_patterns`.
    pub fn matches_approved_pattern(&self, pattern_key: &str) -> bool {
        Self::matches_pattern_set(&self.approved_patterns, pattern_key)
    }

    /// True when `pattern_key` matches any wildcard pattern in `patterns`.
    pub fn matches_pattern_set(patterns: &BTreeSet<String>, pattern_key: &str) -> bool {
        patterns
            .iter()
            .any(|pattern| wildcard_matches(pattern, pattern_key))
    }

    /// Resolve effective risk tier for an action class and optional pattern key
    /// (e.g. `POST https://app.test/api/orders`).
    pub fn evaluate_risk(&self, class: RiskActionClass, pattern_key: Option<&str>) -> RiskTier {
        if self.ignore_risk_approvals {
            return match class {
                RiskActionClass::OutOfScopeEgress => RiskTier::Deny,
                _ => RiskTier::Auto,
            };
        }
        let base = self.risk_rules.get(&class).copied().unwrap_or(match class {
            RiskActionClass::LocalAnalysis
            | RiskActionClass::OsintQuery
            | RiskActionClass::NetworkRead => RiskTier::Auto,
            RiskActionClass::OutOfScopeEgress | RiskActionClass::DestructiveOp => RiskTier::Deny,
            _ => RiskTier::Approve,
        });
        if base == RiskTier::Approve
            && let Some(key) = pattern_key
            && self.matches_approved_pattern(key)
        {
            return RiskTier::Auto;
        }
        base
    }
}

/// Simple `*` glob matching for operator-granted approval patterns.
pub fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx == parts.len() - 1 {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Metadata recorded when the Runtime Broker captures an immutable artifact.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ArtifactMeta {
    pub hash: String,
    pub media_type: String,
    pub label: String,
    pub byte_len: u64,
    pub captured_at_ms: u64,
    pub captured_by: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Running,
    PendingApproval,
    Succeeded,
    Failed,
    Denied,
}

/// Runtime-captured execution record (zero boilerplate required from the LLM).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExecutionRecord {
    pub id: String,
    pub actor: ActorRole,
    pub actor_id: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub args_preview: String,
    pub status: ExecutionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Structured endpoint observation for HTTP executions (`http_request`, proxy
    /// traffic, batches). It rides on this append instead of costing a second ledger
    /// write per request. Missing on ledgers written before endpoint coverage existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointObservation>,
    /// Search/fetch accounting for `web_search` / `web_fetch` executions (`#90`): token and
    /// tool-call usage billed by the provider plus the URLs this execution authorizes for
    /// later `web_fetch` calls (search citations, validated cross-host redirect targets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel_usage: Option<WebIntelUsage>,
}

/// Usage and derived permissions of one `web_search` / `web_fetch` execution (`#90`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(default)]
pub struct WebIntelUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub search_calls: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub derived_allowed_urls: Vec<String>,
}

impl WebIntelUsage {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.derived_allowed_urls.len() <= crate::MAX_INTEL_ALLOWED_URLS_PER_EXECUTION,
            "intel_usage.derived_allowed_urls exceeds limit",
        )?;
        for url in &self.derived_allowed_urls {
            ensure(
                crate::canonical_intel_url(url).is_some(),
                "intel_usage.derived_allowed_urls entries must be plain http(s) URLs without credentials",
            )?;
        }
        Ok(())
    }
}

/// Coarse outcome of one request to an endpoint, as the runtime saw it.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndpointSignal {
    /// 2xx/3xx.
    Allowed,
    /// 401/403.
    AuthWall,
    /// 404/410.
    NotFound,
    /// Any other 4xx.
    ClientError,
    /// 5xx.
    ServerError,
    /// 200 with an SPA catch-all HTML shell (not a real endpoint response).
    Soft404,
    /// Uniform 5xx application fault baseline across >=3 distinct paths (`#94` Item 9).
    Soft500,
    /// WAF / rate-limit block page.
    WafBlock,
    /// Never sent: scope, policy, or an operator ban refused it.
    Denied,
    /// Never sent in batch: interactive `RiskTier::Approve` gate required (`#94` Item 3).
    NeedsApproval,
    /// No HTTP status (connection error, timeout).
    #[default]
    TransportError,
    /// Known from a route list or bundle but never requested.
    Discovered,
}

impl EndpointSignal {
    pub fn classify(status: Option<u16>, waf_blocked: bool, soft_404: bool) -> Self {
        if waf_blocked {
            return Self::WafBlock;
        }
        if soft_404 {
            return Self::Soft404;
        }
        match status {
            None => Self::TransportError,
            Some(401 | 403) => Self::AuthWall,
            Some(404 | 410) => Self::NotFound,
            Some(s) if (200..400).contains(&s) => Self::Allowed,
            Some(s) if (500..600).contains(&s) => Self::ServerError,
            Some(_) => Self::ClientError,
        }
    }
}

/// One request's worth of endpoint evidence, folded into the coverage ledger.
///
/// `role` is who the request ran as (`none`, `verifier`, `proxy`, or a credential-vault
/// profile such as `user_a`); `vector` separates the things worth testing separately
/// on the same path (an id-bearing query parameter, or a GraphQL operation).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointObservation {
    pub method: String,
    /// `scheme://host[:port]`.
    pub origin: String,
    /// Request path without query.
    pub path: String,
    /// `path` with object identifiers collapsed to `{id}`.
    pub path_template: String,
    /// Sub-route operation discriminator (`"*"`, `"act:<val>"`, `"gql:<op>"`, `"rpc:<method>"`).
    #[serde(
        default = "EndpointObservation::default_operation",
        skip_serializing_if = "EndpointObservation::is_default_operation"
    )]
    pub operation: String,
    pub role: String,
    /// `""`, `param:<name>`, or `op:<graphql operation>`.
    pub vector: String,
    pub status: Option<u16>,
    pub signal: EndpointSignal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub body_len: u64,
    pub actor: ActorRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    /// True when the runtime saw the exchange on the wire; false when a script
    /// self-reported it (such evidence is a claim, never proof).
    pub on_wire: bool,
    pub observed_at_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub req_header_names: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub req_body_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub response_envelope_deny_hint: bool,
}

impl EndpointObservation {
    pub fn validate(&self) -> Result<()> {
        // `"*"` is the placeholder for a route that is known but never requested.
        let placeholder = self.method == EndpointCoverageNode::DISCOVERED_METHOD;
        ensure(
            placeholder
                || matches!(
                    self.method.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                ),
            "endpoint observation method is unsupported",
        )?;
        ensure(
            !placeholder
                || (self.signal == EndpointSignal::Discovered
                    && self.status.is_none()
                    && !self.on_wire
                    && self.req_header_names.is_empty()
                    && self.req_body_keys.is_empty()
                    && !self.response_envelope_deny_hint),
            "the '*' method is reserved for discovered-but-unrequested routes",
        )?;
        ensure(
            self.req_header_names.len() <= 64
                && self
                    .req_header_names
                    .iter()
                    .all(|h| !h.is_empty() && h.len() <= 128),
            "endpoint observation req_header_names exceeds bounds",
        )?;
        ensure(
            self.req_body_keys.len() <= 64
                && self
                    .req_body_keys
                    .iter()
                    .all(|k| !k.is_empty() && k.len() <= 128),
            "endpoint observation req_body_keys exceeds bounds",
        )?;
        ensure(
            self.signal != EndpointSignal::Discovered || (self.status.is_none() && !self.on_wire),
            "discovered endpoint observations must not carry HTTP status or on_wire=true",
        )?;
        ensure(
            self.path.starts_with('/') && self.path.len() <= 512,
            "endpoint observation path must be absolute and <= 512 bytes",
        )?;
        ensure(
            !self.path_template.is_empty() && self.path_template.len() <= 512,
            "endpoint observation path_template is invalid",
        )?;
        let origin = Url::parse(&self.origin)
            .map_err(|_| crate::Error::Denied("endpoint observation origin is invalid".into()))?;
        ensure(
            matches!(origin.scheme(), "http" | "https") && origin.host_str().is_some(),
            "endpoint observation origin must be a bare http(s) origin",
        )?;
        ensure(
            valid_text(&self.role, 64) && self.vector.len() <= 128 && self.operation.len() <= 128,
            "endpoint observation role, vector, or operation is invalid",
        )?;
        ensure(
            self.status.is_none_or(|s| s <= 599),
            "endpoint observation status is out of range",
        )?;
        if let Some(ct) = &self.content_type {
            ensure(
                ct.len() <= 128,
                "endpoint observation content_type is too long",
            )?;
        }
        if let Some(hash) = &self.artifact_hash {
            ensure(
                valid_hash(hash),
                "endpoint observation artifact hash is malformed",
            )?;
        }
        Ok(())
    }

    pub const DEFAULT_OPERATION: &'static str = "*";

    pub fn default_operation() -> String {
        Self::DEFAULT_OPERATION.to_string()
    }

    pub fn is_default_operation(op: &str) -> bool {
        let trimmed = op.trim();
        trimmed.is_empty() || trimmed == Self::DEFAULT_OPERATION
    }

    pub fn effective_operation(&self) -> String {
        let trimmed = self.operation.trim();
        if !trimmed.is_empty() && trimmed != Self::DEFAULT_OPERATION {
            return trimmed.to_string();
        }
        if let Some(gql_op) = self.vector.trim().strip_prefix("op:") {
            let cleaned = gql_op.split_whitespace().last().unwrap_or(gql_op).trim();
            if !cleaned.is_empty()
                && cleaned != "anonymous"
                && let Some(san) = sanitize_operation_atom(cleaned)
            {
                return format!("gql:{san}");
            }
        }
        Self::DEFAULT_OPERATION.to_string()
    }

    /// Extract canonical 5-D `operation` discriminator from HTTP method, URL/path, and optional body preview.
    pub fn extract_operation(
        _method: &str,
        url_or_path: &str,
        body_preview: Option<&str>,
    ) -> String {
        let raw_target = url_or_path.trim();
        let no_frag = raw_target
            .split_once('#')
            .map(|(head, _)| head)
            .unwrap_or(raw_target);
        let (path_str, query_opt): (String, Option<String>) = if (no_frag.starts_with("http://")
            || no_frag.starts_with("https://"))
            && let Ok(parsed) = Url::parse(no_frag)
        {
            (
                parsed.path().to_string(),
                parsed.query().map(ToOwned::to_owned),
            )
        } else if let Some((p, q)) = no_frag.split_once('?') {
            (p.to_string(), Some(q.to_string()))
        } else {
            (no_frag.to_string(), None)
        };

        // 1. URL/path query discriminator: `action`, `op`, `cmd`, or `method`.
        if let Some(ref query) = query_opt {
            for pair in query.split('&') {
                let Some((raw_k, raw_v)) = pair.split_once('=') else {
                    continue;
                };
                let k = percent_decode_lossy(raw_k);
                if matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "action" | "op" | "cmd" | "method"
                ) {
                    let decoded_v = percent_decode_lossy(raw_v);
                    if let Some(san) = sanitize_operation_atom(&decoded_v) {
                        return format!("act:{san}");
                    }
                }
            }
        }

        let path_lc = path_str.to_ascii_lowercase();
        let path_is_graphql = path_lc.contains("graphql");
        let parsed_json_obj = body_preview.and_then(|b| {
            let trimmed = b.trim();
            if trimmed.starts_with('{') && trimmed.len() <= 512 * 1024 {
                serde_json::from_str::<serde_json::Value>(trimmed).ok()
            } else {
                None
            }
        });

        // 2. GraphQL operation extraction (`operationName` or first top-level selection field).
        if let Some(serde_json::Value::Object(ref map)) = parsed_json_obj {
            let op_name = map
                .get("operationName")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("null"));
            let gql_query_str = map.get("query").and_then(|v| v.as_str());
            let parsed_root_field = gql_query_str.and_then(extract_graphql_first_selection_field);

            if path_is_graphql || parsed_root_field.is_some() {
                if let Some(name) = op_name
                    && let Some(san) = sanitize_operation_atom(name)
                {
                    return format!("gql:{san}");
                }
                if let Some(field) = parsed_root_field
                    && let Some(san) = sanitize_operation_atom(&field)
                {
                    return format!("gql:{san}");
                }
            }
        } else if path_is_graphql {
            if let Some(raw_body) = body_preview
                && let Some(field) = extract_graphql_first_selection_field(raw_body)
                && let Some(san) = sanitize_operation_atom(&field)
            {
                return format!("gql:{san}");
            }
            if let Some(ref query) = query_opt {
                let mut gql_op_param: Option<String> = None;
                let mut gql_query_param: Option<String> = None;
                for pair in query.split('&') {
                    if let Some((rk, rv)) = pair.split_once('=') {
                        let k = percent_decode_lossy(rk);
                        if k.trim().eq_ignore_ascii_case("operationname") {
                            gql_op_param = Some(percent_decode_lossy(rv));
                        } else if k.trim().eq_ignore_ascii_case("query") {
                            gql_query_param = Some(percent_decode_lossy(rv));
                        }
                    }
                }
                if let Some(op_p) = gql_op_param
                    && !op_p.trim().eq_ignore_ascii_case("null")
                    && let Some(san) = sanitize_operation_atom(&op_p)
                {
                    return format!("gql:{san}");
                }
                if let Some(q_p) = gql_query_param
                    && let Some(field) = extract_graphql_first_selection_field(&q_p)
                    && let Some(san) = sanitize_operation_atom(&field)
                {
                    return format!("gql:{san}");
                }
            }
        }

        // 3. JSON-RPC or `/rpc` / `/gateway` method/action extraction.
        if let Some(serde_json::Value::Object(ref map)) = parsed_json_obj {
            let has_jsonrpc = map.contains_key("jsonrpc");
            let is_rpc_or_gateway_path = path_lc
                .split('/')
                .any(|seg| matches!(seg, "rpc" | "jsonrpc" | "gateway"))
                || path_lc.contains("/rpc")
                || path_lc.contains("/gateway");
            if has_jsonrpc || is_rpc_or_gateway_path {
                for key in ["method", "action"] {
                    if let Some(val) = map.get(key).and_then(|v| v.as_str())
                        && let Some(san) = sanitize_operation_atom(val)
                    {
                        return format!("rpc:{san}");
                    }
                }
            }
        }

        Self::DEFAULT_OPERATION.to_string()
    }

    /// Classify 5-D `PenetrationDepth` for a single observation, strictly evaluating
    /// `Soft404` and `response_envelope_deny_hint` BEFORE `2xx` business success.
    pub fn classify_penetration_depth(
        &self,
        is_origin_fault: bool,
        matches_canary: bool,
        has_www_authenticate: bool,
        in_unauth_401_cluster: bool,
    ) -> PenetrationDepth {
        if !self.on_wire
            || self.status.is_none()
            || matches!(
                self.signal,
                EndpointSignal::Discovered
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::TransportError
            )
        {
            return PenetrationDepth::Unprobed;
        }
        let status = self.status.unwrap_or(0);
        // 1. Always evaluate Soft404 FIRST: SPA catch-all shells NEVER advance to HandlerReached.
        if self.signal == EndpointSignal::Soft404 {
            return PenetrationDepth::OuterGated;
        }
        let is_authenticated = !is_synthetic_role(&self.role);
        let is_auth_403 = status == 403 && is_authenticated;
        // 2. OuterGated: Canary-matching pre-routing denials, WafBlock / WWW-Authenticate,
        //    >=3-route unauthenticated 401 / auth-missing envelope cluster, redirects/429,
        //    uniform origin fault baseline, or unauthenticated 401. Authenticated 403 is excluded!
        if !is_auth_403
            && (matches_canary
                || self.signal == EndpointSignal::WafBlock
                || has_www_authenticate
                || in_unauth_401_cluster
                || self.signal == EndpointSignal::Soft500
                || is_origin_fault
                || status == 429
                || (300..400).contains(&status)
                || (status == 401 && !is_authenticated))
        {
            return PenetrationDepth::OuterGated;
        }
        // 3. Evaluate response_envelope_deny_hint BEFORE 2xx business success!
        //    If it did not match Canary and is not in a >=3-route unauthenticated auth-missing
        //    envelope cluster, it is a route-specific handler-level business/authz denial.
        if (200..300).contains(&status) && self.response_envelope_deny_hint {
            return PenetrationDepth::HandlerReached;
        }
        // 4. SchemaRejected: non-OuterGated 400 / 422 application parameter/schema rejection.
        if matches!(status, 400 | 422) {
            return PenetrationDepth::SchemaRejected;
        }
        // 5. Real business 2xx or route-specific handler-level denial (authenticated 403, CSRF 403, 409, etc.).
        if (200..300).contains(&status)
            || status == 403
            || status == 401
            || status == 409
            || (500..600).contains(&status)
        {
            return PenetrationDepth::HandlerReached;
        }
        // Fallback for 404/405/410/other 4xx: pre-routing outer rejection unless concrete {id} object route.
        if matches!(status, 404 | 410) && is_authenticated && self.path != self.path_template {
            return PenetrationDepth::HandlerReached;
        }
        PenetrationDepth::OuterGated
    }

    /// Detect application-level denial envelopes masked inside `2xx` JSON responses (`#106` FN2).
    pub fn detect_response_envelope_deny_hint(
        status: u16,
        content_type: Option<&str>,
        body: &[u8],
    ) -> bool {
        if !(200..300).contains(&status) {
            return false;
        }
        let clean = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
        let trimmed = clean.trim_ascii();
        if trimmed.is_empty() || trimmed.len() > 512 * 1024 {
            return false;
        }
        let ct_is_json = content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
        if !ct_is_json && !trimmed.starts_with(b"{") {
            return false;
        }
        let Ok(serde_json::Value::Object(map)) =
            serde_json::from_slice::<serde_json::Value>(trimmed)
        else {
            return false;
        };
        for bool_key in ["ok", "success", "authorized"] {
            if map.get(bool_key) == Some(&serde_json::Value::Bool(false)) {
                return true;
            }
        }
        for code_key in ["code", "errcode", "errCode", "error_code", "status_code"] {
            if let Some(val) = map.get(code_key) {
                if let Some(n) = val.as_i64() {
                    if !matches!(n, 0 | 200 | 201 | 204) {
                        return true;
                    }
                } else if val.is_u64() {
                    return true;
                } else if let Some(s) = val.as_str() {
                    let lc = s.trim().to_ascii_lowercase();
                    if !matches!(
                        lc.as_str(),
                        "0" | "200" | "ok" | "success" | "0000" | "00000"
                    ) {
                        return true;
                    }
                }
            }
        }
        if let Some(s) = map.get("status").and_then(|v| v.as_str()) {
            let lc = s.trim().to_ascii_lowercase();
            if matches!(
                lc.as_str(),
                "error" | "fail" | "failed" | "denied" | "forbidden" | "unauthorized"
            ) {
                return true;
            }
        }
        false
    }

    /// Extract up to 32 sorted top-level JSON object keys from a request body (`#106`).
    pub fn extract_json_body_keys(body: Option<&str>) -> BTreeSet<String> {
        let Some(raw) = body else {
            return BTreeSet::new();
        };
        let trimmed = raw.trim();
        if !trimmed.starts_with('{') || trimmed.len() > 512 * 1024 {
            return BTreeSet::new();
        }
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return BTreeSet::new();
        };
        let sorted: BTreeSet<String> = map
            .keys()
            .filter(|k| !k.is_empty() && k.len() <= 128)
            .cloned()
            .collect();
        sorted.into_iter().take(32).collect()
    }

    /// Return lowercased custom/anti-CSRF request headers excluding standard transport, browser,
    /// and primary authentication headers (`#106` FN1 parity gate).
    pub fn non_credential_custom_headers(&self) -> BTreeSet<String> {
        self.req_header_names
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|lc| {
                !lc.is_empty()
                    && !matches!(
                        lc.as_str(),
                        "host"
                            | "user-agent"
                            | "accept"
                            | "accept-encoding"
                            | "accept-language"
                            | "connection"
                            | "content-length"
                            | "content-type"
                            | "cache-control"
                            | "pragma"
                            | "upgrade-insecure-requests"
                            | "sec-fetch-dest"
                            | "sec-fetch-mode"
                            | "sec-fetch-site"
                            | "sec-fetch-user"
                            | "sec-ch-ua"
                            | "sec-ch-ua-mobile"
                            | "sec-ch-ua-platform"
                            | "origin"
                            | "referer"
                            | "authorization"
                            | "cookie"
                            | "proxy-authorization"
                    )
            })
            .collect()
    }
}

/// Outcome of every request made to one endpoint vector under one role.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointRoleOutcome {
    pub status: Option<u16>,
    pub signal: EndpointSignal,
    /// False while every request for this role was self-reported by a script.
    pub on_wire: bool,
    pub request_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
    #[serde(default)]
    pub first_seen_revision: u64,
    pub last_seen_revision: u64,
    pub last_seen_at_ms: u64,
    #[serde(default)]
    pub last_body_len: u64,
    /// Consecutive requests on this `(method, vector, role)` returning the same status
    /// and near-identical body length (`<= 4` bytes delta).
    #[serde(default)]
    pub same_outcome_streak: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointVectorCoverage {
    /// `""` is the plain path; other keys are `param:<name>` or `op:<operation>`.
    pub roles: BTreeMap<String, EndpointRoleOutcome>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointMethodCoverage {
    pub vectors: BTreeMap<String, EndpointVectorCoverage>,
    pub request_count: u32,
    pub last_status: Option<u16>,
    /// Distinct status codes seen, capped.
    pub statuses: Vec<u16>,
}

/// Coverage of one `origin + path_template`, with methods as children and a
/// role matrix per vector. The planner reads it to see what has never been
/// requested and what has only been exercised under a single identity.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointCoverageNode {
    pub key: String,
    pub origin: String,
    /// All in-scope origins associated with this `path_template` when aggregated (`#87`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
    pub path_template: String,
    pub first_seen_revision: u64,
    pub last_seen_revision: u64,
    /// `"*"` holds routes that are only known from a bundle or route list.
    pub methods: BTreeMap<String, EndpointMethodCoverage>,
    /// `runtime`, `proxy`, `script`, `discovered`.
    pub provenance: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub intent_ids: BTreeSet<String>,
    /// Ledger revisions of `EndpointsObserved` discovery batches that registered `Discovered`
    /// entries on this node (`#89`). Companion aggregation only pairs nodes sharing a discovery
    /// batch on a compatible host family, never collapsing unrelated hosts across a Case.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub discovery_revisions: BTreeSet<u64>,
    pub denied_attempts: u32,
}

impl EndpointCoverageNode {
    /// Method `"*"` marks a route that is known but was never requested.
    pub const DISCOVERED_METHOD: &'static str = "*";

    /// True once any real (non-denied, non-discovered) request left for `method`.
    pub fn method_probed(&self, method: &str) -> bool {
        if method == Self::DISCOVERED_METHOD {
            return false;
        }
        self.methods.get(method).is_some_and(|coverage| {
            coverage.vectors.values().any(|vector| {
                vector.roles.values().any(|outcome| {
                    !matches!(
                        outcome.signal,
                        EndpointSignal::Denied
                            | EndpointSignal::NeedsApproval
                            | EndpointSignal::Discovered
                    )
                })
            })
        })
    }

    /// True once a real request left for `method` and received a substantive (non-`Soft404`,
    /// non-`TransportError`) response (`#89`). An SPA `Soft404` fallback on a frontend origin
    /// must never clear `Discovered` endpoints on a companion API origin.
    pub fn method_probed_substantively(&self, method: &str) -> bool {
        if method == Self::DISCOVERED_METHOD {
            return false;
        }
        self.methods.get(method).is_some_and(|coverage| {
            coverage.vectors.values().any(|vector| {
                vector.roles.values().any(|outcome| {
                    !matches!(
                        outcome.signal,
                        EndpointSignal::Denied
                            | EndpointSignal::NeedsApproval
                            | EndpointSignal::Discovered
                            | EndpointSignal::Soft404
                            | EndpointSignal::Soft500
                            | EndpointSignal::TransportError
                    )
                })
            })
        })
    }

    /// True once any method on this node has received a substantive (non-`Soft404`,
    /// non-`TransportError`) response (`#89`).
    pub fn probed_substantively(&self) -> bool {
        self.methods
            .keys()
            .any(|method| self.method_probed_substantively(method))
    }

    /// Concrete HTTP methods known from frontend bundles / contracts that have never
    /// been requested yet (and were not denied by operator policy/bans).
    /// A `GET 404` on the same path template never hides an unprobed `DELETE`/`PATCH`/`PUT`.
    pub fn unprobed_methods(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (method, coverage) in &self.methods {
            if method == Self::DISCOVERED_METHOD || self.method_probed(method) {
                continue;
            }
            let has_discovered = coverage.vectors.values().any(|vector| {
                vector
                    .roles
                    .values()
                    .any(|outcome| outcome.signal == EndpointSignal::Discovered)
            });
            let any_denied = coverage.vectors.values().any(|vector| {
                vector
                    .roles
                    .values()
                    .any(|outcome| outcome.signal == EndpointSignal::Denied)
            });
            if has_discovered && !any_denied {
                out.push(method.clone());
            }
        }
        out
    }

    /// True once any request actually left for this endpoint. A refusal or static
    /// discovery is not a request: an endpoint that was only ever denied or discovered is unprobed.
    pub fn probed(&self) -> bool {
        self.methods.keys().any(|method| self.method_probed(method))
    }

    /// Known, never requested, and not under an operator ban: exactly the endpoints a
    /// planner should still schedule.
    pub fn unprobed(&self) -> bool {
        !self.probed() && self.denied_attempts == 0
    }

    /// True when every request was self-reported by a script (never seen on the wire).
    pub fn self_reported_only(&self) -> bool {
        let mut saw_any = false;
        for (method, coverage) in &self.methods {
            if method == Self::DISCOVERED_METHOD {
                continue;
            }
            for vector in coverage.vectors.values() {
                for role in vector.roles.values() {
                    if role.request_count > 0
                        && !matches!(
                            role.signal,
                            EndpointSignal::Denied
                                | EndpointSignal::NeedsApproval
                                | EndpointSignal::Discovered
                        )
                    {
                        saw_any = true;
                        if role.on_wire {
                            return false;
                        }
                    }
                }
            }
        }
        saw_any
    }

    /// Vectors that returned `Allowed` for exactly one authenticated role: the
    /// cross-role (IDOR/BOLA) comparison has never been made.
    pub fn single_role_vectors(&self) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for (method, coverage) in &self.methods {
            if method == Self::DISCOVERED_METHOD {
                continue;
            }
            for (vector, vc) in &coverage.vectors {
                let allowed: Vec<&str> = vc
                    .roles
                    .iter()
                    .filter(|(role, outcome)| {
                        outcome.signal == EndpointSignal::Allowed && !is_synthetic_role(role)
                    })
                    .map(|(role, _)| role.as_str())
                    .collect();
                let tried = vc
                    .roles
                    .iter()
                    .filter(|(role, outcome)| {
                        !is_synthetic_role(role)
                            && !matches!(
                                outcome.signal,
                                EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::TransportError
                                    | EndpointSignal::Discovered
                            )
                    })
                    .count();
                if !allowed.is_empty() && tried < 2 {
                    out.push((method.clone(), vector.clone(), allowed.join("+")));
                }
            }
        }
        out
    }
}

/// `none`, `verifier`, `proxy`, and `operator` are not identities from the credential vault.
pub fn is_synthetic_role(role: &str) -> bool {
    matches!(
        role,
        "none" | "verifier" | "proxy" | "operator" | "discovered"
    )
}

/// Cap on distinct endpoints tracked per Case.
pub const MAX_ENDPOINT_NODES: usize = 4096;
/// Cap on self-reported (`on_wire = false`) endpoints so directory brute-force receipts
/// can never starve on-wire endpoint observations (`#55.3`).
pub const MAX_SELF_REPORTED_ENDPOINT_NODES: usize = 1024;
/// Cap on observations carried by one `EndpointsObserved` event.
pub const MAX_ENDPOINT_OBSERVATIONS_PER_EVENT: usize = 500;
pub(crate) const MAX_ENDPOINT_VECTORS_PER_METHOD: usize = 32;
pub(crate) const MAX_ENDPOINT_ROLES_PER_VECTOR: usize = 32;
pub(crate) const MAX_ENDPOINT_STATUSES: usize = 12;
pub(crate) const MAX_ENDPOINT_INTENTS: usize = 16;

/// True for static assets (scripts, images, fonts, maps). They are fetched constantly
/// while mapping a site and would bury the API endpoints the ledger exists to track.
pub fn is_static_asset_path(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or("");
    let Some((_, ext)) = last.rsplit_once('.') else {
        return false;
    };
    if last.len() - ext.len() <= 1 {
        return false;
    }
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "mjs"
            | "css"
            | "map"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "ico"
            | "webp"
            | "avif"
            | "bmp"
            | "woff"
            | "woff2"
            | "ttf"
            | "eot"
            | "otf"
            | "mp3"
            | "mp4"
            | "webm"
            | "wasm"
            | "zip"
            | "gz"
            | "tgz"
            | "rar"
            | "7z"
            | "jar"
            | "class"
            | "pdf"
    )
}

/// Collapse object identifiers so `/orders/1002` and `/orders/1003` are one endpoint.
/// Numeric, long hex, UUID, and long opaque segments become `{id}`; words stay.
pub fn endpoint_path_template(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment_is_identifier(segment) {
                "{id}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn segment_is_identifier(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    // Route template parameter syntax from frontend bundles or OpenAPI specs
    // (e.g. `:projectId`, `{id}`, `${projectId}`) unifies onto `{id}`.
    if (segment.starts_with(':')
        && segment.len() > 1
        && segment[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        || (segment.starts_with('{') && segment.ends_with('}') && segment.len() > 2)
        || (segment.starts_with("${") && segment.ends_with('}') && segment.len() > 3)
    {
        return true;
    }
    let bytes = segment.as_bytes();
    if bytes.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if bytes.len() == 36
        && bytes.iter().filter(|b| **b == b'-').count() == 4
        && bytes.iter().all(|b| b.is_ascii_hexdigit() || *b == b'-')
    {
        return true;
    }
    if bytes.len() >= 8
        && bytes.iter().all(|b| b.is_ascii_hexdigit())
        && bytes.iter().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    bytes.len() >= 20
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && bytes.iter().any(|b| b.is_ascii_digit())
}

fn is_id_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("id")
        || lower.ends_with("_no")
        || lower.ends_with("number")
        || lower.ends_with("_num")
        || lower.ends_with("code")
        || lower.ends_with("_sn")
        || lower.ends_with("uid")
}

/// Name of the GraphQL operation a JSON request body carries (`operationName`, else
/// the first root field of the document), prefixed for mutations and subscriptions.
pub fn graphql_root_field(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let document = value.get("query").and_then(|s| s.as_str())?.trim();
    if let Some(name) = value
        .get("operationName")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(name.to_string());
    }
    let (kind, rest) = if let Some(r) = document.strip_prefix("mutation") {
        ("mutation", r)
    } else if let Some(r) = document.strip_prefix("subscription") {
        ("subscription", r)
    } else if let Some(r) = document.strip_prefix("query") {
        ("query", r)
    } else {
        ("", document)
    };
    let after_brace = rest.split_once('{').map(|(_, r)| r).unwrap_or(rest);
    let field: String = after_brace
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if field.is_empty() || field == "__typename" {
        return None;
    }
    Some(if kind.is_empty() || kind == "query" {
        field
    } else {
        format!("{kind} {field}")
    })
}

/// What is worth testing separately on a path: a GraphQL operation, or an id-bearing
/// query parameter. Empty when the path alone is the unit.
pub fn endpoint_vector(path: &str, query: &str, body: Option<&str>) -> String {
    if path.to_ascii_lowercase().contains("graphql") {
        if let Some(op) = body.and_then(graphql_root_field) {
            return format!("op:{op}");
        }
        if body.is_some_and(|b| b.trim_start().starts_with('{')) {
            return "op:anonymous".into();
        }
    }
    let mut names: Vec<&str> = query
        .split('&')
        .filter_map(|pair| pair.split_once('=').map(|(k, _)| k))
        .filter(|k| is_id_param(k))
        .collect();
    names.sort_unstable();
    names
        .first()
        .map(|k| format!("param:{k}"))
        .unwrap_or_default()
}

/// Gen-4 workspace tool crystallization: a reusable helper script/parser/signer
/// written by an agent for this Case and broadcast so all workers & verifiers
/// can invoke it immediately without re-deriving target mechanics.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CrystallizedTool {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Relative path inside `workspace/tools/` (no `..` or absolute paths).
    pub entrypoint: String,
    /// BLAKE3 hash of the script/binary content stored in `artifacts/`.
    pub content_hash: String,
    pub usage: String,
    pub created_by: String,
    pub created_at_ms: u64,
    #[serde(default)]
    pub verified: bool,
    /// Optional Intent ID where this tool was originally crystallized (`#91` quota & reuse tracking).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_intent_id: Option<String>,
    /// Number of cross-Intent reuses folded from the execution ledger (`#91`).
    #[serde(default)]
    pub usage_count: u32,
}

impl CrystallizedTool {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "crystallized tool id is invalid")?;
        ensure(
            valid_text(&self.name, 128),
            "crystallized tool name is invalid",
        )?;
        ensure(
            valid_text(&self.description, MAX_SUMMARY_BYTES),
            "crystallized tool description is invalid",
        )?;
        ensure(
            valid_text(&self.entrypoint, 256)
                && !self.entrypoint.starts_with('/')
                && !self.entrypoint.contains("..")
                && !self.entrypoint.contains('\\'),
            "crystallized tool entrypoint must be a safe relative path",
        )?;
        ensure(
            valid_hash(&self.content_hash),
            "crystallized tool content_hash must be 64 hex chars",
        )?;
        ensure(
            valid_text(&self.usage, MAX_TEXT_BYTES),
            "crystallized tool usage is invalid",
        )?;
        Ok(())
    }
}

/// Operator resolution for a risk-gated action.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ApprovalDecision {
    ApprovedOnce,
    ApprovedPattern { pattern: String },
    Denied { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Resolved { decision: ApprovalDecision },
}

/// Risk Gate #1 record pushed to the operator when a runtime action hits `Approve`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub id: String,
    pub execution_id: String,
    pub actor: ActorRole,
    pub actor_id: String,
    pub action_class: RiskActionClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pattern_key: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_artifact_hash: Option<String>,
    pub requested_at_ms: u64,
    pub status: ApprovalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_note: Option<String>,
}

impl ApprovalRequest {
    /// Canonical pattern key (`<METHOD> <URL>` or command preview) used for wildcard pattern
    /// matching and live sibling auto-drain (`#100` Item 1). Falls back cleanly on historical
    /// ledgers where `pattern_key` was omitted.
    pub fn effective_pattern_key(&self) -> &str {
        if !self.pattern_key.is_empty() {
            return &self.pattern_key;
        }
        let s = self.summary.trim();
        s.strip_prefix("verification replay ")
            .or_else(|| s.strip_prefix("redirect hop "))
            .unwrap_or(s)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    Operator,
    Lead,
    System,
}

/// Interactive conversation / mid-run steering message recorded on the Case timeline.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: String,
    pub role: ChatRole,
    pub content: String,
    /// True when the operator injected mid-run steering guidance.
    #[serde(default)]
    pub steering: bool,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub artifact_hashes: BTreeSet<String>,
}

/// Single HTTP step inside a 2..=4 step stateful `VerificationSpec::HttpSequence` (`#88`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HttpSequenceStep {
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_profile: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_status",
        alias = "status"
    )]
    pub expect_status: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_body_contains",
        alias = "body_contains"
    )]
    pub expect_body_contains: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_body_not_contains",
        alias = "body_not_contains"
    )]
    pub expect_body_not_contains: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_header_contains",
        alias = "header_contains"
    )]
    pub expect_header_contains: Option<String>,
    /// Optional JSON pointers (`var_name -> "/id"`) extracted from this step's JSON response
    /// and interpolated via `{{var_name}}` or `{{step0.var_name}}` in later steps (`#88`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extract_json_pointers: BTreeMap<String, String>,
}

/// Replace `{{var}}` placeholders in an `HttpSequence` step URL with a safe token for URL
/// syntax and origin/host validation (`#88`).
pub fn sanitize_sequence_template_url(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        if let Some(close) = after.find("}}") {
            out.push_str("placeholder");
            rest = &after[close + 2..];
        } else {
            out.push_str("{{");
            rest = after;
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Multi-domain, reproducible verification contract required for Truth Gate #2.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerificationSpec {
    /// HTTP/API request replay with positive assertion and optional negative control.
    HttpReplay {
        method: String,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_status",
            alias = "status"
        )]
        expect_status: Option<u16>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_body_contains",
            alias = "body_contains"
        )]
        expect_body_contains: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_header_contains",
            alias = "header_contains"
        )]
        expect_header_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_method: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        negative_control_headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_body: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_must_not_contain: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_must_not_contain_header: Option<String>,
        /// Optional declaration of where the target object identifier lives in `url` (`#87`),
        /// e.g. `"path:2"`, `"path:-1"`, or `"query:orgId"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        object_id_location: Option<String>,
        /// Optional non-existent sentinel object identifier of the same shape as the original ID (`#87`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sentinel_object_id: Option<String>,
    },
    /// Multi-step stateful HTTP sequence (`2..=4` steps, e.g. `Before -> Attack -> After`)
    /// for deterministic write/delete/single-use access-control and state-machine verification (`#88`).
    HttpSequence { steps: Vec<HttpSequenceStep> },
    /// Deterministic sandbox PoC script or command (binary, reverse, crypto, protocol, mobile, multi-step Web).
    #[serde(rename = "command_poc")]
    CommandPoC {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_exit_code"
        )]
        expect_exit_code: Option<i32>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_stdout_contains",
            alias = "stdout_contains"
        )]
        expect_stdout_contains: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_stderr_contains",
            alias = "stderr_contains"
        )]
        expect_stderr_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        script_artifact_hash: Option<String>,
        #[serde(default = "default_poc_timeout")]
        timeout_secs: u64,
    },
    /// Interactive browser verification (DOM/cookie/XSS/CSRF/auth flow).
    BrowserCheck {
        #[serde(alias = "url")]
        start_url: String,
        #[serde(default)]
        steps: Vec<String>,
        #[serde(
            default,
            alias = "expected_dom_or_cookie",
            alias = "expect_dom_contains"
        )]
        expect_dom_or_cookie: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_cookie_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_dialog_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_profile: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence_artifact_hash: Option<String>,
    },
    /// White-box static source code / dataflow proof (with optional test harness command).
    StaticCodeProof {
        repo_target_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
        file_path: String,
        start_line: u32,
        end_line: u32,
        dataflow_summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        harness_command: Option<String>,
    },
    /// Crash / sanitizer / debugger trace with deterministic reproducer seed.
    CrashTrace {
        binary_target_id: String,
        input_artifact_hash: String,
        runner_command: String,
        expected_signal_or_sanitizer: String,
    },
}

fn default_poc_timeout() -> u64 {
    60
}

impl VerificationSpec {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::HttpReplay {
                method,
                url,
                expect_status,
                expect_body_contains,
                expect_header_contains,
                object_id_location,
                sentinel_object_id,
                ..
            } => {
                ensure(
                    matches!(
                        method.as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                    ),
                    "http_replay method is unsupported",
                )?;
                let parsed = Url::parse(url)
                    .map_err(|_| crate::Error::Denied("http_replay url is invalid".into()))?;
                ensure(
                    matches!(parsed.scheme(), "http" | "https"),
                    "http_replay url must be http or https",
                )?;
                ensure(
                    expect_status.is_some()
                        || expect_body_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty())
                        || expect_header_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty()),
                    "http_replay must specify expect_status, expect_body_contains, or expect_header_contains",
                )?;
                if let Some(loc) = object_id_location {
                    let t = loc.trim();
                    ensure(
                        !t.is_empty() && t.len() <= 128,
                        "http_replay object_id_location must be 1..=128 bytes when set",
                    )?;
                }
                if let Some(sid) = sentinel_object_id {
                    let t = sid.trim();
                    ensure(
                        !t.is_empty() && t.len() <= 256 && !t.chars().any(char::is_whitespace),
                        "http_replay sentinel_object_id must be 1..=256 non-whitespace bytes when set",
                    )?;
                }
            }
            Self::HttpSequence { steps } => {
                ensure(
                    (2..=4).contains(&steps.len()),
                    "http_sequence requires between 2 and 4 steps",
                )?;
                for (idx, step) in steps.iter().enumerate() {
                    ensure(
                        matches!(
                            step.method.as_str(),
                            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                        ),
                        format!("http_sequence step {idx} method is unsupported"),
                    )?;
                    let sanitized_url = sanitize_sequence_template_url(&step.url);
                    let parsed = Url::parse(&sanitized_url).map_err(|_| {
                        crate::Error::Denied(format!("http_sequence step {idx} url is invalid"))
                    })?;
                    ensure(
                        matches!(parsed.scheme(), "http" | "https"),
                        format!("http_sequence step {idx} url must be http or https"),
                    )?;
                    for (var_name, ptr) in &step.extract_json_pointers {
                        ensure(
                            !var_name.is_empty()
                                && var_name.len() <= 64
                                && var_name
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                            format!(
                                "http_sequence step {idx} extract_json_pointers variable '{var_name}' must be 1..=64 ASCII identifier chars"
                            ),
                        )?;
                        ensure(
                            !ptr.trim().is_empty() && ptr.len() <= 256,
                            format!(
                                "http_sequence step {idx} extract_json_pointers pointer for '{var_name}' must be 1..=256 bytes"
                            ),
                        )?;
                    }
                }
                let last = steps.last().expect("2..=4 steps checked above");
                ensure(
                    last.expect_status.is_some()
                        || last
                            .expect_body_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty())
                        || last
                            .expect_body_not_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty())
                        || last
                            .expect_header_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty()),
                    "http_sequence final step must specify at least one observable assertion (expect_status, expect_body_contains, expect_body_not_contains, or expect_header_contains)",
                )?;
            }
            Self::CommandPoC {
                command,
                expect_exit_code,
                expect_stdout_contains,
                expect_stderr_contains,
                script_artifact_hash,
                timeout_secs,
                ..
            } => {
                ensure(valid_text(command, 512), "command_poc command is invalid")?;
                ensure(
                    (1..=600).contains(timeout_secs),
                    "command_poc timeout_secs must be in 1..=600",
                )?;
                ensure(
                    expect_exit_code.is_some()
                        || expect_stdout_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty())
                        || expect_stderr_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty()),
                    "command_poc must specify at least one observable assertion (exit code, stdout, or stderr)",
                )?;
                if let Some(h) = script_artifact_hash {
                    ensure(
                        valid_hash(h),
                        "command_poc script_artifact_hash is malformed",
                    )?;
                }
            }
            Self::BrowserCheck {
                start_url,
                steps,
                expect_dom_or_cookie,
                expect_cookie_contains,
                expect_dialog_contains,
                evidence_artifact_hash,
                ..
            } => {
                let parsed = Url::parse(start_url).map_err(|_| {
                    crate::Error::Denied("browser_check start_url is invalid".into())
                })?;
                ensure(
                    matches!(parsed.scheme(), "http" | "https"),
                    "browser_check start_url must be http or https",
                )?;
                ensure(
                    !steps.is_empty() && steps.len() <= 32,
                    "browser_check needs 1..=32 steps",
                )?;
                let has_dom = valid_text(expect_dom_or_cookie, MAX_SUMMARY_BYTES);
                let has_cookie = expect_cookie_contains
                    .as_deref()
                    .is_some_and(|s| valid_text(s, MAX_SUMMARY_BYTES));
                let has_dialog = expect_dialog_contains
                    .as_deref()
                    .is_some_and(|s| valid_text(s, MAX_SUMMARY_BYTES));
                ensure(
                    has_dom || has_cookie || has_dialog,
                    "browser_check expectation is invalid",
                )?;
                if !expect_dom_or_cookie.is_empty() {
                    ensure(has_dom, "browser_check expect_dom_or_cookie is invalid")?;
                }
                if let Some(c) = expect_cookie_contains {
                    ensure(
                        valid_text(c, MAX_SUMMARY_BYTES),
                        "browser_check expect_cookie_contains is invalid",
                    )?;
                }
                if let Some(d) = expect_dialog_contains {
                    ensure(
                        valid_text(d, MAX_SUMMARY_BYTES),
                        "browser_check expect_dialog_contains is invalid",
                    )?;
                }
                if let Some(h) = evidence_artifact_hash {
                    ensure(
                        valid_hash(h),
                        "browser_check evidence_artifact_hash is malformed",
                    )?;
                }
            }
            Self::StaticCodeProof {
                repo_target_id,
                file_path,
                start_line,
                end_line,
                dataflow_summary,
                ..
            } => {
                ensure(
                    valid_id(repo_target_id),
                    "static_code_proof repo_target_id is invalid",
                )?;
                ensure(
                    valid_text(file_path, 512) && !file_path.contains(".."),
                    "static_code_proof file_path is invalid",
                )?;
                ensure(
                    *start_line >= 1 && *end_line >= *start_line,
                    "static_code_proof line range is invalid",
                )?;
                ensure(
                    valid_text(dataflow_summary, MAX_TEXT_BYTES),
                    "static_code_proof dataflow_summary is invalid",
                )?;
            }
            Self::CrashTrace {
                binary_target_id,
                input_artifact_hash,
                runner_command,
                expected_signal_or_sanitizer,
            } => {
                ensure(
                    valid_id(binary_target_id),
                    "crash_trace binary_target_id is invalid",
                )?;
                ensure(
                    valid_hash(input_artifact_hash),
                    "crash_trace input_artifact_hash must be 64 hex chars",
                )?;
                ensure(
                    valid_text(runner_command, 512),
                    "crash_trace runner_command is invalid",
                )?;
                ensure(
                    valid_text(expected_signal_or_sanitizer, 256),
                    "crash_trace expected_signal_or_sanitizer is invalid",
                )?;
            }
        }
        Ok(())
    }

    /// Deterministic BLAKE3 digest of this verification specification so `FindingVerified`
    /// receipts are cryptographically bound to the exact contract that was replayed (`#47.1`).
    pub fn canonical_hash(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        blake3::hash(&bytes).to_hex().to_string()
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    Verified,
    Falsified,
    Inconclusive,
    /// Tier 2 blind judge found strong genuine vulnerability evidence in the original wire capture
    /// while Tier 1 static replay failed (e.g. single-use token `409`/`404` or full-table leak);
    /// preserves `Candidate` / `Unverified` status and routes `repair_hint` to `Curator`/Worker
    /// to rewrite into a self-contained spec (`#88`).
    NeedsRepair,
}

/// Independent verification receipt produced by `ActorRole::Verifier` (or `Operator`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct VerificationReceipt {
    pub id: String,
    pub finding_id: String,
    pub verifier_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_model: Option<String>,
    /// Optional BLAKE3 digest of `VerificationSpec` replayed by `Verifier` (`serde(default)`
    /// for backward replay of historical ledgers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_hash: Option<String>,
    pub outcome: VerificationOutcome,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_hint: Option<String>,
    pub artifact_hashes: BTreeSet<String>,
    pub verified_at_ms: u64,
}

/// Comprehensive cross-domain security vulnerability taxonomy.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingClass {
    WebApi,
    BrokenAccessControl,
    AuthenticationBypass,
    Injection,
    ServerSideRequestForgery,
    CrossSiteScripting,
    RemoteCodeExecution,
    MemoryCorruption,
    CryptoProtocol,
    BusinessLogicFlaw,
    CodeSupplyChain,
    CloudInfraMisconfig,
    MobileFirmware,
    PrivilegeEscalation,
    SensitiveDataExposure,
    Custom,
}

#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum SeverityCandidate {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl SeverityCandidate {
    /// Monotonic severity rank (`Info = 1` .. `Critical = 5`) so escalation checks
    /// (`next.severity_rank() > current.severity_rank()`) never confuse enum variant order.
    pub fn severity_rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }

    pub fn from_rank(rank: u8) -> Self {
        match rank {
            0 | 1 => Self::Info,
            2 => Self::Low,
            3 => Self::Medium,
            4 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// Root-cause remediation granularity under the Single-Fix Principle (`#84`).
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingGranularity {
    OriginConfig,
    NamespacePolicy,
    SharedAsset,
    #[default]
    EndpointLogic,
}

/// Maximum number of child instances attached to a single root-cause `Finding` (`#84`).
pub const MAX_FINDING_INSTANCES: usize = MAX_ARTIFACT_REFS;
/// Maximum number of artifact hashes per `FindingInstance`.
pub const MAX_INSTANCE_ARTIFACTS: usize = 16;
/// Maximum UTF-8 byte length of `root_cause_key`.
pub const MAX_ROOT_CAUSE_KEY_BYTES: usize = 256;

/// Independent Truth Gate #2 verification state per child `FindingInstance` (`#84`).
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum InstanceVerificationStatus {
    #[default]
    Unverified,
    Verified,
    Falsified,
    NeedsRepair,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Affected symptom/route instance consolidated under a root-cause `Finding` (`#84`, `#98`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FindingInstance {
    pub id: String,
    pub location: String,
    pub symptom: String,
    pub artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationSpec>,
    #[serde(default)]
    pub status: InstanceVerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_candidate: Option<SeverityCandidate>,
    pub proposed_by: String,
    #[serde(default)]
    pub proposed_at_revision: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub proposed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifications: Vec<VerificationReceipt>,
}

/// Structured classification of a deprioritized, deferred, or stalled testing direction (`#99`).
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum DeferralKind {
    #[default]
    Deprioritized,
    Deferred,
    Stalled,
}

impl DeferralKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deprioritized => "deprioritized",
            Self::Deferred => "deferred",
            Self::Stalled => "stalled",
        }
    }

    pub fn zh_label(self) -> &'static str {
        match self {
            Self::Deprioritized => "优先级降级",
            Self::Deferred => "暂缓推迟",
            Self::Stalled => "长期停摆待确认",
        }
    }
}

/// Ledger-tracked record of a testing direction explicitly deprioritized/deferred by an agent
/// or flagged by the runtime stall watchdog (`#99`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DeferredDirection {
    pub id: String,
    pub workstream: String,
    #[serde(default)]
    pub kind: DeferralKind,
    pub reason: String,
    pub affected_scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_intent_ids: Vec<String>,
    pub actor: ActorRole,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub resolved: bool,
}

impl DeferredDirection {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "deferred direction id is invalid")?;
        ensure(
            valid_text(&self.workstream, 256),
            "deferred direction workstream must be non-empty and <= 256 bytes",
        )?;
        ensure(
            valid_text(&self.reason, MAX_SUMMARY_BYTES),
            "deferred direction reason must be non-empty and <= 512 bytes",
        )?;
        ensure(
            valid_text(&self.affected_scope, MAX_SUMMARY_BYTES),
            "deferred direction affected_scope must be non-empty and <= 512 bytes",
        )?;
        ensure(
            self.related_intent_ids.len() <= 128,
            "deferred direction related_intent_ids exceeds 128 limit",
        )?;
        for iid in &self.related_intent_ids {
            ensure(
                valid_id(iid),
                "deferred direction related intent id is invalid",
            )?;
        }
        Ok(())
    }
}

impl FindingInstance {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "finding instance id is invalid")?;
        ensure(
            valid_text(&self.location, 256),
            "finding instance location is invalid",
        )?;
        ensure(
            valid_text(&self.symptom, MAX_SUMMARY_BYTES),
            "finding instance symptom is invalid",
        )?;
        ensure(
            !self.artifact_hashes.is_empty()
                && self.artifact_hashes.len() <= MAX_INSTANCE_ARTIFACTS,
            "finding instance must cite between 1 and 16 captured artifact hashes",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "finding instance artifact hash is malformed")?;
        }
        if let Some(ref spec) = self.verification {
            spec.validate()?;
        }
        ensure(
            valid_text(&self.proposed_by, crate::MAX_ID_BYTES),
            "finding instance proposed_by is invalid",
        )?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Candidate,
    Verified,
    Signed,
    Rejected,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FindingSignoff {
    pub approved: bool,
    pub reason: String,
    pub signed_at_revision: u64,
    pub signed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
}

/// Editorial / deduplication / verification-repair patch emitted by `Curator`, `Lead`, or `Operator`
/// while strictly preserving Truth Gate #2 (`Curator`/`Lead` can never self-mark `Verified` or `Signed`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FindingCurationPatch {
    pub finding_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<FindingClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_candidate: Option<SeverityCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub add_artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub add_primitive_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granularity: Option<FindingGranularity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appends_to: Option<String>,
}

/// Evidence-bound security finding passing through `Candidate -> Verified -> Signed`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub class: FindingClass,
    pub severity_candidate: SeverityCandidate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    pub target: String,
    pub summary: String,
    pub impact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(default)]
    pub primitive_ids: BTreeSet<String>,
    pub artifact_hashes: BTreeSet<String>,
    pub verification: VerificationSpec,
    pub status: FindingStatus,
    pub proposed_by: String,
    pub proposed_at_revision: u64,
    #[serde(default)]
    pub verifications: Vec<VerificationReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signoff: Option<FindingSignoff>,
    #[serde(default)]
    pub granularity: FindingGranularity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appends_to: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<FindingInstance>,
    /// Pre-escalation parent `severity_candidate` so `FindingInstanceDetached` can accurately
    /// recompute severity when an escalating child instance is detached (`#84` Review #8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_severity_candidate: Option<SeverityCandidate>,
}

impl Finding {
    pub fn validate_proposal(&self) -> Result<()> {
        ensure(valid_id(&self.id), "finding id is invalid")?;
        ensure(valid_text(&self.title, 256), "finding title is invalid")?;
        ensure(valid_text(&self.target, 256), "finding target is invalid")?;
        ensure(
            valid_text(&self.summary, MAX_TEXT_BYTES),
            "finding summary is invalid",
        )?;
        ensure(
            valid_text(&self.impact, MAX_TEXT_BYTES),
            "finding impact is invalid",
        )?;
        ensure(
            !self.artifact_hashes.is_empty() && self.artifact_hashes.len() <= MAX_ARTIFACT_REFS,
            "finding must cite between 1 and 64 captured artifact hashes",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "finding artifact hash is malformed")?;
        }
        self.verification.validate()?;
        if let Some(ref key) = self.root_cause_key {
            let single_origin = extract_single_finding_origin(self);
            if self.granularity != FindingGranularity::EndpointLogic {
                ensure(
                    single_origin.is_some(),
                    "root_cause_key requires a single concrete Web Origin target",
                )?;
            }
            validate_root_cause_key(key, Some(self.granularity), single_origin.as_deref())?;
        }
        if let Some(ref parent_id) = self.appends_to {
            ensure(
                valid_id(parent_id) && parent_id != &self.id,
                "finding appends_to is invalid",
            )?;
        }
        ensure(
            self.instances.len() <= MAX_FINDING_INSTANCES,
            "finding instances exceed maximum limit of 64",
        )?;
        let mut seen_inst_ids = BTreeSet::new();
        for inst in &self.instances {
            inst.validate()?;
            ensure(
                seen_inst_ids.insert(inst.id.as_str()),
                "finding contains duplicate instance id",
            )?;
        }
        Ok(())
    }

    /// When `self.status == FindingStatus::Candidate`, returns `Some(spec_hash)` iff the latest
    /// verification receipt is absent or does not match `self.verification.canonical_hash()` (`#101`).
    pub fn needs_verification_for_current_spec(&self) -> Option<String> {
        if self.status != FindingStatus::Candidate {
            return None;
        }
        let h = self.verification.canonical_hash();
        let already_verified = self
            .verifications
            .last()
            .is_some_and(|last| last.verification_hash.as_deref() == Some(h.as_str()));
        (!already_verified).then_some(h)
    }

    /// Returns `(instance_id, spec_hash)` for every non-`Verified` child instance carrying a
    /// `VerificationSpec` whose latest receipt is absent or does not match `spec.canonical_hash()`,
    /// provided the parent finding is neither `Rejected` nor `Signed` (`#101`).
    pub fn instances_needing_verification(&self) -> Vec<(String, String)> {
        if matches!(self.status, FindingStatus::Rejected | FindingStatus::Signed) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for inst in &self.instances {
            if inst.status != InstanceVerificationStatus::Verified
                && let Some(ref spec) = inst.verification
            {
                let h = spec.canonical_hash();
                let already_verified = inst
                    .verifications
                    .last()
                    .is_some_and(|last| last.verification_hash.as_deref() == Some(h.as_str()));
                if !already_verified {
                    out.push((inst.id.clone(), h));
                }
            }
        }
        out
    }
}

/// True when `raw_target` is a wildcard, bare path, or non-Web target prefix (`org:`, `cidr:`,
/// `repo:`, `binary:`, `lab:`, `container:`) that must NEVER participate in cross-path auto-merge.
pub fn is_non_concrete_origin_target(raw_target: &str) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed.starts_with("*.")
        || trimmed.starts_with('/')
        || trimmed.contains('*')
    {
        return true;
    }
    let lc = trimmed.to_ascii_lowercase();
    for prefix in [
        "org:",
        "cidr:",
        "repo:",
        "binary:",
        "lab:",
        "container:",
        "host:",
    ] {
        if lc.starts_with(prefix) {
            return true;
        }
    }
    false
}

/// Parse a single `http://` or `https://` URL and normalize its Web Origin as
/// `scheme://host[:non_default_port]` (lowercased scheme/ASCII host, punycode IDN,
/// bracketed IPv6, omitting default ports `http:80` and `https:443`).
pub fn normalize_web_origin_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed.contains(',')
        || trimmed.contains(';')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() || host.contains('*') {
        return None;
    }
    Some(match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    })
}

fn split_target_tokens(raw_target: &str) -> Vec<&str> {
    raw_target
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Extract all normalized `scheme://host[:non_default_port]` Web Origins referenced by a `Finding`.
/// Returns an empty set when `target` is `*`, a bare path, `org:`/`cidr:`/`repo:`/`binary:`, or an
/// ambiguous unschemed multi-target list such as `"a.com,b.com"`.
pub fn extract_finding_origins(f: &Finding) -> BTreeSet<String> {
    if is_non_concrete_origin_target(&f.target) {
        return BTreeSet::new();
    }
    let tokens = split_target_tokens(&f.target);
    if tokens.is_empty() {
        return BTreeSet::new();
    }
    if tokens.len() > 1 {
        let mut origins = BTreeSet::new();
        for tok in tokens {
            if is_non_concrete_origin_target(tok) {
                return BTreeSet::new();
            }
            let Some(orig) = normalize_web_origin_url(tok) else {
                // Multi-target without explicit `http(s)://` per token (e.g. `"a.com,b.com"`):
                // never fall back to `f.verification`'s single URL!
                return BTreeSet::new();
            };
            origins.insert(orig);
        }
        return origins;
    }

    let tok = tokens[0];
    if let Some(orig) = normalize_web_origin_url(tok) {
        return BTreeSet::from([orig]);
    }

    // Single bare `host` or `host:port` token: resolve scheme/origin from `f.verification` ONLY if
    // the verification URL's host and port match `tok` unambiguously.
    let seq_first_sanitized = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps
            .first()
            .map(|s| sanitize_sequence_template_url(&s.url)),
        _ => None,
    };
    let ver_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::HttpSequence { .. } => seq_first_sanitized.as_deref(),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    };
    let Some(u_str) = ver_url else {
        return BTreeSet::new();
    };
    let Some(ver_origin) = normalize_web_origin_url(u_str) else {
        return BTreeSet::new();
    };
    let Ok(parsed_ver) = Url::parse(u_str) else {
        return BTreeSet::new();
    };
    let Ok(probe_tok) = Url::parse(&format!("http://{tok}")) else {
        return BTreeSet::new();
    };
    if !probe_tok.path().trim_matches('/').is_empty()
        || probe_tok.query().is_some()
        || probe_tok.fragment().is_some()
    {
        return BTreeSet::new();
    }
    if probe_tok.host_str() != parsed_ver.host_str() {
        return BTreeSet::new();
    }
    // Check explicit `:port` in `tok` (account for `http://host:80` where `probe_tok.port()` is None).
    let tok_has_explicit_port = if tok.starts_with('[') {
        tok.contains("]:")
    } else {
        tok.contains(':')
    };
    if tok_has_explicit_port {
        let tok_port = probe_tok.port_or_known_default();
        if tok_port != parsed_ver.port_or_known_default() {
            return BTreeSet::new();
        }
    } else if parsed_ver.port().is_some() {
        // Bare hostname without port must not match a non-default port like `:3333` vs `:18080`.
        return BTreeSet::new();
    }
    BTreeSet::from([ver_origin])
}

/// Extract a single unambiguous normalized Web Origin (`scheme://host[:non_default_port]`) for `f`,
/// returning `None` on multi-origin targets (`"https://a.com,https://b.com"`, `"a.com,b.com"`) or
/// non-concrete targets (`*`, bare paths, `org:`, `cidr:`, `repo:`, `binary:`).
pub fn extract_single_finding_origin(f: &Finding) -> Option<String> {
    let origins = extract_finding_origins(f);
    (origins.len() == 1)
        .then(|| origins.into_iter().next())
        .flatten()
}

/// Extract normalized Web Origins from an arbitrary target string (e.g. `Intent.target` or `TargetSpec` key).
pub fn extract_target_web_origins(raw_target: &str) -> BTreeSet<String> {
    if is_non_concrete_origin_target(raw_target) {
        return BTreeSet::new();
    }
    let mut out = BTreeSet::new();
    for tok in split_target_tokens(raw_target) {
        if let Some(orig) = normalize_web_origin_url(tok) {
            out.insert(orig);
        }
    }
    out
}

/// Validate canonical `root_cause_key` syntax:
/// `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>` (`<= 256B`).
pub fn validate_root_cause_key(
    key: &str,
    granularity: Option<FindingGranularity>,
    expected_origin: Option<&str>,
) -> Result<()> {
    ensure(
        !key.is_empty() && key.len() <= MAX_ROOT_CAUSE_KEY_BYTES,
        "root_cause_key must be 1..=256 bytes",
    )?;
    let (expected_granularity, rest) = if let Some(r) = key.strip_prefix("origin://") {
        (FindingGranularity::OriginConfig, r)
    } else if let Some(r) = key.strip_prefix("ns://") {
        (FindingGranularity::NamespacePolicy, r)
    } else if let Some(r) = key.strip_prefix("asset://") {
        (FindingGranularity::SharedAsset, r)
    } else {
        return Err(crate::Error::Denied(
            "root_cause_key must start with origin://, ns://, or asset://".into(),
        ));
    };

    if let Some(g) = granularity
        && g != FindingGranularity::EndpointLogic
    {
        ensure(
            g == expected_granularity,
            "root_cause_key prefix does not match finding granularity",
        )?;
    }

    let Some((url_part, slug)) = rest.split_once('#') else {
        return Err(crate::Error::Denied(
            "root_cause_key must contain `#<slug>`".into(),
        ));
    };
    ensure(
        !slug.is_empty()
            && slug.len() <= 96
            && !slug.contains('#')
            && !slug.starts_with('-')
            && !slug.ends_with('-')
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')),
        "root_cause_key slug must be 1..=96 lowercase ASCII [a-z0-9_-] chars",
    )?;
    ensure(
        !url_part.contains('?')
            && !url_part.contains('#')
            && !url_part.contains('*')
            && !url_part.chars().any(char::is_whitespace),
        "root_cause_key origin/path contains forbidden characters",
    )?;
    let parsed = Url::parse(url_part).map_err(|_| {
        crate::Error::Denied("root_cause_key must embed a valid http(s) origin".into())
    })?;
    ensure(
        matches!(parsed.scheme(), "http" | "https")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "root_cause_key origin must be a clean http(s) URL",
    )?;
    let Some(norm_origin) = normalize_web_origin_url(url_part) else {
        return Err(crate::Error::Denied(
            "root_cause_key origin failed normalization".into(),
        ));
    };
    if let Some(exp) = expected_origin {
        ensure(
            norm_origin == exp,
            format!("root_cause_key origin '{norm_origin}' does not match target origin '{exp}'"),
        )?;
    }
    match expected_granularity {
        FindingGranularity::OriginConfig => {
            ensure(
                url_part == norm_origin,
                "origin:// root_cause_key must contain only the normalized origin without path or default port",
            )?;
        }
        FindingGranularity::NamespacePolicy | FindingGranularity::SharedAsset => {
            let decoded_path = parsed
                .path()
                .replace("%7B", "{")
                .replace("%7b", "{")
                .replace("%7D", "}")
                .replace("%7d", "}");
            ensure(
                decoded_path.starts_with('/')
                    && decoded_path.len() > 1
                    && !decoded_path.ends_with('/')
                    && !decoded_path.contains("..")
                    && !decoded_path.contains("//"),
                "ns:// and asset:// root_cause_key must include a normalized non-empty path prefix",
            )?;
            let expected_url_part = format!("{norm_origin}{decoded_path}");
            ensure(
                url_part == expected_url_part,
                "ns:// or asset:// root_cause_key URL part is not in canonical form",
            )?;
        }
        FindingGranularity::EndpointLogic => {}
    }
    Ok(())
}

/// Compatibility matrix preventing accidental consolidation across heterogeneous vulnerability
/// classes even if two workers choose the same `root_cause_key` (`#84`).
pub fn finding_classes_compatible_for_consolidation(a: FindingClass, b: FindingClass) -> bool {
    if a == b {
        return true;
    }
    let is_config_or_exposure = |c: FindingClass| {
        matches!(
            c,
            FindingClass::WebApi
                | FindingClass::CloudInfraMisconfig
                | FindingClass::SensitiveDataExposure
                | FindingClass::CryptoProtocol
                | FindingClass::Custom
        )
    };
    if is_config_or_exposure(a) && is_config_or_exposure(b) {
        return true;
    }
    let is_auth_boundary = |c: FindingClass| {
        matches!(
            c,
            FindingClass::BrokenAccessControl
                | FindingClass::AuthenticationBypass
                | FindingClass::PrivilegeEscalation
        )
    };
    is_auth_boundary(a) && is_auth_boundary(b)
}

/// True when `orig_a` and `orig_b` represent either the exact same Web Origin, `http` vs `https`
/// on the exact same hostname and default ports, or two in-scope host aliases sharing the same
/// registrable apex domain and explicit port (`#98`, preserving `#84` distinct-port isolation).
pub fn hosts_belong_to_same_app_family(
    state: Option<&crate::state::CaseState>,
    orig_a: &str,
    orig_b: &str,
) -> bool {
    let (Some(na), Some(nb)) = (
        normalize_web_origin_url(orig_a),
        normalize_web_origin_url(orig_b),
    ) else {
        return false;
    };
    if na == nb {
        return true;
    }
    let (Ok(pa), Ok(pb)) = (Url::parse(&na), Url::parse(&nb)) else {
        return false;
    };
    // Distinct explicit non-default ports (e.g. `:3333` vs `:18080`) NEVER belong to the same app family (#84).
    if pa.port() != pb.port() {
        return false;
    }
    let (Some(ha_raw), Some(hb_raw)) = (pa.host_str(), pb.host_str()) else {
        return false;
    };
    let ha = ha_raw
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let hb = hb_raw
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if ha == hb {
        return true;
    }
    if ha.parse::<IpAddr>().is_ok()
        || hb.parse::<IpAddr>().is_ok()
        || !ha.contains('.')
        || !hb.contains('.')
    {
        return false;
    }
    let apex_a = crate::program::extract_apex_domain(&ha);
    let apex_b = crate::program::extract_apex_domain(&hb);
    if apex_a.is_empty() || apex_a != apex_b {
        return false;
    }
    if let Some(st) = state
        && !st.targets.is_empty()
    {
        if st.is_host_excluded(&ha) || st.is_host_excluded(&hb) {
            return false;
        }
        let port_a = pa.port_or_known_default();
        let port_b = pb.port_or_known_default();
        if !st.is_network_in_scope(&ha, port_a) || !st.is_network_in_scope(&hb, port_b) {
            return false;
        }
    }
    true
}

fn parse_root_cause_key_parts(key: &str) -> Option<(&str, String, String, &str)> {
    let (scheme, rest) = if let Some(r) = key.strip_prefix("origin://") {
        ("origin://", r)
    } else if let Some(r) = key.strip_prefix("ns://") {
        ("ns://", r)
    } else if let Some(r) = key.strip_prefix("asset://") {
        ("asset://", r)
    } else {
        return None;
    };
    let (url_part, slug) = rest.split_once('#')?;
    if slug.is_empty() {
        return None;
    }
    let parsed = Url::parse(url_part).ok()?;
    let norm_origin = normalize_web_origin_url(url_part)?;
    let path_tpl = if scheme == "origin://" {
        String::new()
    } else {
        let decoded = parsed
            .path()
            .replace("%7B", "{")
            .replace("%7b", "{")
            .replace("%7D", "}")
            .replace("%7d", "}");
        endpoint_path_template(decoded.trim_end_matches('/'))
    };
    Some((scheme, norm_origin, path_tpl, slug))
}

/// State-aware root-cause equivalence across same origin or same-app-family host aliases (`#84`, `#98`).
pub fn matches_same_root_cause_in_state(
    state: Option<&crate::state::CaseState>,
    primary: &Finding,
    candidate: &Finding,
) -> bool {
    if primary.status == FindingStatus::Rejected || primary.appends_to.is_some() {
        return false;
    }
    if primary.granularity == FindingGranularity::EndpointLogic
        || candidate.granularity == FindingGranularity::EndpointLogic
        || primary.granularity != candidate.granularity
    {
        return false;
    }
    let (Some(k_prim), Some(k_cand)) = (&primary.root_cause_key, &candidate.root_cause_key) else {
        return false;
    };
    let (Some((sch_p, rck_orig_p, path_p, slug_p)), Some((sch_c, rck_orig_c, path_c, slug_c))) = (
        parse_root_cause_key_parts(k_prim),
        parse_root_cause_key_parts(k_cand),
    ) else {
        return false;
    };
    if sch_p != sch_c || path_p != path_c || slug_p != slug_c {
        return false;
    }
    let (Some(orig_prim), Some(orig_cand)) = (
        extract_single_finding_origin(primary),
        extract_single_finding_origin(candidate),
    ) else {
        return false;
    };
    if !hosts_belong_to_same_app_family(state, &orig_prim, &orig_cand)
        || !hosts_belong_to_same_app_family(state, &rck_orig_p, &rck_orig_c)
    {
        return false;
    }
    finding_classes_compatible_for_consolidation(primary.class, candidate.class)
}

/// True iff `primary` and `candidate` share an identical, valid non-`EndpointLogic` root cause
/// on the same Web Origin or same-app-family host alias with compatible `FindingClass`es (`#84`, `#98`).
pub fn matches_same_root_cause(primary: &Finding, candidate: &Finding) -> bool {
    matches_same_root_cause_in_state(None, primary, candidate)
}

/// State-aware check for whether `candidate` may be automatically appended into `primary.instances` (`#84`, `#98`).
pub fn can_auto_append_to_primary_in_state(
    state: Option<&crate::state::CaseState>,
    primary: &Finding,
    candidate: &Finding,
) -> bool {
    matches!(
        primary.status,
        FindingStatus::Candidate | FindingStatus::Verified
    ) && primary.instances.len() < MAX_FINDING_INSTANCES
        && matches_same_root_cause_in_state(state, primary, candidate)
}

/// True iff `candidate` may be automatically appended into `primary.instances` without violating
/// `Signed` immutability, `EndpointLogic` isolation, or the 64-instance cap (`#84`).
pub fn can_auto_append_to_primary(primary: &Finding, candidate: &Finding) -> bool {
    can_auto_append_to_primary_in_state(None, primary, candidate)
}

/// Resolved object-identifier slot inside an `HttpReplay` URL (`#87` Truth Gate #2 Gate B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedObjectIdSlot {
    PathSegment(usize),
    QueryParam(String),
}

fn is_uuid_shape(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_crockford_base32_ulid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 26
        && matches!(b[0], b'0'..=b'7')
        && b.iter().all(|c| {
            let u = c.to_ascii_uppercase();
            u.is_ascii_digit()
                || (u.is_ascii_uppercase() && !matches!(u, b'I' | b'L' | b'O' | b'U'))
        })
}

fn split_id_prefix(s: &str) -> Option<(&str, char, &str)> {
    if is_uuid_shape(s) {
        return None;
    }
    for sep in ['_', '-'] {
        if let Some(pos) = s.find(sep) {
            let prefix = &s[..pos];
            let rest = &s[pos + 1..];
            if (1..=16).contains(&prefix.len())
                && prefix.bytes().all(|b| b.is_ascii_alphabetic())
                && rest.len() >= 3
            {
                return Some((prefix, sep, rest));
            }
        }
    }
    None
}

/// Resolve `object_id_location` (e.g. `"path:2"`, `"path:-1"`, `"query:orgId"`, `"orgId"`,
/// or template `"/v1/orgs/{id}"`) against `raw_url` and extract the concrete original ID (`#87`).
pub fn resolve_url_object_id_slot(
    raw_url: &str,
    location: &str,
) -> std::result::Result<(ResolvedObjectIdSlot, String), String> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| format!("invalid http_replay url '{raw_url}': {e}"))?;
    let segments: Vec<String> = parsed
        .path_segments()
        .map(|it| {
            it.filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let query_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let loc = location.trim();
    if loc.is_empty() {
        return Err("object_id_location cannot be empty".into());
    }

    let resolve_seg_index =
        |raw_idx: &str| -> std::result::Result<(ResolvedObjectIdSlot, String), String> {
            let idx_signed: isize = raw_idx.trim().parse().map_err(|_| {
            format!(
                "invalid path segment index '{raw_idx}' in object_id_location '{loc}' (url segments={segments:?})"
            )
        })?;
            let resolved = if idx_signed < 0 {
                let back = (-idx_signed) as usize;
                if back == 0 || back > segments.len() {
                    return Err(format!(
                        "negative path index {idx_signed} out of bounds for {} path segment(s) {segments:?}",
                        segments.len()
                    ));
                }
                segments.len() - back
            } else {
                let u = idx_signed as usize;
                if u >= segments.len() {
                    return Err(format!(
                        "path segment index {u} out of bounds for {} path segment(s) {segments:?} (0-based)",
                        segments.len()
                    ));
                }
                u
            };
            let val = segments[resolved].clone();
            if val.is_empty() {
                return Err(format!("path segment {resolved} is empty in '{raw_url}'"));
            }
            Ok((ResolvedObjectIdSlot::PathSegment(resolved), val))
        };

    let resolve_query_key =
        |key: &str| -> std::result::Result<(ResolvedObjectIdSlot, String), String> {
            let k = key.trim().trim_start_matches('?');
            if let Some((_, v)) = query_pairs.iter().find(|(qk, _)| qk == k) {
                if v.is_empty() {
                    return Err(format!("query parameter '{k}' is empty in '{raw_url}'"));
                }
                return Ok((ResolvedObjectIdSlot::QueryParam(k.to_string()), v.clone()));
            }
            let available: Vec<&str> = query_pairs.iter().map(|(qk, _)| qk.as_str()).collect();
            Err(format!(
                "query parameter '{k}' not found in '{raw_url}' (available query keys={available:?})"
            ))
        };

    let lower = loc.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("path:")
        .or_else(|| lower.strip_prefix("segment:"))
        .or_else(|| lower.strip_prefix("path_segment:"))
    {
        let raw_rest = &loc[loc.len() - rest.len()..];
        if raw_rest.starts_with('/') {
            let tpl_segs: Vec<&str> = raw_rest.split('/').filter(|s| !s.is_empty()).collect();
            if tpl_segs.len() == segments.len()
                && let Some(pos) = tpl_segs
                    .iter()
                    .position(|s| (s.starts_with('{') && s.ends_with('}')) || s.starts_with(':'))
            {
                return Ok((
                    ResolvedObjectIdSlot::PathSegment(pos),
                    segments[pos].clone(),
                ));
            }
        }
        return resolve_seg_index(raw_rest);
    }
    if let Some(inner) = lower
        .strip_prefix("path[")
        .and_then(|s| s.strip_suffix(']'))
    {
        return resolve_seg_index(inner);
    }
    if let Some(rest) = lower
        .strip_prefix("query:")
        .or_else(|| lower.strip_prefix("query."))
        .or_else(|| lower.strip_prefix("param:"))
    {
        let raw_key = &loc[loc.len() - rest.len()..];
        return resolve_query_key(raw_key);
    }
    if let Some(raw_key) = loc.strip_prefix('?') {
        return resolve_query_key(raw_key);
    }
    if loc.starts_with('/') {
        let tpl_segs: Vec<&str> = loc.split('/').filter(|s| !s.is_empty()).collect();
        if tpl_segs.len() == segments.len()
            && let Some(pos) = tpl_segs
                .iter()
                .position(|s| (s.starts_with('{') && s.ends_with('}')) || s.starts_with(':'))
        {
            return Ok((
                ResolvedObjectIdSlot::PathSegment(pos),
                segments[pos].clone(),
            ));
        }
    }
    if query_pairs.iter().any(|(qk, _)| qk == loc) {
        return resolve_query_key(loc);
    }
    if loc.parse::<isize>().is_ok() {
        return resolve_seg_index(loc);
    }

    let available_q: Vec<&str> = query_pairs.iter().map(|(qk, _)| qk.as_str()).collect();
    Err(format!(
        "unrecognized object_id_location '{loc}' for '{raw_url}'; use 'path:<0-based-index>' (segments={segments:?}) or 'query:<param>' (query_keys={available_q:?})"
    ))
}

/// True iff `candidate` is distinct from `original` and preserves its structural ID shape
/// so backend parameter type validators do not reject the sentinel before business logic (`#87`).
pub fn sentinel_matches_id_shape(original: &str, candidate: &str) -> bool {
    let orig = original.trim();
    let cand = candidate.trim();
    if orig.is_empty()
        || cand.is_empty()
        || orig == cand
        || cand.chars().any(char::is_whitespace)
        || cand.contains('/')
        || cand.contains('?')
        || cand.contains('#')
        || cand.contains('&')
    {
        return false;
    }
    if is_uuid_shape(orig) {
        return is_uuid_shape(cand) && !orig.eq_ignore_ascii_case(cand);
    }
    if orig.bytes().all(|b| b.is_ascii_digit()) {
        if !cand.bytes().all(|b| b.is_ascii_digit()) || cand.len() > 19 {
            return false;
        }
        if cand.len() > 1 && cand.starts_with('0') {
            return false;
        }
        if orig.parse::<i32>().is_ok() {
            return cand.parse::<i32>().is_ok_and(|v| v > 0);
        }
        return cand.len() == orig.len();
    }
    if is_crockford_base32_ulid(orig) {
        return is_crockford_base32_ulid(cand) && !orig.eq_ignore_ascii_case(cand);
    }
    if orig.len() >= 16 && orig.bytes().all(|b| b.is_ascii_hexdigit()) {
        return cand.len() == orig.len()
            && cand.bytes().all(|b| b.is_ascii_hexdigit())
            && !orig.eq_ignore_ascii_case(cand);
    }
    if let Some((prefix, sep, rest_orig)) = split_id_prefix(orig) {
        let head = format!("{prefix}{sep}");
        let Some(rest_cand) = cand.strip_prefix(&head) else {
            return false;
        };
        return sentinel_matches_id_shape(rest_orig, rest_cand);
    }
    cand.len() == orig.len()
        && cand
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Deterministically synthesize a shape-preserving non-existent sentinel ID from `original`
/// mixed with 16 random `entropy` bytes (`Uuid::new_v4().as_bytes()`) (`#87`).
pub fn synthesize_sentinel_for_id(original: &str, entropy: &[u8; 16]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    let orig = original.trim();
    if is_uuid_shape(orig) {
        let fmt_uuid = |x: &[u8; 16]| -> String {
            format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                x[0],
                x[1],
                x[2],
                x[3],
                x[4],
                x[5],
                x[6],
                x[7],
                x[8],
                x[9],
                x[10],
                x[11],
                x[12],
                x[13],
                x[14],
                x[15]
            )
        };
        let mut b = *entropy;
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let mut s = fmt_uuid(&b);
        if s.eq_ignore_ascii_case(orig) {
            b[15] ^= 0x01;
            s = fmt_uuid(&b);
        }
        return s;
    }
    if orig.bytes().all(|b| b.is_ascii_digit()) && !orig.is_empty() {
        let mut seed = u64::from_le_bytes([
            entropy[0], entropy[1], entropy[2], entropy[3], entropy[4], entropy[5], entropy[6],
            entropy[7],
        ]);
        if orig.parse::<i32>().is_ok() {
            // Stay safely inside positive SQL INT4 (`100_000_000..=999_999_999 <= i32::MAX`).
            let mut val = 100_000_000u64 + (seed % 900_000_000);
            if val.to_string() == orig {
                val = if val < 999_999_999 { val + 1 } else { val - 1 };
            }
            return val.to_string();
        }
        let mut out = String::with_capacity(orig.len());
        for (i, ch) in orig.bytes().enumerate() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add((entropy[i % 16] as u64) | 1);
            let mut d = if i == 0 {
                b'1' + ((seed % 8) as u8)
            } else {
                b'0' + ((seed % 10) as u8)
            };
            if i == orig.len() - 1
                && out.as_bytes() == &orig.as_bytes()[..orig.len() - 1]
                && d == ch
            {
                d = if d == b'9' { b'8' } else { d + 1 };
            }
            out.push(d as char);
        }
        return out;
    }
    if is_crockford_base32_ulid(orig) {
        let prefer_lower = orig.bytes().any(|b| b.is_ascii_lowercase());
        let mut out = String::with_capacity(26);
        out.push_str(&orig[..2]);
        for i in 0..24 {
            let idx = (entropy[i % 16].wrapping_add((i as u8).wrapping_mul(13)) & 31) as usize;
            let mut ch = CROCKFORD[idx] as char;
            if prefer_lower {
                ch = ch.to_ascii_lowercase();
            }
            out.push(ch);
        }
        if out.eq_ignore_ascii_case(orig) {
            out.pop();
            out.push(if orig.ends_with('Z') || orig.ends_with('z') {
                if prefer_lower { 'x' } else { 'X' }
            } else if prefer_lower {
                'z'
            } else {
                'Z'
            });
        }
        return out;
    }
    if orig.len() >= 16 && orig.bytes().all(|b| b.is_ascii_hexdigit()) {
        let alphabet = if orig.bytes().any(|b| b.is_ascii_uppercase())
            && !orig.bytes().any(|b| b.is_ascii_lowercase())
        {
            HEX_UPPER
        } else {
            HEX_LOWER
        };
        let mut out = String::with_capacity(orig.len());
        for i in 0..orig.len() {
            let byte = entropy[i % 16].wrapping_add((i as u8).wrapping_mul(17));
            let nib = if i % 2 == 0 { byte & 0x0f } else { byte >> 4 } as usize;
            out.push(alphabet[nib] as char);
        }
        if out.eq_ignore_ascii_case(orig) {
            let flip = if out.ends_with('0') { '1' } else { '0' };
            out.pop();
            out.push(flip);
        }
        return out;
    }
    if let Some((prefix, sep, rest)) = split_id_prefix(orig) {
        return format!("{prefix}{sep}{}", synthesize_sentinel_for_id(rest, entropy));
    }
    let mut out = String::with_capacity(orig.len());
    for (i, b) in orig.bytes().enumerate() {
        let r = entropy[i % 16].wrapping_add((i as u8).wrapping_mul(29));
        let next = if b.is_ascii_digit() {
            b'0' + (r % 10)
        } else if b.is_ascii_uppercase() {
            b'A' + (r % 26)
        } else if b.is_ascii_lowercase() {
            b'a' + (r % 26)
        } else {
            b
        };
        out.push(next as char);
    }
    if out == orig && !out.is_empty() {
        let last = orig.as_bytes()[orig.len() - 1];
        out.pop();
        let replacement = if last.is_ascii_digit() {
            if last == b'9' {
                '8'
            } else {
                (last + 1) as char
            }
        } else if last.is_ascii_uppercase() {
            if last == b'Z' {
                'Y'
            } else {
                (last + 1) as char
            }
        } else if last == b'z' {
            'y'
        } else {
            'z'
        };
        out.push(replacement);
    }
    out
}

/// Minimal RFC 3986 percent-encoding for a replaced query parameter value so unreserved
/// characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) remain literal (`#89`).
fn encode_query_param_value_minimal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// True if `raw` is a generic structural JSON key or literal (`"email"`, `email`, `"id"`, `{}` ...)
/// rather than a victim-specific record value (`#87`, `#89`).
pub fn is_weak_structural_bac_needle(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    if t.len() < 3 || matches!(t, "{}" | "[]" | "true" | "false" | "null") {
        return true;
    }
    let no_colon = t.trim_end_matches(':').trim();
    let candidate = no_colon
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(no_colon)
        .trim();
    if !candidate.is_empty()
        && candidate.len() <= 24
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && matches!(
            candidate.to_ascii_lowercase().as_str(),
            "id" | "email"
                | "name"
                | "data"
                | "user"
                | "users"
                | "org"
                | "orgid"
                | "org_id"
                | "project"
                | "projects"
                | "status"
                | "ok"
                | "success"
                | "items"
                | "result"
                | "error"
                | "message"
        )
    {
        return true;
    }
    false
}

/// Rewrite the resolved object-ID slot inside `raw_url` with `new_id` (`#87`, `#89`).
pub fn rewrite_url_object_id(
    raw_url: &str,
    slot: &ResolvedObjectIdSlot,
    new_id: &str,
) -> Option<String> {
    let trimmed = raw_url.trim();
    let mut parsed = Url::parse(trimmed).ok()?;
    match slot {
        ResolvedObjectIdSlot::PathSegment(idx) => {
            let trailing_slash = parsed.path().len() > 1 && parsed.path().ends_with('/');
            let mut segs: Vec<String> = parsed
                .path_segments()?
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if *idx >= segs.len() {
                return None;
            }
            segs[*idx] = new_id.to_string();
            let mut new_path = format!("/{}", segs.join("/"));
            if trailing_slash {
                new_path.push('/');
            }
            parsed.set_path(&new_path);
            let out = parsed.to_string();
            (out != trimmed).then_some(out)
        }
        ResolvedObjectIdSlot::QueryParam(key) => {
            // Splice ONLY the target parameter's raw value byte range so all sibling query
            // parameters retain their exact original byte encoding (`%20`, `~`, `%2F`, `&e=`) (`#89`).
            let q_pos = trimmed.find('?')?;
            let after_q = &trimmed[q_pos + 1..];
            let (raw_query, raw_frag) = match after_q.find('#') {
                Some(f) => (&after_q[..f], &after_q[f..]),
                None => (after_q, ""),
            };
            let encoded_val = encode_query_param_value_minimal(new_id);
            let mut cursor = 0usize;
            while cursor <= raw_query.len() {
                let seg_end = raw_query[cursor..]
                    .find('&')
                    .map(|rel| cursor + rel)
                    .unwrap_or(raw_query.len());
                let seg = &raw_query[cursor..seg_end];
                let (raw_k, val_range) = match seg.find('=') {
                    Some(eq_rel) => (&seg[..eq_rel], Some((cursor + eq_rel + 1)..seg_end)),
                    None => (seg, None),
                };
                let decoded_k = url::form_urlencoded::parse(raw_k.as_bytes())
                    .next()
                    .map(|(k, _)| k.into_owned())
                    .unwrap_or_default();
                if decoded_k == *key {
                    let mut out = String::with_capacity(trimmed.len() + encoded_val.len() + 2);
                    out.push_str(&trimmed[..=q_pos]);
                    match val_range {
                        Some(vr) => {
                            out.push_str(&raw_query[..vr.start]);
                            out.push_str(&encoded_val);
                            out.push_str(&raw_query[vr.end..]);
                        }
                        None => {
                            out.push_str(&raw_query[..seg_end]);
                            out.push('=');
                            out.push_str(&encoded_val);
                            out.push_str(&raw_query[seg_end..]);
                        }
                    }
                    out.push_str(raw_frag);
                    return (out != trimmed && Url::parse(&out).is_ok()).then_some(out);
                }
                if seg_end == raw_query.len() {
                    break;
                }
                cursor = seg_end + 1;
            }
            None
        }
    }
}

/// Fallback when `object_id_location` is omitted: replace the last UUID or pure-numeric
/// path segment in `raw_url` with a fresh random shape-matched sentinel (`#87`).
pub fn substitute_fallback_random_sentinel_url(
    raw_url: &str,
    entropy: &[u8; 16],
) -> Option<(String, String)> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    let segs: Vec<String> = parsed
        .path_segments()?
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    for (idx, seg) in segs.iter().enumerate().rev() {
        let is_uuid = is_uuid_shape(seg);
        let is_numeric = !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
        if is_uuid || is_numeric {
            let sentinel = synthesize_sentinel_for_id(seg, entropy);
            let url =
                rewrite_url_object_id(raw_url, &ResolvedObjectIdSlot::PathSegment(idx), &sentinel)?;
            return Some((url, sentinel));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// #94 Item 8: Equivalent `WebOrigin` / `HostPort` Canonical Dedup Key
// ---------------------------------------------------------------------------

/// Maps equivalent `WebOrigin` and HTTP/HTTPS `HostPort` targets to a shared normalized
/// Web Origin string (`#94` Item 8):
/// - `WebOrigin("https://foo.com")` and `HostPort { host: "foo.com", port: Some(443) }` -> `"https://foo.com"`
/// - `WebOrigin("http://foo.com")` and `HostPort { host: "foo.com", port: Some(80) }` -> `"http://foo.com"`
pub fn canonical_origin_dedup_key(target: &TargetSpec) -> Option<String> {
    match target {
        TargetSpec::WebOrigin { origin, .. } => normalize_web_origin_url(origin),
        TargetSpec::HostPort {
            host,
            port,
            protocol,
        } => {
            let clean_host = host.trim().trim_matches(['[', ']']);
            if clean_host.is_empty() {
                return None;
            }
            let url_host = if clean_host.contains(':') {
                format!("[{clean_host}]")
            } else {
                clean_host.to_string()
            };
            let proto_lc = protocol
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_ascii_lowercase();
            match (port, proto_lc.as_str()) {
                (Some(443), "" | "https" | "http" | "tls" | "ssl" | "tcp") => {
                    normalize_web_origin_url(&format!("https://{url_host}"))
                }
                (Some(80), "" | "http" | "tcp") => {
                    normalize_web_origin_url(&format!("http://{url_host}"))
                }
                (Some(p), "https" | "tls" | "ssl") if *p > 0 => {
                    normalize_web_origin_url(&format!("https://{url_host}:{p}"))
                }
                (Some(p), "http") if *p > 0 => {
                    normalize_web_origin_url(&format!("http://{url_host}:{p}"))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Insert `incoming` into `targets` while deduplicating equivalent `WebOrigin` and `HostPort`
/// representations (`https://host` == `host:443`, `http://host` == `host:80`) and auto-coercing
/// `HostPort` into `WebOrigin` when an equivalent `WebOrigin` already exists (`#94` Item 8).
pub fn upsert_target_deduping_origin(
    targets: &mut BTreeMap<String, TargetSpec>,
    incoming: TargetSpec,
) -> (String, TargetSpec) {
    if let Some(dedup_origin) = canonical_origin_dedup_key(&incoming) {
        let matching_existing: Option<(String, TargetSpec)> = targets
            .iter()
            .find(|(_, ex)| {
                canonical_origin_dedup_key(ex).as_deref() == Some(dedup_origin.as_str())
            })
            .map(|(k, v)| (k.clone(), v.clone()));

        if let Some((ex_key, ex_spec)) = matching_existing {
            match (&ex_spec, &incoming) {
                (TargetSpec::WebOrigin { .. }, TargetSpec::HostPort { .. }) => {
                    // Coerce incoming `HostPort` (`host:443` / `host:80`) into existing `WebOrigin`.
                    return (ex_key, ex_spec);
                }
                (TargetSpec::HostPort { .. }, TargetSpec::WebOrigin { .. }) => {
                    // Upgrade existing `HostPort` entry in-place to the richer `WebOrigin`.
                    targets.remove(&ex_key);
                    let new_key = incoming.canonical_key();
                    targets.insert(new_key.clone(), incoming.clone());
                    return (new_key, incoming);
                }
                (TargetSpec::WebOrigin { .. }, TargetSpec::WebOrigin { .. })
                    if ex_key != incoming.canonical_key() =>
                {
                    // E.g. `https://foo.com:443` vs `https://foo.com`: keep normalized key.
                    targets.remove(&ex_key);
                    let norm_spec = TargetSpec::WebOrigin {
                        origin: dedup_origin.clone(),
                        notes: match incoming {
                            TargetSpec::WebOrigin { notes, .. } => notes,
                            _ => None,
                        },
                    };
                    let new_key = norm_spec.canonical_key();
                    targets.insert(new_key.clone(), norm_spec.clone());
                    return (new_key, norm_spec);
                }
                _ => {}
            }
        }
    }
    let key = incoming.canonical_key();
    targets.insert(key.clone(), incoming.clone());
    (key, incoming)
}

// ---------------------------------------------------------------------------
// #94 Item 9: Origin Response Baseline (`OriginFaultSignature`)
// ---------------------------------------------------------------------------

/// Calibrated or auto-clustered uniform 5xx/fault baseline on a Web Origin (`#94` Item 9).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OriginFaultSignature {
    pub origin: String,
    pub status: u16,
    pub body_len: u64,
    pub body_fingerprint: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sample_paths: BTreeSet<String>,
    #[serde(default)]
    pub calibrated_by_ai: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

// ---------------------------------------------------------------------------
// #95 Step 2 & Step 3: 2D Empirical Risk Coverage Ledger & Traffic Import
// ---------------------------------------------------------------------------

/// Maximum unique `{surface_key}#{risk_area}` entries in `CaseState.risk_coverage`.
pub const MAX_RISK_COVERAGE_ENTRIES: usize = 2048;
/// Maximum `ImportedTrafficSummary` entries in a single `Event::TrafficImported`.
pub const MAX_IMPORTED_TRAFFIC_ENTRIES: usize = 500;

/// Normalize common risk-area synonyms into canonical Holmes risk-area identifiers (`#106`).
pub fn normalize_risk_area(raw: &str) -> Option<&'static str> {
    let lc = raw.trim().to_ascii_lowercase().replace('-', "_");
    match lc.as_str() {
        "idor_bac" | "idor" | "bola" | "bac" | "broken_access_control" => Some("idor_bac"),
        "authn_session"
        | "authn"
        | "auth"
        | "session"
        | "authentication"
        | "authentication_bypass" => Some("authn_session"),
        "sqli" | "sql_injection" | "sql" => Some("sqli"),
        "xss" | "cross_site_scripting" => Some("xss"),
        "ssrf" | "server_side_request_forgery" => Some("ssrf"),
        "cmdi" | "command_injection" | "rce" | "remote_code_execution" => Some("cmdi"),
        "path_traversal" | "lfi" | "traversal" | "file_read" => Some("path_traversal"),
        "mass_assignment" | "privilege_escalation" => Some("mass_assignment"),
        "business_logic" | "business_logic_flaw" | "logic" => Some("business_logic"),
        "file_upload" | "upload" | "unrestricted_file_upload" => Some("file_upload"),
        "cors_misconfig" | "cors" => Some("cors_misconfig"),
        "info_leak" | "sensitive_data_exposure" | "config_leak" => Some("info_leak"),
        "crypto_protocol" | "crypto" | "tls" | "jwt_alg" | "cryptography" => {
            Some("crypto_protocol")
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskCoverageOutcome {
    Reported,
    #[default]
    NoIssueObserved,
    RuledOut,
    NotApplicable,
    NeedsFollowUp,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct RiskCoverageEntry {
    pub surface_key: String,
    pub risk_area: String,
    pub outcome: RiskCoverageOutcome,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_control_artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback_artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_guard_mechanism: Option<String>,
    #[serde(default)]
    pub recorded_by: String,
    #[serde(default)]
    pub updated_at_revision: u64,
}

impl RiskCoverageEntry {
    pub fn canonical_key(&self) -> String {
        format!(
            "{}#{}",
            self.surface_key.trim(),
            self.risk_area.trim().to_ascii_lowercase()
        )
    }

    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_text(&self.surface_key, 256) && !self.surface_key.contains('#'),
            "risk_coverage surface_key must be 1..=256 bytes without '#'",
        )?;
        let area = self.risk_area.trim();
        ensure(
            !area.is_empty()
                && area.len() <= 96
                && area
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.')),
            "risk_coverage risk_area must be 1..=96 ASCII [A-Za-z0-9_.:-] chars",
        )?;
        ensure(
            self.reason.len() <= MAX_SUMMARY_BYTES,
            "risk_coverage reason exceeds 512 bytes",
        )?;
        ensure(
            self.artifact_hashes.len() <= MAX_ARTIFACT_REFS,
            "risk_coverage artifact_hashes exceed maximum limit of 64",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "risk_coverage artifact hash is malformed")?;
        }
        if let Some(ref fid) = self.finding_id {
            ensure(valid_id(fid), "risk_coverage finding_id is invalid")?;
        }
        if let Some(ref oh) = self.owner_control_artifact_hash {
            ensure(
                valid_hash(oh),
                "risk_coverage owner_control_artifact_hash is malformed",
            )?;
        }
        if let Some(ref rh) = self.readback_artifact_hash {
            ensure(
                valid_hash(rh),
                "risk_coverage readback_artifact_hash is malformed",
            )?;
        }
        if let Some(ref igm) = self.inferred_guard_mechanism {
            ensure(
                valid_text(igm, MAX_TEXT_BYTES),
                "risk_coverage inferred_guard_mechanism must be non-empty and <= 4096 bytes",
            )?;
        }
        Ok(())
    }
}

/// Summary of an operator-imported HTTP exchange (HAR / Burp / proxy capture, `#95` Step 3).
/// Folded into `CaseState.endpoints` with `on_wire = false` so imported routes/methods/vectors
/// guide exploration without faking runtime `on_wire` measurements or `target_measured_artifacts`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ImportedTrafficSummary {
    pub method: String,
    pub origin: String,
    pub path: String,
    #[serde(default)]
    pub path_template: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub vector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub body_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
}

impl ImportedTrafficSummary {
    pub fn validate(&self) -> Result<()> {
        let method_up = self.method.trim().to_ascii_uppercase();
        ensure(
            method_up == EndpointCoverageNode::DISCOVERED_METHOD
                || matches!(
                    method_up.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                ),
            "imported traffic method is unsupported",
        )?;
        ensure(
            normalize_web_origin_url(&self.origin).is_some(),
            "imported traffic origin must be a valid bare http(s) origin",
        )?;
        ensure(
            self.path.starts_with('/') && self.path.len() <= 512,
            "imported traffic path must start with '/' and be <= 512 bytes",
        )?;
        ensure(
            self.path_template.len() <= 512
                && self.role.len() <= 64
                && self.vector.len() <= 128
                && self.status.is_none_or(|s| s <= 599),
            "imported traffic fields exceed bounds",
        )?;
        if let Some(ref ct) = self.content_type {
            ensure(ct.len() <= 128, "imported traffic content_type is too long")?;
        }
        if let Some(ref lbl) = self.source_label {
            ensure(
                lbl.len() <= 128,
                "imported traffic source_label is too long",
            )?;
        }
        if let Some(ref hash) = self.artifact_hash {
            ensure(
                valid_hash(hash),
                "imported traffic artifact_hash is malformed",
            )?;
        }
        Ok(())
    }

    pub fn to_endpoint_observation(
        &self,
        actor: ActorRole,
        timestamp_ms: u64,
    ) -> EndpointObservation {
        let method_up = self.method.trim().to_ascii_uppercase();
        let norm_origin = normalize_web_origin_url(&self.origin)
            .unwrap_or_else(|| self.origin.trim().to_string());
        let path_tmpl = if self.path_template.trim().is_empty() {
            endpoint_path_template(&self.path)
        } else {
            self.path_template.trim().to_string()
        };
        let role = if self.role.trim().is_empty() {
            "imported".to_string()
        } else {
            self.role.trim().to_string()
        };
        let is_placeholder = method_up == EndpointCoverageNode::DISCOVERED_METHOD;
        let (eff_status, signal) = if is_placeholder || self.status.is_none() {
            (None, EndpointSignal::Discovered)
        } else {
            (
                self.status,
                EndpointSignal::classify(self.status, false, false),
            )
        };
        let operation = if let Some(gql_op) = self.vector.trim().strip_prefix("op:") {
            let cleaned = gql_op.split_whitespace().last().unwrap_or(gql_op).trim();
            if !cleaned.is_empty() && cleaned != "anonymous" {
                sanitize_operation_atom(cleaned)
                    .map(|s| format!("gql:{s}"))
                    .unwrap_or_else(EndpointObservation::default_operation)
            } else {
                EndpointObservation::extract_operation(&method_up, &self.path, None)
            }
        } else {
            EndpointObservation::extract_operation(&method_up, &self.path, None)
        };
        EndpointObservation {
            method: method_up,
            origin: norm_origin,
            path: self.path.clone(),
            path_template: path_tmpl,
            operation,
            role,
            vector: self.vector.trim().to_string(),
            status: eff_status,
            signal,
            content_type: self.content_type.clone(),
            body_len: self.body_len,
            actor,
            execution_id: None,
            artifact_hash: self.artifact_hash.clone(),
            intent_id: None,
            on_wire: false,
            observed_at_ms: timestamp_ms,
            req_header_names: BTreeSet::new(),
            req_body_keys: BTreeSet::new(),
            response_envelope_deny_hint: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Holmes v4.1: 5-D Penetration Hypergraph, Closed Axes, Outer-Gate Classes &
// 8-Rule DomainFixtureBag
// ---------------------------------------------------------------------------

fn percent_decode_lossy(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn sanitize_operation_atom(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '-' | '.' | ':' | '/'))
        .take(64)
        .collect();
    let cleaned = cleaned.trim_matches(['/', ':', '.']);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Extract the first top-level GraphQL selection field name after `query`/`mutation`/`subscription`
/// and the opening selection `{` (resolving aliases like `alias: allOrders` -> `allOrders`).
fn extract_graphql_first_selection_field(doc: &str) -> Option<String> {
    if !doc.contains('{') {
        return None;
    }
    // Strip `# ...` GraphQL line comments.
    let mut stripped = String::with_capacity(doc.len());
    for line in doc.lines() {
        let mut in_str = false;
        let mut prev_esc = false;
        let mut cut_idx = line.len();
        for (idx, ch) in line.char_indices() {
            if in_str {
                if ch == '"' && !prev_esc {
                    in_str = false;
                }
                prev_esc = ch == '\\' && !prev_esc;
            } else if ch == '"' {
                in_str = true;
            } else if ch == '#' {
                cut_idx = idx;
                break;
            }
        }
        stripped.push_str(&line[..cut_idx]);
        stripped.push('\n');
    }

    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Find the first top-level `{` outside parentheses `(...)` and string literals `"..."`.
    let mut paren_depth = 0usize;
    let mut in_str = false;
    let mut prev_esc = false;
    let mut open_brace_byte = None;
    for (idx, ch) in trimmed.char_indices() {
        if in_str {
            if ch == '"' && !prev_esc {
                in_str = false;
            }
            prev_esc = ch == '\\' && !prev_esc;
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '{' if paren_depth == 0 => {
                open_brace_byte = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let brace_idx = open_brace_byte?;
    let after =
        trimmed[brace_idx + 1..].trim_start_matches(|c: char| c.is_whitespace() || c == ',');
    let mut chars = after.char_indices().peekable();
    let &(_, first_ch) = chars.peek()?;
    if !(first_ch.is_ascii_alphabetic() || first_ch == '_') {
        return None;
    }
    let mut end_ident1 = 0;
    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            end_ident1 = idx + ch.len_utf8();
            chars.next();
        } else {
            break;
        }
    }
    let ident1 = &after[..end_ident1];
    if ident1.is_empty() {
        return None;
    }
    // Check if `ident1` is a field alias (`myAlias: realField`).
    let rest_after_ident1 = after[end_ident1..].trim_start();
    if let Some(after_colon) = rest_after_ident1.strip_prefix(':') {
        let after_colon = after_colon.trim_start();
        let ident2: String = after_colon
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident2.is_empty()
            && ident2
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            if ident2 == "__typename" {
                return None;
            }
            return Some(ident2);
        }
    }
    if ident1 == "__typename" {
        return None;
    }
    Some(ident1.to_string())
}

/// Deterministic 64-bit digest of sorted request parameter names and top-level JSON body keys.
pub fn compute_request_shape_hash(
    param_names: &BTreeSet<String>,
    body_keys: &BTreeSet<String>,
) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-v4.1-req-shape\0");
    for p in param_names {
        hasher.update(b"p:");
        hasher.update(p.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"\0");
    }
    for k in body_keys {
        hasher.update(b"b:");
        hasher.update(k.trim().as_bytes());
        hasher.update(b"\0");
    }
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(buf)
}

/// Canonical 5-D operation key unifying Phase 0–3 endpoint deduplication and axis closure.
#[derive(
    Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub struct FiveDimOperationKey {
    pub origin: String,
    pub path_template: String,
    pub method: String,
    pub operation: String,
    pub credential_epoch: u64,
}

impl FiveDimOperationKey {
    pub fn new(
        origin: impl Into<String>,
        path_template: impl Into<String>,
        method: impl Into<String>,
        operation: impl Into<String>,
        credential_epoch: u64,
    ) -> Self {
        let raw_orig = origin.into();
        let norm_orig =
            normalize_web_origin_url(&raw_orig).unwrap_or_else(|| raw_orig.trim().to_string());
        let raw_pt = path_template.into();
        let pt = if raw_pt.trim().is_empty() {
            "/".to_string()
        } else {
            raw_pt.trim().to_string()
        };
        let m = method.into().trim().to_ascii_uppercase();
        let raw_op = operation.into();
        let op = if EndpointObservation::is_default_operation(&raw_op) {
            EndpointObservation::default_operation()
        } else {
            raw_op.trim().to_string()
        };
        Self {
            origin: norm_orig,
            path_template: pt,
            method: m,
            operation: op,
            credential_epoch,
        }
    }

    pub fn from_observation(obs: &EndpointObservation, credential_epoch: u64) -> Self {
        Self::new(
            &obs.origin,
            &obs.path_template,
            &obs.method,
            obs.effective_operation(),
            credential_epoch,
        )
    }

    pub fn surface_label(&self) -> String {
        if EndpointObservation::is_default_operation(&self.operation) {
            format!("{} {}{}", self.method, self.origin, self.path_template)
        } else {
            format!(
                "{} {}{} [{}]",
                self.method, self.origin, self.path_template, self.operation
            )
        }
    }
}

/// Envelope-first, Canary-calibrated 5-state penetration depth (`Unprobed < OuterGated < SchemaRejected < HandlerReached < Evaluated`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum PenetrationDepth {
    #[default]
    Unprobed,
    OuterGated,
    SchemaRejected,
    HandlerReached,
    Evaluated,
}

/// Closed catalog of deterministic required attack axes per 5-D operation.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum RequiredAxis {
    AuthzCrossRole,
    ParamErrorOracle,
    InputInjectionOrTraversal,
    OutboundUrlFetch,
    MassAssignmentEcho,
    NumericSignBoundary,
    TokenOrCryptoIntegrity,
}

/// Deterministically derive the closed set of required testing axes for a 5-D operation.
pub fn derive_required_axes(
    method: &str,
    path_template: &str,
    param_names: &BTreeSet<String>,
    body_keys: &BTreeSet<String>,
    auth_roles_count: usize,
) -> BTreeSet<RequiredAxis> {
    let mut axes = BTreeSet::new();
    let m_up = method.trim().to_ascii_uppercase();
    let path_lc = path_template.trim().to_ascii_lowercase();
    let params_lc: Vec<String> = param_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let keys_lc: Vec<String> = body_keys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let mentions_any = |needles: &[&str]| -> bool {
        needles.iter().any(|kw| {
            path_lc.contains(kw)
                || params_lc.iter().any(|p| p.contains(kw))
                || keys_lc.iter().any(|k| k.contains(kw))
        })
    };

    let exact_token_any = |needles: &[&str]| -> bool {
        let split_toks = |s: &str| -> Vec<String> {
            s.split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| !t.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        };
        let path_toks = split_toks(&path_lc);
        let param_toks: Vec<String> = params_lc.iter().flat_map(|p| split_toks(p)).collect();
        let key_toks: Vec<String> = keys_lc.iter().flat_map(|k| split_toks(k)).collect();
        needles.iter().any(|kw| {
            path_toks.iter().any(|t| t == kw)
                || param_toks.iter().any(|t| t == kw)
                || key_toks.iter().any(|t| t == kw)
        })
    };

    // 1. OutboundUrlSink (`G7` deterministic fallback): MUST include `OutboundUrlFetch` whenever
    //    path, params, or body keys mention any outbound URL/fetch sink keyword.
    if mentions_any(&[
        "url", "uri", "avatar", "webhook", "callback", "fetch", "import", "proxy", "endpoint",
    ]) {
        axes.insert(RequiredAxis::OutboundUrlFetch);
    }

    // 2. AuthOrCryptoEntry: login / token / jwt / oauth / sso / signature / cipher endpoints.
    let is_pure_login_or_token = exact_token_any(&[
        "login", "signin", "logout", "oauth", "oidc", "sso", "jwt", "jwks", "refresh",
    ]);
    if is_pure_login_or_token
        || mentions_any(&[
            "token",
            "sign",
            "signature",
            "hmac",
            "cipher",
            "encrypt",
            "crypto",
            "password",
            "auth",
        ])
    {
        axes.insert(RequiredAxis::TokenOrCryptoIntegrity);
    }

    // 3. QueryOrFileSink (`G6` / `G8`): search/filter query parameters or file/path/export sinks.
    if exact_token_any(&[
        "q",
        "query",
        "search",
        "keyword",
        "filter",
        "sort",
        "where",
        "sql",
        "file",
        "filename",
        "filepath",
        "path",
        "dir",
        "folder",
        "download",
        "export",
        "attachment",
        "doc",
        "template",
        "include",
        "report",
    ]) || mentions_any(&["order_by", "file_path", "file_name", " export"])
    {
        axes.insert(RequiredAxis::InputInjectionOrTraversal);
    }

    // 4. ReadResource vs WriteMutation base axes.
    let is_write = matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    axes.insert(RequiredAxis::ParamErrorOracle);

    if auth_roles_count >= 2 && !is_pure_login_or_token {
        axes.insert(RequiredAxis::AuthzCrossRole);
    }

    if is_write && !is_pure_login_or_token {
        if matches!(m_up.as_str(), "POST" | "PUT" | "PATCH") || !body_keys.is_empty() {
            axes.insert(RequiredAxis::MassAssignmentEcho);
        }
        if mentions_any(&[
            "amount", "price", "qty", "quantity", "count", "fee", "rate", "discount", "balance",
            "credit", "points", "quota", "total", "refund", "transfer", "withdraw", "pay",
            "coupon", "order", "cart",
        ]) || exact_token_any(&["num"])
        {
            axes.insert(RequiredAxis::NumericSignBoundary);
        }
    }

    axes
}

/// Per-5D-operation penetration ledger record folded deterministically on `CaseState`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OperationPenetrationRecord {
    pub key: FiveDimOperationKey,
    pub depth: PenetrationDepth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_gate_class_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub param_names: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub body_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub req_shape_hashes: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_axes: BTreeSet<RequiredAxis>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evaluated_axes: BTreeSet<RequiredAxis>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub roles_probed: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub roles_2xx: BTreeSet<String>,
    #[serde(default)]
    pub saw_soft_404: bool,
    #[serde(default)]
    pub wire_attempts: u32,
    #[serde(default)]
    pub last_updated_revision: u64,
}

impl OperationPenetrationRecord {
    pub fn mark_axis_evaluated(&mut self, axis: RequiredAxis) {
        self.evaluated_axes.insert(axis);
        self.refresh_evaluated_promotion();
    }

    pub fn refresh_evaluated_promotion(&mut self) {
        if self.depth >= PenetrationDepth::HandlerReached
            && !self.required_axes.is_empty()
            && self.required_axes.is_subset(&self.evaluated_axes)
        {
            self.depth = PenetrationDepth::Evaluated;
        }
    }
}

/// Safe Outer-Gate Equivalence Class (`C_k`): clusters ONLY true `OuterGated` pre-routing / global
/// unauthenticated walls and NEVER clusters authenticated `403` handler denials across routes.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OuterGateEquivalenceClass {
    pub class_id: String,
    pub origin: String,
    pub credential_class: String,
    pub status: u16,
    pub response_skeleton_hash: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub member_operations: BTreeSet<FiveDimOperationKey>,
    #[serde(default)]
    pub evaluated_defended_count: u32,
    #[serde(default)]
    pub breakthrough_observed: bool,
}

impl OuterGateEquivalenceClass {
    /// Strict safety predicate: authenticated `403` responses are NEVER clustered across routes!
    pub fn can_cluster_observation(
        obs: &EndpointObservation,
        matches_canary: bool,
        has_www_authenticate: bool,
        unauth_cluster_distinct_routes: usize,
    ) -> bool {
        if !obs.on_wire || obs.signal == EndpointSignal::Soft404 {
            return false;
        }
        let Some(status) = obs.status else {
            return false;
        };
        let is_authenticated = !is_synthetic_role(&obs.role);
        // Hard invariant: NEVER cluster authenticated 403 responses across routes!
        if status == 403 && is_authenticated {
            return false;
        }
        if matches_canary || obs.signal == EndpointSignal::WafBlock || has_www_authenticate {
            return true;
        }
        let is_unauth_auth_missing = !is_authenticated
            && (status == 401 || ((200..300).contains(&status) && obs.response_envelope_deny_hint));
        is_unauth_auth_missing && unauth_cluster_distinct_routes >= 3
    }
}

/// Maximum active (non-tombstoned) fixtures retained per `(entity_type, owner_role)` bucket (Rule 7).
pub const MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE: usize = 8;

/// Controlled entity fixture harvested from verified `on_wire` responses (`DomainFixtureBag`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DomainFixture {
    pub entity_type: String,
    pub id_value: String,
    pub owner_role: String,
    #[serde(default)]
    pub created_by_holmes: bool,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub tombstoned: bool,
    #[serde(default)]
    pub credential_epoch: u64,
}

impl DomainFixture {
    pub fn validate(&self) -> Result<()> {
        ensure(
            valid_text(&self.entity_type, 64),
            "domain fixture entity_type is invalid",
        )?;
        ensure(
            valid_text(&self.id_value, 128),
            "domain fixture id_value is invalid",
        )?;
        ensure(
            valid_text(&self.owner_role, 64),
            "domain fixture owner_role is invalid",
        )?;
        Ok(())
    }
}

/// 8-Rule deterministic entity fixture & internal-host harvester (`DomainFixtureBag`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DomainFixtureBag {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixtures: Vec<DomainFixture>,
    /// Internal URLs/hostnames harvested from config/metadata responses for `G7` `OutboundUrlFetch`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub internal_target_candidates: BTreeSet<String>,
    /// Public anonymous callsites harvested from JS bundles (`attaches_credentials == false`, Rule 7).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub anonymous_public_callsites: BTreeSet<String>,
}

impl DomainFixtureBag {
    pub fn is_empty(&self) -> bool {
        self.fixtures.is_empty()
            && self.internal_target_candidates.is_empty()
            && self.anonymous_public_callsites.is_empty()
    }

    pub fn active_fixtures(&self) -> impl Iterator<Item = &DomainFixture> {
        self.fixtures.iter().filter(|f| !f.tombstoned)
    }

    pub fn verified_fixtures(&self) -> impl Iterator<Item = &DomainFixture> {
        self.fixtures.iter().filter(|f| !f.tombstoned && f.verified)
    }

    pub fn record_js_callsite(&mut self, path_template: &str, attaches_credentials: bool) {
        if !attaches_credentials {
            let trimmed = path_template.trim();
            if !trimmed.is_empty() && self.anonymous_public_callsites.len() < 256 {
                self.anonymous_public_callsites.insert(trimmed.to_string());
            }
        }
    }

    /// Rule 6: Write/mutation requests targeting an active fixture ID in `path` are pre-authorized
    /// when `created_by_holmes == true` OR `vault_test_roles` contains `fixture.owner_role`.
    pub fn is_write_target_preauthorized(
        &self,
        path: &str,
        vault_test_roles: &BTreeSet<String>,
    ) -> bool {
        let tokens = extract_path_and_query_tokens(path);
        if tokens.is_empty() {
            return false;
        }
        self.fixtures.iter().any(|fixture| {
            !fixture.tombstoned
                && tokens.iter().any(|tok| tok == &fixture.id_value)
                && (fixture.created_by_holmes
                    || vault_test_roles.contains(&fixture.owner_role)
                    || vault_test_roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&fixture.owner_role)))
        })
    }

    /// Rule 8: Mark matching active fixtures as `tombstoned = true` on `DELETE` `2xx` / `204`.
    pub fn mark_deleted_on_path(&mut self, path: &str) -> usize {
        let tokens = extract_path_and_query_tokens(path);
        if tokens.is_empty() {
            return 0;
        }
        let (path_entity, _) = infer_path_entity_and_detail_id(path);
        let mut count = 0usize;
        for fixture in &mut self.fixtures {
            if !fixture.tombstoned
                && tokens.iter().any(|tok| tok == &fixture.id_value)
                && (path_entity == "resource" || fixture.entity_type == path_entity)
            {
                fixture.tombstoned = true;
                count += 1;
            }
        }
        if count == 0 {
            for fixture in &mut self.fixtures {
                if !fixture.tombstoned && tokens.iter().any(|tok| tok == &fixture.id_value) {
                    fixture.tombstoned = true;
                    count += 1;
                }
            }
        }
        count
    }

    /// Upsert a single validated `DomainFixture` enforcing Rule 7 (cap 8 active per `(entity_type, owner_role)`).
    pub fn upsert_fixture(&mut self, incoming: DomainFixture) {
        let entity = normalize_entity_name(&incoming.entity_type);
        let id_val = incoming.id_value.trim().to_string();
        let owner = incoming.owner_role.trim().to_string();
        if entity.is_empty() || id_val.is_empty() || owner.is_empty() {
            return;
        }
        if let Some(pos) = self.fixtures.iter().position(|f| {
            f.entity_type == entity
                && f.id_value == id_val
                && f.owner_role.eq_ignore_ascii_case(&owner)
        }) {
            let mut updated = self.fixtures.remove(pos);
            updated.created_by_holmes |= incoming.created_by_holmes;
            updated.verified |= incoming.verified;
            if incoming.tombstoned {
                updated.tombstoned = true;
            } else if incoming.created_by_holmes {
                updated.tombstoned = false;
            }
            updated.credential_epoch = updated.credential_epoch.max(incoming.credential_epoch);
            self.fixtures.push(updated);
            return;
        }

        if !incoming.tombstoned {
            let active_indices: Vec<usize> = self
                .fixtures
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    !f.tombstoned
                        && f.entity_type == entity
                        && f.owner_role.eq_ignore_ascii_case(&owner)
                })
                .map(|(idx, _)| idx)
                .collect();
            if active_indices.len() >= MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE {
                let evict_idx = active_indices
                    .iter()
                    .copied()
                    .find(|&idx| !self.fixtures[idx].verified)
                    .unwrap_or(active_indices[0]);
                self.fixtures.remove(evict_idx);
            }
        }

        if self.fixtures.len() >= 1024
            && let Some(tomb_idx) = self.fixtures.iter().position(|f| f.tombstoned)
        {
            self.fixtures.remove(tomb_idx);
        }

        self.fixtures.push(DomainFixture {
            entity_type: entity,
            id_value: id_val,
            owner_role: owner,
            created_by_holmes: incoming.created_by_holmes,
            verified: incoming.verified,
            tombstoned: incoming.tombstoned,
            credential_epoch: incoming.credential_epoch,
        });
    }

    /// Deterministically harvest entity fixtures and internal target URLs/hosts from a `2xx` JSON response
    /// following all 8 `DomainFixtureBag` rules.
    #[allow(clippy::too_many_arguments)]
    pub fn harvest_from_json_response(
        &mut self,
        origin: &str,
        path: &str,
        method: &str,
        role: &str,
        is_write_creation: bool,
        json_body: &str,
        credential_epoch: u64,
    ) -> Vec<DomainFixture> {
        let method_up = method.trim().to_ascii_uppercase();
        if method_up == "DELETE" {
            self.mark_deleted_on_path(path);
            return Vec::new();
        }

        let owner_role = if role.trim().is_empty() {
            "none".to_string()
        } else {
            role.trim().to_string()
        };
        let (path_entity, path_detail_id) = infer_path_entity_and_detail_id(path);
        let path_is_single_entity_detail = path_detail_id.is_some();

        // Rule 5: Subsequent `200 GET /{entity}/{id}` promotes matching candidate fixture to `verified = true`.
        if method_up == "GET"
            && let Some(ref detail_id) = path_detail_id
        {
            for existing in &mut self.fixtures {
                if !existing.tombstoned
                    && existing.id_value == *detail_id
                    && (path_entity == "resource" || existing.entity_type == path_entity)
                {
                    existing.verified = true;
                }
            }
        }

        let trimmed = json_body.trim();
        if trimmed.is_empty() || trimmed.len() > 512 * 1024 {
            return Vec::new();
        }
        let Ok(root_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return Vec::new();
        };

        let mut harvested = Vec::new();
        let mut ctx = FixtureHarvestCtx {
            origin,
            path_entity: &path_entity,
            path_is_single_entity_detail,
            method_is_get: method_up == "GET",
            is_write_creation,
            owner_role: &owner_role,
            credential_epoch,
        };
        walk_json_for_fixtures(
            &root_val,
            None,
            false,
            None,
            0,
            &mut ctx,
            &mut harvested,
            &mut self.internal_target_candidates,
        );

        for item in &harvested {
            self.upsert_fixture(item.clone());
        }
        harvested
    }
}

struct FixtureHarvestCtx<'a> {
    origin: &'a str,
    path_entity: &'a str,
    path_is_single_entity_detail: bool,
    method_is_get: bool,
    is_write_creation: bool,
    owner_role: &'a str,
    credential_epoch: u64,
}

fn extract_path_and_query_tokens(path: &str) -> Vec<String> {
    let no_frag = path.split_once('#').map(|(h, _)| h).unwrap_or(path);
    let (path_part, query_opt) = match no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (no_frag, None),
    };
    let mut out = Vec::new();
    for seg in path_part.split('/') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        out.push(s.to_string());
        if let Some((stem, ext)) = s.rsplit_once('.')
            && !stem.is_empty()
            && matches!(ext, "json" | "xml" | "html" | "pdf" | "csv")
        {
            out.push(stem.to_string());
        }
    }
    if let Some(q) = query_opt {
        for pair in q.split('&') {
            if let Some((_, rv)) = pair.split_once('=') {
                let v = percent_decode_lossy(rv);
                let vt = v.trim();
                if !vt.is_empty() {
                    out.push(vt.to_string());
                }
            }
        }
    }
    out
}

fn singularize_noun(raw: &str) -> String {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return String::new();
    }
    if let Some(stem) = lc.strip_suffix("ies")
        && !stem.is_empty()
    {
        return format!("{stem}y");
    }
    if let Some(stem) = lc.strip_suffix("sses")
        && !stem.is_empty()
    {
        return format!("{stem}ss");
    }
    if (lc.ends_with("ches") || lc.ends_with("shes") || lc.ends_with("xes") || lc.ends_with("zes"))
        && lc.len() > 4
    {
        return lc[..lc.len() - 2].to_string();
    }
    if lc.ends_with("ses") && lc.len() > 4 && !lc.ends_with("uses") {
        return lc[..lc.len() - 2].to_string();
    }
    if lc.ends_with('s')
        && !lc.ends_with("ss")
        && !lc.ends_with("us")
        && !lc.ends_with("is")
        && lc.len() > 2
    {
        return lc[..lc.len() - 1].to_string();
    }
    lc
}

fn camel_to_snake(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() {
            if prev_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else if matches!(ch, '_' | '-') && !out.is_empty() && !out.ends_with('_') {
            out.push('_');
            prev_lower_or_digit = false;
        }
    }
    out.trim_matches('_').to_string()
}

fn normalize_entity_name(raw: &str) -> String {
    let snake = camel_to_snake(raw);
    if snake.is_empty() {
        return "resource".to_string();
    }
    singularize_noun(&snake)
}

fn is_api_boilerplate_segment(seg_lc: &str) -> bool {
    matches!(
        seg_lc,
        "api"
            | "rest"
            | "rpc"
            | "graphql"
            | "gateway"
            | "web"
            | "app"
            | "public"
            | "private"
            | "internal"
            | "external"
            | "detail"
            | "details"
            | "info"
            | "list"
            | "create"
            | "update"
            | "delete"
            | "remove"
            | "cancel"
            | "lock"
            | "apply"
    ) || (seg_lc.starts_with('v')
        && seg_lc.len() <= 4
        && seg_lc[1..].bytes().all(|b| b.is_ascii_digit()))
}

fn looks_like_path_detail_id(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let lc = seg.to_ascii_lowercase();
    if is_api_boilerplate_segment(&lc) {
        return false;
    }
    if segment_is_identifier(seg) {
        return true;
    }
    // Also recognize hyphen/underscore-prefixed handles with digits like `chk-9001` or `ord_1001`.
    seg.len() <= 64
        && seg.bytes().any(|b| b.is_ascii_digit())
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn infer_path_entity_and_detail_id(path: &str) -> (String, Option<String>) {
    let no_frag = path.split_once('#').map(|(h, _)| h).unwrap_or(path);
    let path_only = no_frag.split_once('?').map(|(p, _)| p).unwrap_or(no_frag);
    let segs: Vec<&str> = path_only
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return ("resource".to_string(), None);
    }
    let last = segs[segs.len() - 1];
    let detail_id = if looks_like_path_detail_id(last) {
        Some(last.to_string())
    } else {
        None
    };
    for seg in segs.iter().rev() {
        if looks_like_path_detail_id(seg) {
            continue;
        }
        let lc = seg.to_ascii_lowercase();
        if is_api_boilerplate_segment(&lc) {
            continue;
        }
        let ent = normalize_entity_name(seg);
        if !ent.is_empty() {
            return (ent, detail_id);
        }
    }
    ("resource".to_string(), detail_id)
}

/// Rule 2: Hard blacklist of scalar metadata keys that must NEVER be harvested as entity IDs.
fn is_blacklisted_fixture_scalar_key(key: &str) -> bool {
    let snake = camel_to_snake(key);
    if snake.is_empty() {
        return true;
    }
    if snake.contains("time") || snake.ends_with("_at") {
        return true;
    }
    matches!(
        snake.as_str(),
        "code"
            | "errcode"
            | "err_code"
            | "error_code"
            | "errno"
            | "status"
            | "status_code"
            | "http_status"
            | "total"
            | "total_count"
            | "total_pages"
            | "count"
            | "page"
            | "page_no"
            | "pageno"
            | "page_num"
            | "pagenum"
            | "per_page"
            | "size"
            | "page_size"
            | "pagesize"
            | "limit"
            | "offset"
            | "cursor"
            | "version"
            | "ver"
            | "seq"
            | "port"
            | "ttl"
            | "expires_in"
            | "age"
            | "amount"
            | "price"
            | "balance"
            | "fee"
            | "rate"
            | "score"
            | "ok"
            | "success"
            | "msg"
            | "message"
            | "error"
            | "reason"
            | "trace_id"
            | "request_id"
            | "req_id"
            | "span_id"
            | "correlation_id"
    )
}

fn is_generic_envelope_container_key(key: &str) -> bool {
    let lc = camel_to_snake(key);
    matches!(
        lc.as_str(),
        "data"
            | "result"
            | "results"
            | "items"
            | "list"
            | "records"
            | "rows"
            | "nodes"
            | "edges"
            | "content"
            | "payload"
            | "body"
            | "response"
    )
}

fn is_non_entity_container_key(key: &str) -> bool {
    let lc = camel_to_snake(key);
    matches!(
        lc.as_str(),
        "meta" | "metadata" | "pagination" | "page_info" | "error" | "errors" | "headers" | "debug"
    )
}

/// Extract explicit entity prefix from `*_id`, `*Id`, or `uuid` keys (Rule 1 & 2).
fn extract_explicit_entity_id_key(key: &str, fallback_entity: &str) -> Option<String> {
    let trimmed = key.trim();
    if trimmed.eq_ignore_ascii_case("uuid") {
        return Some(fallback_entity.to_string());
    }
    let snake = camel_to_snake(trimmed);
    if let Some(prefix) = snake.strip_suffix("_id")
        && !prefix.is_empty()
        && !matches!(
            prefix,
            "trace" | "request" | "req" | "span" | "correlation" | "app" | "client" | "chain"
        )
    {
        return Some(singularize_noun(prefix));
    }
    if let Some(prefix) = snake.strip_suffix("_uuid")
        && !prefix.is_empty()
    {
        return Some(singularize_noun(prefix));
    }
    None
}

/// Rule 3: Accept positive integer IDs (`> 0`, e.g. `"1001"`, `"1002"`, `"7"`) with NO minimum
/// string length, and non-empty opaque handle strings; reject `""`, `"0"`, `"-1"`, `"null"`, `"true"`, `"false"`.
fn parse_valid_fixture_id(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                (u > 0).then(|| u.to_string())
            } else if let Some(i) = n.as_i64() {
                (i > 0).then(|| i.to_string())
            } else {
                None
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return None;
            }
            let lc = trimmed.to_ascii_lowercase();
            if matches!(
                lc.as_str(),
                "null"
                    | "none"
                    | "nil"
                    | "undefined"
                    | "true"
                    | "false"
                    | "nan"
                    | "ok"
                    | "error"
                    | "fail"
                    | "failed"
                    | "denied"
                    | "forbidden"
                    | "unauthorized"
            ) {
                return None;
            }
            let num_check = trimmed.strip_prefix('+').unwrap_or(trimmed);
            if trimmed.starts_with('-') && trimmed[1..].bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if !num_check.is_empty() && num_check.bytes().all(|b| b.is_ascii_digit()) {
                let parsed = num_check.parse::<u128>().ok()?;
                return (parsed > 0).then(|| parsed.to_string());
            }
            Some(trimmed.to_string())
        }
        _ => None,
    }
}

fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unspecified(),
    }
}

fn is_internal_hostname(host: &str) -> bool {
    let h = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_internal_ip(ip);
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".internal")
        || h.ends_with(".local")
        || h.ends_with(".svc")
        || h.ends_with(".cluster.local")
        || h.ends_with(".intranet")
        || h.ends_with(".corp")
        || h.ends_with(".lan")
        || !h.contains('.')
}

fn maybe_harvest_internal_target(
    origin: &str,
    parent_key: Option<&str>,
    raw_val: &str,
    candidates: &mut BTreeSet<String>,
) {
    if candidates.len() >= 64 {
        return;
    }
    let trimmed = raw_val.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return;
    }
    let origin_host_port = Url::parse(origin).ok().map(|u| {
        (
            u.host_str().unwrap_or("").to_ascii_lowercase(),
            u.port_or_known_default(),
        )
    });

    let key_hints_internal = parent_key.is_some_and(|k| {
        let lc = camel_to_snake(k);
        lc.contains("internal")
            || lc.contains("metadata")
            || lc.contains("intranet")
            || lc.contains("upstream")
            || lc.contains("backend")
    });

    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && let Ok(u) = Url::parse(trimmed)
        && let Some(h) = u.host_str()
    {
        let same_as_origin = origin_host_port
            .as_ref()
            .is_some_and(|(oh, op)| oh.eq_ignore_ascii_case(h) && *op == u.port_or_known_default());
        if !same_as_origin && (is_internal_hostname(h) || key_hints_internal) {
            candidates.insert(trimmed.to_string());
            return;
        }
    }

    if key_hints_internal && !trimmed.contains(char::is_whitespace) && !trimmed.starts_with('/') {
        let probe_url = format!("http://{trimmed}");
        if let Ok(u) = Url::parse(&probe_url)
            && let Some(h) = u.host_str()
            && is_internal_hostname(h)
        {
            candidates.insert(probe_url);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_json_for_fixtures(
    val: &serde_json::Value,
    parent_key: Option<&str>,
    in_collection_item: bool,
    collection_entity: Option<&str>,
    depth: usize,
    ctx: &mut FixtureHarvestCtx<'_>,
    out: &mut Vec<DomainFixture>,
    internal_candidates: &mut BTreeSet<String>,
) {
    if depth > 10 {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            maybe_harvest_internal_target(ctx.origin, parent_key, s, internal_candidates);
        }
        serde_json::Value::Array(arr) => {
            let inferred_col_entity = parent_key
                .filter(|k| {
                    !is_generic_envelope_container_key(k) && !is_non_entity_container_key(k)
                })
                .map(normalize_entity_name);
            let eff_col_entity = inferred_col_entity
                .as_deref()
                .or(collection_entity)
                .unwrap_or(ctx.path_entity);
            for item in arr.iter().take(64) {
                walk_json_for_fixtures(
                    item,
                    parent_key,
                    true,
                    Some(eff_col_entity),
                    depth + 1,
                    ctx,
                    out,
                    internal_candidates,
                );
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let serde_json::Value::String(s) = v {
                    maybe_harvest_internal_target(ctx.origin, Some(k), s, internal_candidates);
                }
                if is_non_entity_container_key(k) {
                    continue;
                }
                if matches!(
                    v,
                    serde_json::Value::Number(_) | serde_json::Value::String(_)
                ) {
                    if is_blacklisted_fixture_scalar_key(k) {
                        continue;
                    }
                    let fallback_entity = collection_entity
                        .or_else(|| {
                            parent_key
                                .filter(|pk| !is_generic_envelope_container_key(pk))
                                .map(|_| "")
                        })
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| {
                            parent_key
                                .filter(|pk| !is_generic_envelope_container_key(pk))
                                .map(normalize_entity_name)
                                .unwrap_or_else(|| ctx.path_entity.to_string())
                        });

                    let slot_entity: Option<String> = if let Some(explicit_ent) =
                        extract_explicit_entity_id_key(k, &fallback_entity)
                    {
                        Some(explicit_ent)
                    } else if k.trim().eq_ignore_ascii_case("id") {
                        if in_collection_item {
                            Some(collection_entity.unwrap_or(ctx.path_entity).to_string())
                        } else if ctx.is_write_creation
                            || ctx.path_is_single_entity_detail
                            || parent_key.is_some_and(|pk| {
                                !is_generic_envelope_container_key(pk)
                                    && !is_non_entity_container_key(pk)
                            })
                            || (ctx.path_entity != "resource"
                                && (parent_key.is_none()
                                    || parent_key.is_some_and(is_generic_envelope_container_key)))
                        {
                            Some(fallback_entity)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(entity_type) = slot_entity
                        && let Some(id_value) = parse_valid_fixture_id(v)
                    {
                        let created_by_holmes = ctx.is_write_creation;
                        let verified = if ctx.is_write_creation {
                            true
                        } else {
                            ctx.method_is_get
                                && ctx.path_is_single_entity_detail
                                && !in_collection_item
                        };
                        out.push(DomainFixture {
                            entity_type,
                            id_value,
                            owner_role: ctx.owner_role.to_string(),
                            created_by_holmes,
                            verified,
                            tombstoned: false,
                            credential_epoch: ctx.credential_epoch,
                        });
                    }
                } else {
                    walk_json_for_fixtures(
                        v,
                        Some(k),
                        false,
                        collection_entity,
                        depth + 1,
                        ctx,
                        out,
                        internal_candidates,
                    );
                }
            }
        }
        _ => {}
    }
}
