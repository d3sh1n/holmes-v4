use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::finding::normalize_web_origin_url;
use super::policy::normalize_rule_host;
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
    WaitingAsyncOob,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound_web_origin: Option<String>,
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

    /// True ONLY for broad multi-asset estate scopes (`Organization` or `DomainWildcard`),
    /// whereas concrete single-point targets (`WebOrigin`, `HostPort`, `Cidr`, `RepoPath`,
    /// `BinaryFile`, `ContainerLab`) return `false` (`v4.4 A6`).
    pub fn is_broad_estate_target(&self) -> bool {
        matches!(
            self,
            Self::Organization { .. } | Self::DomainWildcard { .. }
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
            Self::RepoPath {
                id,
                path,
                commit,
                bound_web_origin,
            } => Self::RepoPath {
                id: id.clone(),
                path: path.clone(),
                commit: commit.clone(),
                bound_web_origin: bound_web_origin
                    .as_deref()
                    .and_then(normalize_web_origin_url),
            },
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
            Self::RepoPath {
                id,
                path,
                commit,
                bound_web_origin,
            } => {
                ensure(valid_id(id), "repo target id is invalid")?;
                ensure(valid_text(path, 1024), "repo target path is invalid")?;
                if let Some(c) = commit {
                    ensure(valid_text(c, 128), "repo commit reference is invalid")?;
                }
                if let Some(bwo) = bound_web_origin {
                    ensure(
                        normalize_web_origin_url(bwo).is_some(),
                        "repo target bound_web_origin must be a valid bare http(s)://host[:port] origin",
                    )?;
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

pub(super) fn is_valid_domain_label_sequence(domain: &str) -> bool {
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

/// Dynamic client-IP rotation policy attached to an `OriginTransportProfile` (`v4.6.1` `VC3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum IpHeaderRotationMode {
    #[default]
    Disabled,
    /// Fresh non-reserved IPv4 pinned across one Attempt or verification replay, rotated across runs.
    PerAttemptFreshIpv4 { header_name: String },
    /// Fresh non-reserved IPv4 rotated on every outgoing HTTP request.
    PerRequestFreshIpv4 { header_name: String },
}

/// Ledger-persisted ambient browser/wire baseline for an authorized Origin (`v4.6.1` `VC3`).
///
/// Stores ONLY non-credential baseline wire headers (e.g. `Origin`, `Referer`, `Sec-Fetch-*`,
/// `X-Requested-With`, pinned browser `User-Agent`, pacing). Credential material (`Authorization`,
/// `Cookie`, API keys) is strictly rejected so secrets never leak outside the Vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OriginTransportProfile {
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub default_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub ip_header_strategy: IpHeaderRotationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_pacing_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_artifact_hash: Option<String>,
    /// Optional primitive/capability ID that owns `ip_header_strategy` or bypass headers in this
    /// profile (`v4.6.3`). When that primitive is revoked/invalidated, linked headers are stripped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_primitive_id: Option<String>,
    #[serde(default)]
    pub updated_at_revision: u64,
}

impl OriginTransportProfile {
    pub fn validate(&self) -> Result<()> {
        let norm = normalize_web_origin_url(&self.origin).ok_or_else(|| {
            crate::Error::Denied(format!(
                "OriginTransportProfile requires a valid http/https Web Origin, got '{}'",
                self.origin
            ))
        })?;
        ensure(
            !norm.is_empty() && norm.len() <= 256,
            "OriginTransportProfile origin is invalid",
        )?;
        if let Some(ref ua) = self.pinned_user_agent {
            ensure(
                !ua.trim().is_empty()
                    && ua.len() <= 512
                    && !ua.chars().any(|c| matches!(c, '\r' | '\n')),
                "OriginTransportProfile pinned_user_agent must be 1..=512 non-CRLF bytes",
            )?;
        }
        ensure(
            self.default_headers.len() <= 32,
            "OriginTransportProfile default_headers cannot exceed 32 entries",
        )?;
        for (k, v) in &self.default_headers {
            let kt = k.trim();
            ensure(
                !kt.is_empty()
                    && kt.len() <= 128
                    && !kt.chars().any(char::is_whitespace)
                    && !v.chars().any(|c| matches!(c, '\r' | '\n'))
                    && v.len() <= 1024,
                format!("OriginTransportProfile header '{k}' is malformed"),
            )?;
            ensure(
                !crate::redact::is_sensitive_header_name(kt),
                format!(
                    "OriginTransportProfile default_headers forbids sensitive credential header '{k}'; store credentials in Vault"
                ),
            )?;
        }
        match &self.ip_header_strategy {
            IpHeaderRotationMode::Disabled => {}
            IpHeaderRotationMode::PerAttemptFreshIpv4 { header_name }
            | IpHeaderRotationMode::PerRequestFreshIpv4 { header_name } => {
                let ht = header_name.trim();
                ensure(
                    !ht.is_empty()
                        && ht.len() <= 128
                        && !ht.chars().any(char::is_whitespace)
                        && !crate::redact::is_sensitive_header_name(ht),
                    "OriginTransportProfile ip_header_strategy header_name is invalid or sensitive",
                )?;
            }
        }
        if let Some(ms) = self.min_pacing_ms {
            ensure(
                ms <= 60_000,
                "OriginTransportProfile min_pacing_ms cannot exceed 60000ms",
            )?;
        }
        if let Some(ref h) = self.anchor_artifact_hash {
            ensure(
                valid_hash(h),
                "OriginTransportProfile anchor_artifact_hash is malformed",
            )?;
        }
        if let Some(ref pid) = self.bound_primitive_id {
            ensure(
                crate::valid_id(pid),
                "OriginTransportProfile bound_primitive_id is invalid",
            )?;
        }
        Ok(())
    }
}

/// Circuit-breaker perimeter posture state machine for an in-scope Web Origin (`v4.6.1`–`v4.6.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OriginPerimeterState {
    #[default]
    Clear,
    Blocked {
        detected_at_revision: u64,
        status_code: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sample_artifact_hash: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affected_paths: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// True once deterministic `E7.4` reflex probing has completed without clearing the gate.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reflex_exhausted: bool,
    },
    Diagnosing {
        detected_at_revision: u64,
        status_code: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sample_artifact_hash: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affected_paths: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reflex_exhausted: bool,
        #[serde(default)]
        diagnostic_epoch: u64,
    },
    ProvisionalClear {
        cleared_at_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        anchor_artifact_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    VerifiedClear {
        cleared_at_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clear_evidence_hash: Option<String>,
    },
    HardBlocked {
        detected_at_revision: u64,
        status_code: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sample_artifact_hash: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affected_paths: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default)]
        cooldown_until_ms: u64,
    },
}

impl OriginPerimeterState {
    pub fn is_clear(&self) -> bool {
        matches!(self, Self::Clear | Self::VerifiedClear { .. })
    }

    pub fn is_blocked_or_diagnosing(&self) -> bool {
        matches!(self, Self::Blocked { .. } | Self::Diagnosing { .. })
    }

    pub fn is_provisional_clear(&self) -> bool {
        matches!(self, Self::ProvisionalClear { .. })
    }

    pub fn is_hard_blocked(&self) -> bool {
        matches!(self, Self::HardBlocked { .. })
    }

    pub fn is_hard_blocked_at(&self, now_ms: u64) -> bool {
        matches!(
            self,
            Self::HardBlocked {
                cooldown_until_ms,
                ..
            } if *cooldown_until_ms == 0 || now_ms == 0 || now_ms < *cooldown_until_ms
        )
    }

    pub fn detected_at_revision(&self) -> Option<u64> {
        match self {
            Self::Blocked {
                detected_at_revision,
                ..
            }
            | Self::Diagnosing {
                detected_at_revision,
                ..
            }
            | Self::HardBlocked {
                detected_at_revision,
                ..
            } => Some(*detected_at_revision),
            Self::Clear | Self::ProvisionalClear { .. } | Self::VerifiedClear { .. } => None,
        }
    }

    pub fn reflex_exhausted(&self) -> bool {
        match self {
            Self::Blocked {
                reflex_exhausted, ..
            }
            | Self::Diagnosing {
                reflex_exhausted, ..
            } => *reflex_exhausted,
            _ => false,
        }
    }
}

/// Gate classification on an endpoint surface blocked during probing (`v4.6.1`–`v4.6.3`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceGateKind {
    IpOrRateGate,
    RoleOrAclGate,
    AuthSessionGate,
    /// Input/media-type/method validator or filter rejection (`400/405/415/422`).
    FilterOrValidatorGate,
}

/// Structured gate-block record enabling deterministic Intra-Origin `E7.5` retroactive unblock
/// (`SurfaceBlockRecord ⋈ ExploitPrimitive`) without exhausting `max_opaque_pivots_per_surface` (`VC2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SurfaceBlockRecord {
    pub origin: String,
    pub path_template: String,
    pub method: String,
    pub gate_kind: SurfaceGateKind,
    pub status_code: u16,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_intent_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_finding_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_artifact_hash: Option<String>,
    pub last_blocked_revision: u64,
}

impl SurfaceBlockRecord {
    pub fn canonical_key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.origin.trim(),
            self.method.trim().to_ascii_uppercase(),
            self.path_template.trim()
        )
    }
}
