//! Native web vulnerability-intel retrieval (`#90`): the outbound leak guard, the
//! strict-public transport shared by `web_fetch` and the key-free advisory channel, and
//! that channel's OSV / GitHub Advisories / NVD queries.
//!
//! Everything here treats third-party content as untrusted input:
//! - No argument leaves the host before the data-driven guard has scanned it.
//! - Transport never uses the upstream proxy: an HTTP proxy is handed the hostname
//!   (`CONNECT host:443`) and resolves it itself, which would void the address check. The
//!   connection is pinned to addresses validated as public right here.
//!
//! External intel is reference data. Turning it into a finding goes through the kernel
//! provenance guard (`CaseState::ensure_target_measured_evidence`) and Truth Gate #2.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use holmes_kernel::{
    ActorRole, ArtifactMeta, CaseState, CaseStore, DenialKind, ExecutionRecord, ExecutionStatus,
    TargetSpec, WEB_INTEL_SEARCH_MEDIA_TYPE, WEB_SEARCH_TOOL, WebIntelUsage,
};
use serde_json::{Value, json};
use url::Url;

use crate::broker::{RuntimeBroker, is_forbidden_non_public_ip};
use crate::redaction::{harvest_artifact_secret_literals, is_sensitive_json_key_name};
use crate::{Result, RuntimeError, now_ms};

/// Shortest credential value the guard treats as a secret (shorter ones are protocol noise).
pub const INTEL_GUARD_MIN_SECRET_BYTES: usize = 6;
/// Largest response read over the intel transport, in bytes.
pub const MAX_INTEL_FETCH_BYTES: usize = 2 * 1024 * 1024;
const INTEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const INTEL_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
const INTEL_DNS_TIMEOUT: Duration = Duration::from_secs(8);
const INTEL_USER_AGENT: &str = "holmes-v4/4.0 (+https://github.com/d3sh1n/holmes-v4) web-intel";
const HTTP_WIRE_MEDIA_TYPE: &str = "application/vnd.holmes.http+json";
/// Upper bound read from the credential vault when the guard is built.
const MAX_VAULT_BYTES: usize = 1024 * 1024;
/// Wire artifacts inspected for harvested credentials (most recent first, in chunks).
const INTEL_HARVEST_CHUNK: usize = 8;
const INTEL_HARVEST_CHUNKS: usize = 4;

/// Second-level labels that belong to the public suffix (`example.com.cn`): the apex that
/// identifies the customer keeps three labels instead of two.
const SECOND_LEVEL_PUBLIC_LABELS: [&str; 7] = ["com", "net", "org", "gov", "edu", "ac", "co"];
/// Longest text that can spell one IPv6 address.
const MAX_IPV6_TEXT: usize = 45;

/// Credential values that are protocol vocabulary, not secrets.
const NON_SECRET_VALUES: &[&str] = &[
    "bearer",
    "basic",
    "digest",
    "oauth",
    "none",
    "null",
    "undefined",
    "true",
    "false",
    "cookie",
    "session",
    "token",
    "password",
    "passwd",
    "secret",
    "admin",
    "apikey",
    "authorization",
    "anonymous",
];

static GITHUB_HEADERS: [(&str, &str); 2] = [
    ("Accept", "application/vnd.github+json"),
    ("X-GitHub-Api-Version", "2022-11-28"),
];

/// Clip `text` to at most `max` bytes on a char boundary.
pub(crate) fn clip_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

// ---------------------------------------------------------------------------
// Outbound leak guard
// ---------------------------------------------------------------------------

/// Case-identifying data that must never appear in an outbound intel request.
#[derive(Clone, Debug, Default)]
pub struct IntelGuard {
    /// `(term, category)`: names folded the way [`canonical_name`] does, credentials verbatim;
    /// longest first.
    terms: Vec<(String, &'static str)>,
    /// Target and discovered-asset addresses as parsed values, so that any spelling of one
    /// of them is caught.
    addresses: Vec<IpAddr>,
    /// `TargetSpec::Cidr` scopes as `(network address, prefix length)`.
    networks: Vec<(IpAddr, u8)>,
}

/// Inputs that feed [`IntelGuard`]; the cached guard is rebuilt only when they change. Any
/// ledger change (a target replaced, a program renamed, a wire capture stored) moves the
/// revision; the vault file can change without an event of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntelGuardCacheKey {
    revision: u64,
    vault_file: (u64, u64, u32),
    credentials_file: (u64, u64, u32),
}

impl IntelGuardCacheKey {
    pub fn cache_key(state: &CaseState, store: &CaseStore) -> Self {
        let stat_tuple = |p: &std::path::Path| -> (u64, u64, u32) {
            std::fs::metadata(p)
                .map(|meta| {
                    let modified = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| (d.as_secs(), d.subsec_nanos()))
                        .unwrap_or((0, 0));
                    (meta.len(), modified.0, modified.1)
                })
                .unwrap_or((0, 0, 0))
        };
        Self {
            revision: state.revision,
            vault_file: stat_tuple(&store.directory().join("vault/auth_profiles.json")),
            credentials_file: stat_tuple(&store.workspace_dir().join("auth_profiles.json")),
        }
    }
}

/// Accumulates [`IntelGuard`] input while it is built from Case data.
#[derive(Default)]
struct GuardBuilder {
    terms: Vec<(String, &'static str)>,
    addresses: Vec<IpAddr>,
    networks: Vec<(IpAddr, u8)>,
}

impl GuardBuilder {
    fn push(&mut self, category: &'static str, raw: &str, min_len: usize) {
        // Stored the way `violation` folds the text it searches.
        let term = canonical_name(raw);
        if term.len() >= min_len && !term.is_empty() {
            self.terms.push((term, category));
        }
    }

    fn push_credential(&mut self, raw: &str) {
        self.push_credential_with_category(raw, "credential");
    }

    fn push_vault_credential(&mut self, raw: &str) {
        self.push_credential_with_category(raw, "vault_credential");
    }

    fn push_credential_with_category(&mut self, raw: &str, category: &'static str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let add_tok = |out: &mut Vec<String>, tok: &str| {
            let clean = tok.trim().trim_matches(['"', '\'']);
            if !clean.is_empty() {
                out.push(clean.to_string());
                let unpadded = clean.trim_end_matches('=');
                if unpadded.len() != clean.len() && !unpadded.is_empty() {
                    out.push(unpadded.to_string());
                }
            }
        };
        let mut owned: Vec<String> = Vec::new();
        if trimmed.contains(';') {
            // Cookie / Set-Cookie header carrying several `name=value` attributes.
            // Never register cookie names (public identifiers) or non-secret preference/region/
            // telemetry cookie values as secret literals — only genuine credential values.
            for part in trimmed.split(';') {
                let part = part.trim();
                if let Some((k, v)) = part.split_once('=') {
                    if !holmes_kernel::is_non_secret_cookie_pair(k, v) {
                        add_tok(&mut owned, v);
                    }
                } else {
                    add_tok(&mut owned, part);
                }
            }
        } else if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace)
            && !scheme.contains('=')
            && !rest.trim().chars().any(char::is_whitespace)
        {
            // Authorization-style `<Scheme> <secret>` (including Base64 `Basic ...=` / `Bearer ...=`).
            add_tok(&mut owned, rest);
        } else if let Some((k, v)) = trimmed.split_once('=')
            && !k.trim().is_empty()
            && !v.trim_end_matches('=').is_empty()
            && k.trim()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            // Single `name=value` pair (e.g. `sessionid=dXNlcjpzZWNyZXQ=`): protect the secret
            // value and full pair, never the bare cookie/parameter name `k`.
            if !holmes_kernel::is_non_secret_cookie_pair(k, v) {
                add_tok(&mut owned, v);
                add_tok(&mut owned, trimmed);
            }
        } else {
            add_tok(&mut owned, trimmed);
        }
        for candidate in &owned {
            let candidate = candidate.as_str();
            if candidate.len() < INTEL_GUARD_MIN_SECRET_BYTES
                || candidate.chars().any(char::is_whitespace)
                || candidate.contains("://")
                || candidate.contains('@')
                || NON_SECRET_VALUES.contains(&candidate.to_ascii_lowercase().as_str())
            {
                continue;
            }
            self.terms.push((candidate.to_string(), category));
        }
    }

    /// Add a target host: an address as a value, a name together with its
    /// customer-identifying apex. Single-label intranet names carry no registrable identity
    /// worth matching.
    fn push_host(&mut self, host: &str) {
        let host = host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.addresses.push(ip);
            return;
        }
        if !host.contains('.') || host == "localhost" {
            return;
        }
        self.push("target host", &host, 4);
        let labels: Vec<&str> = host.split('.').collect();
        let apex_labels = if labels.len() >= 3
            && labels[labels.len() - 1].len() == 2
            && SECOND_LEVEL_PUBLIC_LABELS.contains(&labels[labels.len() - 2])
        {
            3
        } else {
            2
        };
        if labels.len() > apex_labels {
            let apex = labels[labels.len() - apex_labels..].join(".");
            self.push("target domain", &apex, 4);
        }
    }

    fn finish(mut self) -> IntelGuard {
        self.terms
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        self.terms.dedup_by(|a, b| a.0 == b.0);
        self.addresses.sort();
        self.addresses.dedup();
        self.networks.sort();
        self.networks.dedup();
        IntelGuard {
            terms: self.terms,
            addresses: self.addresses,
            networks: self.networks,
        }
    }
}

/// `(network address, prefix length)` for a CIDR written as `a.b.c.d/n` or `x::/n`.
fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = cidr.trim().split_once('/')?;
    let address: IpAddr = address.trim().parse().ok()?;
    let prefix: u8 = prefix.trim().parse().ok()?;
    let max_prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix <= max_prefix).then_some((address, prefix))
}

fn network_contains(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix as u32)
            };
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

/// Every IP address literal in `text`: dotted-quad IPv4 and IPv6 in any of its spellings.
fn ip_literals(text: &str) -> Vec<IpAddr> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for start in 0..bytes.len() {
        if !bytes[start].is_ascii_digit() {
            continue;
        }
        let mut end = start;
        while end < bytes.len()
            && end - start < 15
            && (bytes[end].is_ascii_digit() || bytes[end] == b'.')
        {
            end += 1;
        }
        for stop in (start + 7..=end).rev() {
            if let Ok(ip) = text[start..stop].parse::<IpAddr>()
                && ip.is_ipv4()
            {
                out.push(ip);
                break;
            }
        }
    }
    // IPv6 needs at least two colons, and no address is longer than `MAX_IPV6_TEXT`, so only
    // windows that short are tried inside each run of hex digits and colons.
    let mut run_start = None;
    for idx in 0..=text.len() {
        let in_run = idx < text.len()
            && (text.as_bytes()[idx].is_ascii_hexdigit() || text.as_bytes()[idx] == b':');
        if in_run {
            run_start.get_or_insert(idx);
            continue;
        }
        if let Some(start) = run_start.take() {
            let window = &text[start..idx];
            if window.matches(':').count() >= 2 {
                for from in 0..window.len() {
                    let last = (from + MAX_IPV6_TEXT).min(window.len());
                    for to in (from + 2..=last).rev() {
                        if let Ok(ip) = window[from..to].parse::<IpAddr>()
                            && ip.is_ipv6()
                        {
                            out.push(ip);
                        }
                    }
                }
            }
        }
    }
    out
}

impl IntelGuard {
    /// Build from Case data only: declared and discovered hosts, addresses and networks,
    /// organization names, the asset program's id and display names, the credential vault,
    /// and credentials harvested from the most recent wire captures. Nothing here guesses at
    /// what a secret looks like.
    pub fn build(state: &CaseState, store: &CaseStore) -> Self {
        let mut out = GuardBuilder::default();
        let assets = state
            .targets
            .values()
            .chain(state.discovered_assets.values().map(|a| &a.target));
        for target in assets {
            match target {
                TargetSpec::Organization { name, aliases, .. } => {
                    out.push("organization name", name, 4);
                    for alias in aliases {
                        out.push("organization alias", alias, 4);
                    }
                }
                TargetSpec::DomainWildcard { pattern, .. } => {
                    let base = pattern.trim().trim_start_matches("*.");
                    out.push("target domain", base, 4);
                }
                TargetSpec::HostPort { host, .. } => out.push_host(host),
                TargetSpec::WebOrigin { .. } => {
                    if let Some(host) = target.primary_host() {
                        out.push_host(&host);
                    }
                }
                TargetSpec::Cidr { cidr, .. } => {
                    if let Some(network) = parse_cidr(cidr) {
                        out.networks.push(network);
                    }
                }
                TargetSpec::RepoPath { .. }
                | TargetSpec::BinaryFile { .. }
                | TargetSpec::ContainerLab { .. } => {}
            }
        }
        if let Some(program_id) = &state.program_id {
            out.push("asset program id", program_id, 4);
        }
        for name in &state.program_names {
            out.push("asset program name", name, 4);
        }

        // Credential vault (`<case_dir>/vault/auth_profiles.json`, plus any unmigrated
        // legacy `workspace/auth_profiles.json` entries).
        for vault_path in [
            store.directory().join("vault/auth_profiles.json"),
            store.workspace_dir().join("auth_profiles.json"),
        ] {
            let mut vault_text = String::new();
            if let Ok(file) = crate::sandbox::open_nofollow_read(&vault_path) {
                let _ = file
                    .take(MAX_VAULT_BYTES as u64)
                    .read_to_string(&mut vault_text);
            }
            if let Ok(parsed_val) = serde_json::from_str::<Value>(&vault_text) {
                for lit in holmes_kernel::extract_auth_profiles_secret_literals(
                    &parsed_val,
                    INTEL_GUARD_MIN_SECRET_BYTES,
                ) {
                    out.push_vault_credential(&lit);
                }
                if let Value::Array(profiles) = &parsed_val {
                    for profile in profiles {
                        let Some(obj) = profile.as_object() else {
                            continue;
                        };
                        for (key, value) in obj {
                            let secret_field = key == "header_value"
                                || key == "secret"
                                || (is_sensitive_json_key_name(key)
                                    && !key.eq_ignore_ascii_case("header_name")
                                    && !key.eq_ignore_ascii_case("secret_fingerprint"));
                            if !secret_field {
                                continue;
                            }
                            if let Some(text) = value.as_str()
                                && !text.contains("<redacted>")
                                && !text.contains("...")
                            {
                                out.push_vault_credential(text);
                            }
                        }
                    }
                }
            }
        }

        // Credentials seen on the wire, via the harvester the report exporter uses.
        let mut wire: Vec<(&String, &ArtifactMeta)> = state
            .artifacts
            .iter()
            .filter(|(_, meta)| meta.media_type == HTTP_WIRE_MEDIA_TYPE)
            .collect();
        wire.sort_by_key(|(_, meta)| std::cmp::Reverse(meta.captured_at_ms));
        for chunk in wire.chunks(INTEL_HARVEST_CHUNK).take(INTEL_HARVEST_CHUNKS) {
            let hashes: BTreeSet<String> = chunk.iter().map(|(h, _)| (*h).clone()).collect();
            for secret in harvest_artifact_secret_literals(store, &hashes) {
                out.push_credential(&secret);
            }
        }

        out.finish()
    }

    /// First piece of Case data found in `value`, as a refusal reason naming the offending
    /// field.
    ///
    /// Names are compared with every separator removed, so a name is caught however it is
    /// spelled (`+`, `_`, `-`, `.`, percent-encoding, CamelCase); credentials keep their exact
    /// spelling, because a token's case is part of the token. Addresses are compared as
    /// values, so every spelling of one of them is caught.
    pub fn violation(&self, field: &str, value: &str) -> Option<String> {
        let decoded = percent_decoded(value);
        let folded = [canonical_name(value), canonical_name(&decoded)];
        let names = [folded[0].as_str(), folded[1].as_str()];
        let secrets = [value, decoded.as_str()];
        for (term, category) in &self.terms {
            let is_cred = matches!(*category, "credential" | "vault_credential");
            let haystacks = if is_cred { &secrets } else { &names };
            if haystacks.iter().any(|h| h.contains(term.as_str())) {
                let label = if is_cred { "credential" } else { *category };
                return Some(refusal(field, label));
            }
        }
        for text in [&decoded, value] {
            for address in ip_literals(text) {
                if self.addresses.contains(&address) {
                    return Some(refusal(field, "target address"));
                }
                if self
                    .networks
                    .iter()
                    .any(|(network, prefix)| network_contains(*network, *prefix, address))
                {
                    return Some(refusal(field, "target network"));
                }
            }
        }
        None
    }

    /// Scan `value` strictly for Case-specific credentials (vault secrets and wire-harvested
    /// tokens/cookies), comparing exact, case-insensitive, percent-decoded, and separator-folded
    /// forms so DNS label queries can target in-scope domains while never exfiltrating secrets (`#94` Item 2).
    pub fn credential_violation(&self, field: &str, value: &str) -> Option<String> {
        self.credential_violation_filtered(field, value, false)
    }

    /// Scan `value` strictly for opaque Operator Vault credentials (`vault/auth_profiles.json`),
    /// allowing untainted in-scope browser sessions to test self-harvested target tokens against
    /// authorized in-scope origins (`WS1.2`).
    pub fn vault_credential_violation(&self, field: &str, value: &str) -> Option<String> {
        self.credential_violation_filtered(field, value, true)
    }

    fn credential_violation_filtered(
        &self,
        field: &str,
        value: &str,
        vault_only: bool,
    ) -> Option<String> {
        let decoded = percent_decoded(value);
        let val_lc = value.to_ascii_lowercase();
        let dec_lc = decoded.to_ascii_lowercase();
        let canon_val = canonical_name(value);
        let canon_dec = canonical_name(&decoded);
        for (term, category) in &self.terms {
            let matches_cat = if vault_only {
                *category == "vault_credential"
            } else {
                matches!(*category, "credential" | "vault_credential")
            };
            if !matches_cat {
                continue;
            }
            let term_lc = term.to_ascii_lowercase();
            let term_canon = canonical_name(term);
            if value.contains(term.as_str())
                || decoded.contains(term.as_str())
                || val_lc.contains(&term_lc)
                || dec_lc.contains(&term_lc)
                || (term_canon.len() >= INTEL_GUARD_MIN_SECRET_BYTES
                    && (canon_val.contains(&term_canon) || canon_dec.contains(&term_canon)))
            {
                return Some(refusal(field, "credential"));
            }
        }
        None
    }
}

fn refusal(field: &str, category: &str) -> String {
    format!(
        "`{field}` contains Case-specific {category} data, which must never leave the host. Rewrite the request with public product names, version numbers, CVE or GHSA identifiers and generic technical terms only."
    )
}

/// A name reduced to its letters and digits, in lower case, on both sides of the comparison.
fn canonical_name(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// `value` with `%XX` sequences iteratively decoded (up to 3 passes so double-encoded names
/// or credentials cannot slip past a single decode). Decoding may split a UTF-8 sequence; the
/// result is only used for searching, so lossy conversion is fine.
fn percent_decoded(value: &str) -> String {
    let once = |input: &str| -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(byte) =
                    u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(byte);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let mut current = once(value);
    for _ in 0..2 {
        if !current.contains('%') {
            break;
        }
        let next = once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

// ---------------------------------------------------------------------------
// Key-free structured advisory channel
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct StructuredIntelQuery {
    pub query: String,
    pub ecosystem: Option<String>,
    pub package: Option<String>,
    pub version: Option<String>,
    pub cve_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntelRoute {
    /// A CVE id was given: NVD and GitHub Advisories are looked up directly.
    Cve,
    /// `(ecosystem, package, version)` is complete: OSV and GitHub Advisories match exactly.
    Package,
    /// Free text: NVD keyword search over CVE descriptions.
    Keyword,
}

impl StructuredIntelQuery {
    /// The CVE id this query is about: `cve_id` when it carries one, else the first well-formed
    /// id in `query`.
    fn cve(&self) -> Option<String> {
        self.cve_id
            .as_deref()
            .and_then(cve_id_in)
            .or_else(|| cve_id_in(&self.query))
    }

    pub fn route(&self) -> IntelRoute {
        let present = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
        if self.cve().is_some() {
            IntelRoute::Cve
        } else if present(&self.ecosystem) && present(&self.package) && present(&self.version) {
            IntelRoute::Package
        } else {
            IntelRoute::Keyword
        }
    }

    /// `(field, value)` pairs the outbound guard scans. `cve_id` is derived from `query`,
    /// so it needs no pair of its own.
    pub fn guard_fields(&self) -> [(&'static str, &str); 4] {
        [
            ("query", self.query.as_str()),
            ("ecosystem", self.ecosystem.as_deref().unwrap_or("")),
            ("package", self.package.as_deref().unwrap_or("")),
            ("version", self.version.as_deref().unwrap_or("")),
        ]
    }

    /// Ledger preview of the request (the same fields, in tool-argument order).
    pub fn preview(&self) -> String {
        format!(
            "query={:?} ecosystem={:?} package={:?} version={:?}",
            self.query, self.ecosystem, self.package, self.version
        )
    }
}

/// First well-formed CVE id in `text`, upper-cased.
pub fn cve_id_in(text: &str) -> Option<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re =
        RE.get_or_init(|| regex::Regex::new(r"(?i)\bCVE-\d{4}-\d{4,}\b").expect("valid cve regex"));
    re.find(text).map(|m| m.as_str().to_ascii_uppercase())
}

/// Map an ecosystem alias to the OSV spelling.
fn osv_ecosystem(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pip" | "pypi" | "python" => "PyPI",
        "npm" | "node" | "nodejs" => "npm",
        "maven" | "java" => "Maven",
        "go" | "golang" => "Go",
        "rust" | "cargo" | "crates.io" => "crates.io",
        "nuget" | ".net" | "dotnet" => "NuGet",
        "composer" | "php" => "Composer",
        "rubygems" | "ruby" => "RubyGems",
        _ => return raw.trim().to_string(),
    }
    .to_string()
}

/// GitHub Advisories spells ecosystems differently from OSV.
fn github_ecosystem(osv: &str) -> Option<&'static str> {
    match osv {
        "PyPI" => Some("pip"),
        "npm" => Some("npm"),
        "Maven" => Some("maven"),
        "Go" => Some("go"),
        "crates.io" => Some("rust"),
        "NuGet" => Some("nuget"),
        "Composer" => Some("composer"),
        "RubyGems" => Some("rubygems"),
        _ => None,
    }
}

fn intel_url(base: &str, path: &str, params: &[(&str, &str)]) -> Result<Url> {
    let mut url = Url::parse(base)
        .and_then(|b| b.join(path))
        .map_err(|e| RuntimeError::Denied(format!("invalid intel source URL: {e}")))?;
    if !params.is_empty() {
        let mut query = url.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
    }
    Ok(url)
}

fn clip_advisory_text(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn string_list(value: Option<&Value>, max: usize) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .take(max)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn reference_urls(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|refs| {
            refs.iter()
                .filter_map(|r| r.get("url").and_then(Value::as_str).or_else(|| r.as_str()))
                .take(8)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn nvd_advisories(value: &Value) -> Vec<Value> {
    let Some(items) = value.get("vulnerabilities").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let cve = item.get("cve")?;
            let id = cve.get("id").and_then(Value::as_str)?.to_string();
            let summary = cve
                .get("descriptions")
                .and_then(Value::as_array)
                .and_then(|ds| {
                    ds.iter()
                        .find(|d| d.get("lang").and_then(Value::as_str) == Some("en"))
                })
                .and_then(|d| d.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let severity = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
                .iter()
                .find_map(|key| {
                    cve.get("metrics")?
                        .get(key)?
                        .as_array()?
                        .first()?
                        .get("cvssData")?
                        .get("baseSeverity")?
                        .as_str()
                });
            let cpes: Vec<String> = cve
                .get("configurations")
                .and_then(Value::as_array)
                .map(|confs| {
                    confs
                        .iter()
                        .filter_map(|c| c.get("nodes").and_then(Value::as_array))
                        .flatten()
                        .filter_map(|n| n.get("cpeMatch").and_then(Value::as_array))
                        .flatten()
                        .filter_map(|m| m.get("criteria").and_then(Value::as_str))
                        .take(5)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            Some(json!({
                "id": id,
                "source": "nvd",
                "summary": clip_advisory_text(summary, 600),
                "severity": severity,
                "references": reference_urls(cve.get("references")),
                "cpes": cpes,
                "known_exploited": cve.get("cisaExploitAdd").and_then(Value::as_str).is_some(),
                "published": cve.get("published").and_then(Value::as_str),
            }))
        })
        .collect()
}

fn osv_advisories(value: &Value) -> Vec<Value> {
    let Some(vulns) = value.get("vulns").and_then(Value::as_array) else {
        return Vec::new();
    };
    vulns
        .iter()
        .map(|vuln| {
            let mut fixed: BTreeSet<String> = BTreeSet::new();
            if let Some(affected) = vuln.get("affected").and_then(Value::as_array) {
                for entry in affected {
                    let Some(ranges) = entry.get("ranges").and_then(Value::as_array) else {
                        continue;
                    };
                    for range in ranges {
                        let Some(events) = range.get("events").and_then(Value::as_array) else {
                            continue;
                        };
                        for event in events {
                            if let Some(version) = event.get("fixed").and_then(Value::as_str) {
                                fixed.insert(version.to_string());
                            }
                        }
                    }
                }
            }
            json!({
                "id": vuln.get("id").and_then(Value::as_str),
                "source": "osv",
                "aliases": string_list(vuln.get("aliases"), 8),
                "summary": vuln.get("summary").and_then(Value::as_str).map(|s| clip_advisory_text(s, 600)),
                "fixed_versions": fixed.into_iter().collect::<Vec<_>>(),
                "references": reference_urls(vuln.get("references")),
            })
        })
        .collect()
}

fn github_advisories(value: &Value) -> Vec<Value> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .map(|advisory| {
            let mut fixed_set: BTreeSet<String> = BTreeSet::new();
            if let Some(vs) = advisory.get("vulnerabilities").and_then(Value::as_array) {
                for v in vs {
                    if let Some(fpv) = v.get("first_patched_version")
                        && let Some(ver) = fpv
                            .as_str()
                            .or_else(|| fpv.get("identifier").and_then(Value::as_str))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    {
                        fixed_set.insert(ver.to_string());
                    }
                }
            }
            let mut aliases: Vec<String> = Vec::new();
            let push_alias = |out: &mut Vec<String>, raw: &str| {
                let trimmed = raw.trim();
                if out.len() < 8 && !trimmed.is_empty() && !out.iter().any(|a| a == trimmed) {
                    out.push(trimmed.to_string());
                }
            };
            if let Some(cve_id) = advisory.get("cve_id").and_then(Value::as_str) {
                push_alias(&mut aliases, cve_id);
            }
            if let Some(ids) = advisory.get("identifiers").and_then(Value::as_array) {
                for item in ids {
                    if let Some(s) = item
                        .as_str()
                        .or_else(|| item.get("value").and_then(Value::as_str))
                    {
                        push_alias(&mut aliases, s);
                    }
                    if aliases.len() >= 8 {
                        break;
                    }
                }
            }
            aliases.truncate(8);
            let mut refs = reference_urls(advisory.get("references"));
            if let Some(html_url) = advisory
                .get("html_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|u| !u.is_empty())
                && refs.len() < 8
                && !refs.iter().any(|r| r == html_url)
            {
                refs.push(html_url.to_string());
            }
            json!({
                "id": advisory.get("ghsa_id").and_then(Value::as_str),
                "source": "github",
                "aliases": aliases,
                "summary": advisory.get("summary").and_then(Value::as_str).map(|s| clip_advisory_text(s, 600)),
                "severity": advisory.get("severity").and_then(Value::as_str),
                "fixed_versions": fixed_set.into_iter().collect::<Vec<_>>(),
                "references": refs,
                "published_at": advisory.get("published_at").and_then(Value::as_str),
            })
        })
        .collect()
}

/// Fold one advisory into the merged map. Records from several sources describe the same
/// issue under one CVE id (OSV and GitHub list it among the aliases), so that id is the key
/// when there is one. The first record to arrive supplies the prose; later ones add sources,
/// identifiers, references and fix versions.
fn merge_advisory(map: &mut BTreeMap<String, Value>, advisory: Value) {
    let Some(obj) = advisory.as_object() else {
        return;
    };
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let key = string_list(obj.get("aliases"), 64)
        .into_iter()
        .find(|alias| alias.starts_with("CVE-"))
        .or_else(|| (!id.is_empty()).then(|| id.clone()));
    let Some(key) = key else {
        return;
    };
    let source = obj
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let entry = map
        .entry(key.clone())
        .or_insert_with(|| json!({ "key": key, "sources": [], "ids": [] }));
    let Some(entry) = entry.as_object_mut() else {
        return;
    };
    let mut push_unique = |list: &str, item: &str| {
        if let Some(items) = entry.get_mut(list).and_then(Value::as_array_mut)
            && !items.iter().any(|s| s.as_str() == Some(item))
        {
            items.push(Value::String(item.to_string()));
        }
    };
    push_unique("sources", &source);
    push_unique("ids", &id);
    if let Some(aliases) = obj.get("aliases").and_then(Value::as_array) {
        for alias in aliases.iter().filter_map(Value::as_str) {
            push_unique("ids", alias);
        }
    }
    let is_empty = |v: &Value| {
        v.is_null() || v.as_str() == Some("") || v.as_array().is_some_and(|a| a.is_empty())
    };
    for (field, value) in obj {
        if matches!(field.as_str(), "id" | "source" | "aliases") {
            continue;
        }
        if let Some(new) = value.as_array()
            && let Some(existing) = entry.get_mut(field).and_then(Value::as_array_mut)
        {
            for item in new {
                if !existing.contains(item) {
                    existing.push(item.clone());
                }
            }
        } else if entry.get(field).is_none_or(is_empty) && !is_empty(value) {
            entry.insert(field.clone(), value.clone());
        }
    }
}

impl RuntimeBroker {
    // -- guard and gates ------------------------------------------------------

    /// The cached outbound guard for this Case, rebuilt when its inputs change.
    pub fn intel_guard(&self, state: &CaseState) -> IntelGuard {
        let key = IntelGuardCacheKey::cache_key(state, self.store());
        let mut cache = self
            .intel_guard_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((cached_key, guard)) = cache.as_ref()
            && *cached_key == key
        {
            return guard.clone();
        }
        let guard = IntelGuard::build(state, self.store());
        *cache = Some((key, guard.clone()));
        guard
    }

    /// Scan outbound fields with the data-driven guard. `Err` carries the refusal reason.
    pub fn intel_guard_check(
        &self,
        state: &CaseState,
        fields: &[(&str, &str)],
    ) -> std::result::Result<(), String> {
        let guard = self.intel_guard(state);
        for (field, value) in fields {
            if let Some(reason) = guard.violation(field, value) {
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Scan outbound DNS query names for credential exfiltration (`#94` Item 2).
    pub fn intel_guard_dns_check(
        &self,
        state: &CaseState,
        fields: &[(&str, &str)],
    ) -> std::result::Result<(), String> {
        let guard = self.intel_guard(state);
        for (field, value) in fields {
            if let Some(reason) = guard.credential_violation(field, value) {
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Scan untainted in-scope browser inputs strictly for raw opaque Operator Vault credentials
    /// (`WS1.2` trust-boundary convergence; `EgressProxy` enforces out-of-scope egress blocking).
    pub fn intel_guard_vault_only_check(
        &self,
        state: &CaseState,
        fields: &[(&str, &str)],
    ) -> std::result::Result<(), String> {
        let guard = self.intel_guard(state);
        for (field, value) in fields {
            if let Some(reason) = guard.vault_credential_violation(field, value) {
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Refusal reason for a non-Operator command execution while the host-side execution
    /// gate is in force (see [`CaseState::web_intel_exec_gate_active`]).
    pub fn web_intel_exec_gate_reason(
        &self,
        state: &CaseState,
        actor: ActorRole,
    ) -> Option<String> {
        if actor == ActorRole::Operator || !state.web_intel_exec_gate_active() {
            return None;
        }
        Some(
            "external intel has been ingested on this Case, so non-Operator command execution is disabled in a sandbox that can reach the network. Extract a harmless HTTP verification vector and use http_request / http_sequence, switch the sandbox to an offline Docker image, or have the Operator set web_intel.allow_local_exec_after_intel.".into(),
        )
    }

    /// Scoped `#94` Item 1 refusal reason: blocks command execution ONLY when `(actor_id, intent_id)`
    /// is tainted by external web intel, leaving independent Swarm Workers on untainted intents unblocked.
    pub fn web_intel_exec_gate_reason_for(
        &self,
        state: &CaseState,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
    ) -> Option<String> {
        if actor == ActorRole::Operator
            || !state.web_intel_exec_gate_active_for(actor, actor_id, intent_id)
        {
            return None;
        }
        Some(
            "external intel has been ingested in this actor/intent context, so non-Operator command execution is disabled in a sandbox that can reach the network. Extract a harmless HTTP verification vector and use http_request / http_sequence, switch the sandbox to an offline Docker image, or have the Operator set web_intel.allow_local_exec_after_intel.".into(),
        )
    }

    /// Append one `web_search` / `web_fetch` execution record. `extra_artifact_hashes` are
    /// local bookkeeping references (never anything that was sent out).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_intel_execution(
        &self,
        actor: ActorRole,
        actor_id: &str,
        exec_id: &str,
        started_at_ms: u64,
        tool: &str,
        target: Option<String>,
        args_preview: &str,
        status: ExecutionStatus,
        artifact: Option<&ArtifactMeta>,
        extra_artifact_hashes: &[String],
        intent_id: Option<String>,
        error: Option<String>,
        usage: Option<WebIntelUsage>,
        denial_kind: Option<DenialKind>,
    ) {
        let denial_kind = if status == ExecutionStatus::Denied {
            Some(denial_kind.unwrap_or(DenialKind::RiskGateDenied))
        } else {
            None
        };
        let _ = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.to_string(),
            actor,
            actor_id: actor_id.to_string(),
            tool: tool.to_string(),
            target,
            args_preview: clip_bytes(args_preview.trim(), 1000),
            status,
            exit_code: None,
            artifact_hashes: artifact
                .iter()
                .map(|a| a.hash.clone())
                .chain(extra_artifact_hashes.iter().cloned())
                .collect(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id,
            error,
            endpoint: None,
            intel_usage: usage,
            denial_kind,
            attempt_id: None,
            capability_receipts: Vec::new(),
        });
    }

    // -- strict-public transport ----------------------------------------------

    /// Resolve `host` and return the addresses the connection must be pinned to. Every
    /// address has to be public, and a name that does not resolve locally is refused rather
    /// than handed to a proxy. Test builds may inject addresses through a compile-time seam.
    pub(crate) async fn resolve_strict_public_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>> {
        let clean = host.trim_matches(['[', ']']);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if is_forbidden_non_public_ip(ip) {
                return Err(RuntimeError::Denied(format!(
                    "web_intel SSRF guard: '{clean}' is a non-public address"
                )));
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if clean.eq_ignore_ascii_case("localhost") || !clean.contains('.') {
            return Err(RuntimeError::Denied(format!(
                "web_intel SSRF guard: '{clean}' is not a public host name"
            )));
        }
        let mut ips: Vec<IpAddr> = match self.web_intel_test_lookup(clean) {
            Some(answers) => answers,
            None => {
                let clean_lc = clean.trim_end_matches('.').to_ascii_lowercase();
                if clean_lc == "invalid" || clean_lc.ends_with(".invalid") {
                    return Err(RuntimeError::Denied(format!(
                        "web_intel SSRF guard: '{clean}' did not resolve locally; names that only an upstream proxy could reach are refused"
                    )));
                }
                let lookup = tokio::time::timeout(
                    INTEL_DNS_TIMEOUT,
                    tokio::net::lookup_host((clean.to_string(), port)),
                )
                .await;
                match lookup {
                    Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
                    _ => {
                        return Err(RuntimeError::Denied(format!(
                            "web_intel SSRF guard: '{clean}' did not resolve locally; names that only an upstream proxy could reach are refused"
                        )));
                    }
                }
            }
        };
        ips.sort();
        ips.dedup();
        if ips.is_empty() {
            return Err(RuntimeError::Denied(format!(
                "web_intel SSRF guard: '{clean}' resolved to no addresses"
            )));
        }
        for &ip in &ips {
            if is_forbidden_non_public_ip(ip) {
                return Err(RuntimeError::Denied(format!(
                    "web_intel SSRF guard: '{clean}' resolved to non-public address {ip}"
                )));
            }
        }
        let ips = self.web_intel_test_pin(clean, ips);
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    /// Compile-time test seam: the answers the resolver gives for `host`. They go through
    /// the same public-address check as a real lookup.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn web_intel_test_lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.web_intel_test_dns()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host.to_ascii_lowercase())
            .cloned()
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    pub(crate) fn web_intel_test_lookup(&self, _host: &str) -> Option<Vec<IpAddr>> {
        None
    }

    /// Compile-time test seam: once the addresses passed the check, a seam-pinned host is
    /// connected to the loopback stand-in that listens on the same port.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn web_intel_test_pin(&self, host: &str, checked: Vec<IpAddr>) -> Vec<IpAddr> {
        let pinned = self
            .web_intel_test_dns()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&host.to_ascii_lowercase());
        if pinned {
            vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]
        } else {
            checked
        }
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    pub(crate) fn web_intel_test_pin(&self, _host: &str, checked: Vec<IpAddr>) -> Vec<IpAddr> {
        checked
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn web_intel_test_endpoint_for(&self, host: &str) -> Option<Url> {
        self.web_intel_test_endpoints()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host.to_ascii_lowercase())
            .cloned()
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    pub(crate) fn web_intel_test_endpoint_for(&self, _host: &str) -> Option<Url> {
        None
    }

    /// Client that connects to `addrs` (when given) directly, whatever the environment says
    /// about proxies.
    pub(crate) fn pinned_client(
        &self,
        host: &str,
        addrs: Option<&[SocketAddr]>,
    ) -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(INTEL_CONNECT_TIMEOUT)
            .timeout(INTEL_TOTAL_TIMEOUT)
            .user_agent(INTEL_USER_AGENT);
        if let Some(addrs) = addrs {
            builder = builder.resolve_to_addrs(host, addrs);
        }
        Ok(builder.build()?)
    }

    /// Resolve and pin `url`'s host (or route it through the compile-time test seam).
    /// Returns the URL to request and the addresses the connection is pinned to.
    pub(crate) async fn strict_target(
        &self,
        url: &Url,
        host: &str,
        port: u16,
    ) -> Result<(Url, Option<Vec<SocketAddr>>)> {
        if let Some(base) = self.web_intel_test_endpoint_for(host) {
            let mut routed = base;
            routed.set_path(url.path());
            routed.set_query(url.query());
            return Ok((routed, None));
        }
        let addrs = self.resolve_strict_public_addrs(host, port).await?;
        Ok((url.clone(), Some(addrs)))
    }

    /// One JSON request over the strict-public transport.
    async fn strict_request_json(
        &self,
        url: &Url,
        body: Option<&Value>,
        headers: &[(&str, String)],
    ) -> std::result::Result<Value, String> {
        let host = url
            .host_str()
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);
        let (request_url, addrs) = self
            .strict_target(url, &host, port)
            .await
            .map_err(|e| e.to_string())?;
        let client = self
            .pinned_client(request_url.host_str().unwrap_or(&host), addrs.as_deref())
            .map_err(|e| e.to_string())?;
        let mut request = client.get(request_url.clone());
        if let Some(body) = body {
            request = client.post(request_url.clone()).json(body);
        }
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let response = request.send().await.map_err(|e| e.to_string())?;
        let status = response.status();
        let (bytes, truncated) = read_capped(response, MAX_INTEL_FETCH_BYTES)
            .await
            .map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("HTTP {status} from {host}"));
        }
        if truncated {
            return Err(format!(
                "response from {host} exceeded {MAX_INTEL_FETCH_BYTES} bytes"
            ));
        }
        serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string())
    }

    async fn nvd_cves(&self, params: &[(&str, &str)]) -> std::result::Result<Vec<Value>, String> {
        let url = intel_url(
            "https://services.nvd.nist.gov",
            "/rest/json/cves/2.0",
            params,
        )
        .map_err(|e| e.to_string())?;
        let value = self.strict_request_json(&url, None, &[]).await?;
        Ok(nvd_advisories(&value))
    }

    async fn github_advisories(
        &self,
        params: &[(&str, &str)],
    ) -> std::result::Result<Vec<Value>, String> {
        let url = intel_url("https://api.github.com", "/advisories", params)
            .map_err(|e| e.to_string())?;
        let headers: Vec<(&str, String)> = GITHUB_HEADERS
            .iter()
            .map(|(k, v)| (*k, (*v).to_string()))
            .collect();
        let value = self.strict_request_json(&url, None, &headers).await?;
        Ok(github_advisories(&value))
    }

    /// Key-free structured lookup over OSV, GitHub Advisories and NVD. A failed source is
    /// reported in `sources` and never fails the whole call. Callers go through
    /// [`Self::web_intel_free_key_search`], which runs admission first.
    async fn structured_query(&self, query: &StructuredIntelQuery) -> Result<Value> {
        let route = query.route();
        let mut advisories: BTreeMap<String, Value> = BTreeMap::new();
        let mut sources: Vec<Value> = Vec::new();
        let absorb = |sources: &mut Vec<Value>,
                      advisories: &mut BTreeMap<String, Value>,
                      source: &str,
                      outcome: std::result::Result<Vec<Value>, String>| {
            match outcome {
                Ok(list) => {
                    sources
                        .push(json!({ "source": source, "status": "ok", "results": list.len() }));
                    for advisory in list {
                        merge_advisory(advisories, advisory);
                    }
                }
                Err(error) => {
                    sources.push(json!({ "source": source, "status": "error", "error": error }))
                }
            }
        };
        match route {
            IntelRoute::Cve => {
                let cve = query.cve().unwrap_or_default();
                let nvd = self.nvd_cves(&[("cveIds", cve.as_str())]).await;
                absorb(&mut sources, &mut advisories, "nvd", nvd);
                let github = self.github_advisories(&[("cve_id", cve.as_str())]).await;
                absorb(&mut sources, &mut advisories, "github", github);
            }
            IntelRoute::Package => {
                let ecosystem = osv_ecosystem(query.ecosystem.as_deref().unwrap_or_default());
                let package = query.package.as_deref().unwrap_or_default().trim();
                let version = query.version.as_deref().unwrap_or_default().trim();
                let osv_url = intel_url("https://api.osv.dev", "/v1/query", &[])?;
                let body = json!({
                    "package": { "name": package, "ecosystem": ecosystem },
                    "version": version,
                });
                let osv = self
                    .strict_request_json(&osv_url, Some(&body), &[])
                    .await
                    .map(|value| osv_advisories(&value));
                absorb(&mut sources, &mut advisories, "osv", osv);
                if let Some(github_ecosystem) = github_ecosystem(&ecosystem) {
                    let affects = format!("{package}@{version}");
                    let github = self
                        .github_advisories(&[
                            ("affects", affects.as_str()),
                            ("ecosystem", github_ecosystem),
                        ])
                        .await;
                    absorb(&mut sources, &mut advisories, "github", github);
                }
            }
            IntelRoute::Keyword => {
                let keyword = query.query.trim();
                let nvd = self
                    .nvd_cves(&[("keywordSearch", keyword), ("resultsPerPage", "20")])
                    .await;
                absorb(&mut sources, &mut advisories, "nvd", nvd);
            }
        }
        Ok(json!({
            "mode": "structured_free_key",
            "route": format!("{route:?}"),
            "advisories": advisories.into_values().collect::<Vec<_>>(),
            "sources": sources,
            "note": "Advisory data is third-party reference material, not evidence. Confirm the component version on the target and verify the impact with a harmless request before proposing a finding.",
        }))
    }

    // -- web_search -----------------------------------------------------------

    pub(crate) fn try_reserve_intel_budget(
        &self,
        kind: IntelBudgetKind,
    ) -> std::result::Result<(Arc<CaseState>, IntelBudgetLease), String> {
        let mut guard = self
            .intel_inflight()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let state = self.store().read_arc().map_err(|e| e.to_string())?;
        match kind {
            IntelBudgetKind::Search => {
                let max = state.policy.web_intel.max_searches_per_case;
                if state.web_searches_used.saturating_add(guard.0) >= max {
                    return Err(format!("per-Case web_search budget of {max} is exhausted"));
                }
                guard.0 = guard.0.saturating_add(1);
            }
            IntelBudgetKind::Fetch => {
                let max = state.policy.web_intel.max_fetches_per_case;
                if state.web_fetches_used.saturating_add(guard.1) >= max {
                    return Err(format!("per-Case web_fetch budget of {max} is exhausted"));
                }
                guard.1 = guard.1.saturating_add(1);
            }
        }
        Ok((
            state,
            IntelBudgetLease {
                counters: std::sync::Arc::clone(self.intel_inflight()),
                kind,
            },
        ))
    }

    /// Admission for one `web_search` (any backend): policy opt-in, outbound guard over every
    /// argument, per-Case budget (including concurrent in-flight reservations). A refusal is
    /// recorded as a `Denied` execution before anything leaves the host. `evidence_artifact_hash`
    /// is local bookkeeping only: it is checked against the Case and written to the ledger,
    /// never read or sent.
    #[allow(clippy::too_many_arguments)]
    pub fn web_search_admit(
        &self,
        actor: ActorRole,
        actor_id: &str,
        exec_id: &str,
        args_preview: &str,
        fields: &[(&str, &str)],
        evidence_artifact_hash: Option<&str>,
        intent_id: Option<&str>,
    ) -> std::result::Result<(Arc<CaseState>, Vec<String>, IntelBudgetLease), String> {
        let state = self.ensure_runnable(actor).map_err(|e| e.to_string())?;
        let mut local_hashes = Vec::new();
        let admitted = || -> std::result::Result<(Arc<CaseState>, IntelBudgetLease), String> {
            if !state.policy.web_intel.enabled {
                return Err(
                    "web_intel is disabled by Case policy; the Operator must enable BoundaryPolicy.web_intel first"
                        .into(),
                );
            }
            self.intel_guard_check(&state, fields)?;
            if let Some(hash) = evidence_artifact_hash {
                if !state.artifacts.contains_key(hash) {
                    return Err(format!(
                        "evidence_artifact_hash '{hash}' does not belong to this Case"
                    ));
                }
                local_hashes.push(hash.to_string());
            }
            self.try_reserve_intel_budget(IntelBudgetKind::Search)
        }();
        let (fresh_state, lease) = match admitted {
            Ok(pair) => pair,
            Err(reason) => {
                self.record_intel_execution(
                    actor,
                    actor_id,
                    exec_id,
                    now_ms(),
                    WEB_SEARCH_TOOL,
                    None,
                    args_preview,
                    ExecutionStatus::Denied,
                    None,
                    &[],
                    intent_id.map(str::to_string),
                    Some(reason.clone()),
                    None,
                    Some(DenialKind::RiskGateDenied),
                );
                return Err(reason);
            }
        };
        Ok((fresh_state, local_hashes, lease))
    }

    /// Ledger entry for a `web_search` that was refused after admission (for example by a
    /// backend's domain-filter contract) or that failed on the network. `usage` records any
    /// upstream tokens/search calls already billed before the failure (e.g. `incomplete`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_web_search_failure(
        &self,
        actor: ActorRole,
        actor_id: &str,
        exec_id: &str,
        started_at_ms: u64,
        args_preview: &str,
        intent_id: Option<&str>,
        local_hashes: &[String],
        status: ExecutionStatus,
        reason: &str,
        usage: Option<WebIntelUsage>,
    ) {
        if !matches!(status, ExecutionStatus::Denied | ExecutionStatus::Failed) {
            return;
        }
        let clean_usage = usage.map(|mut u| {
            u.derived_allowed_urls.clear();
            u
        });
        self.record_intel_execution(
            actor,
            actor_id,
            exec_id,
            started_at_ms,
            WEB_SEARCH_TOOL,
            None,
            args_preview,
            status,
            None,
            local_hashes,
            intent_id.map(str::to_string),
            Some(reason.to_string()),
            clean_usage,
            (status == ExecutionStatus::Denied).then_some(DenialKind::RiskGateDenied),
        );
    }

    /// Store a provider-backed search result as a `web-search` artifact and close the
    /// execution as succeeded. Citation URLs are folded into the Case's fetch permissions;
    /// anything that is not a plain http(s) URL is dropped rather than failing the record.
    #[allow(clippy::too_many_arguments)]
    pub fn record_web_search_success(
        &self,
        actor: ActorRole,
        actor_id: &str,
        exec_id: &str,
        started_at_ms: u64,
        args_preview: &str,
        intent_id: Option<&str>,
        local_hashes: &[String],
        label: &str,
        payload: &[u8],
        usage: &WebIntelUsage,
    ) -> Result<ArtifactMeta> {
        let meta = self.store().store_artifact(
            ActorRole::Runtime,
            "web-search",
            WEB_INTEL_SEARCH_MEDIA_TYPE,
            clip_bytes(&format!("web_search {label}"), 250),
            payload,
        )?;
        let mut sanitized = usage.clone();
        let mut seen = std::collections::BTreeSet::new();
        sanitized.derived_allowed_urls = usage
            .derived_allowed_urls
            .iter()
            .filter_map(|url| holmes_kernel::canonical_intel_url(url))
            .filter(|url| seen.insert(url.clone()))
            .collect();
        sanitized.search_calls = sanitized.search_calls.max(1);
        self.record_intel_execution(
            actor,
            actor_id,
            exec_id,
            started_at_ms,
            WEB_SEARCH_TOOL,
            None,
            args_preview,
            ExecutionStatus::Succeeded,
            Some(&meta),
            local_hashes,
            intent_id.map(str::to_string),
            None,
            Some(sanitized),
            None,
        );
        Ok(meta)
    }

    /// `web_search` without a search-capable provider: OSV / GitHub Advisories / NVD over the
    /// strict-public transport, with admission, ledger record and result artifact. Returns
    /// the advisory document plus `artifact_hash`.
    pub async fn web_intel_free_key_search(
        &self,
        actor: ActorRole,
        actor_id: &str,
        query: &StructuredIntelQuery,
        intent_id: Option<&str>,
        evidence_artifact_hash: Option<&str>,
    ) -> Result<Value> {
        let exec_id = format!("exec-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let started = now_ms();
        let preview = query.preview();
        let (_state, local_hashes, _lease) = match self.web_search_admit(
            actor,
            actor_id,
            &exec_id,
            &preview,
            &query.guard_fields(),
            evidence_artifact_hash,
            intent_id,
        ) {
            Ok(admitted) => admitted,
            Err(reason) => return Err(RuntimeError::Denied(reason)),
        };
        let route = query.route();
        match self.structured_query(query).await {
            Ok(mut value) => {
                let search_calls = value
                    .get("sources")
                    .and_then(Value::as_array)
                    .map(|s| {
                        s.iter()
                            .filter(|x| x.get("status").and_then(Value::as_str) == Some("ok"))
                            .count() as u32
                    })
                    .unwrap_or(0);
                let usage = WebIntelUsage {
                    search_calls,
                    ..Default::default()
                };
                let meta = self.record_web_search_success(
                    actor,
                    actor_id,
                    &exec_id,
                    started,
                    &preview,
                    intent_id,
                    &local_hashes,
                    &format!("free-key {route:?}"),
                    value.to_string().as_bytes(),
                    &usage,
                )?;
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("artifact_hash".into(), json!(meta.hash));
                }
                Ok(value)
            }
            Err(error) => {
                self.record_web_search_failure(
                    actor,
                    actor_id,
                    &exec_id,
                    started,
                    &preview,
                    intent_id,
                    &local_hashes,
                    ExecutionStatus::Failed,
                    &error.to_string(),
                    None,
                );
                Err(error)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntelBudgetKind {
    Search,
    Fetch,
}

/// RAII reservation of one per-Case search or fetch slot while network I/O is in flight.
pub struct IntelBudgetLease {
    counters: std::sync::Arc<std::sync::Mutex<(u32, u32)>>,
    kind: IntelBudgetKind,
}

impl Drop for IntelBudgetLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.counters.lock() {
            match self.kind {
                IntelBudgetKind::Search => guard.0 = guard.0.saturating_sub(1),
                IntelBudgetKind::Fetch => guard.1 = guard.1.saturating_sub(1),
            }
        }
    }
}

/// Read a response body up to `cap` bytes; the flag reports whether bytes were left unread.
pub(crate) async fn read_capped(
    mut response: reqwest::Response,
    cap: usize,
) -> Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = response.chunk().await? {
        if buf.len() + chunk.len() > cap {
            let room = cap - buf.len();
            buf.extend_from_slice(&chunk[..room]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((buf, truncated))
}
