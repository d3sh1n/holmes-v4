//! Asset Discovery Governance & Extension Models (`v4.6.7`):
//! 1. **Asset Intercept Gate** (blacklist + optional whitelist, inspired by ARTEX):
//!    default-blocks `.gov`, `.gov.cn`, `.edu`, `.edu.cn` across all discovery ingestion
//!    paths (pipeline, manual add, external ASM sync, agent upserts).
//! 2. **Declared Local Shell CLI Tools** (inspired by ARTEX `kind="shell"`):
//!    declares operator-installed local CLIs (`nmap`, `ffuf`, `amass`, etc.) so agents
//!    see available binaries without bloating LLM tool schemas.
//! 3. **External Discovery Sources Configuration** (ScopeSentry MCP, FOFA, Hunter):
//!    persisted locally with strict `0600` file permissions and secret-redacted API views.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::{AssetKind, Error, Result, ensure, unix_millis, valid_id};

pub const MAX_ASSET_GATE_RULES: usize = 256;
pub const MAX_DECLARED_SHELL_TOOLS: usize = 64;

static GATE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_true() -> bool {
    true
}

fn default_fofa_base_url() -> String {
    "https://fofa.info".to_string()
}

fn default_hunter_base_url() -> String {
    "https://hunter.qianxin.com".to_string()
}

fn default_intel_max_results() -> u32 {
    100
}

// =========================================================================
// 1. Asset Intercept Gate (Global + Program-scoped Blacklist / Whitelist)
// =========================================================================

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetGateRuleKind {
    ExactDomain,
    FuzzyDomain,
    ExactIp,
    FuzzyIp,
    ExactUrl,
    FuzzyUrl,
    Cidr,
}

impl AssetGateRuleKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::ExactDomain => "exact_domain",
            Self::FuzzyDomain => "fuzzy_domain",
            Self::ExactIp => "exact_ip",
            Self::FuzzyIp => "fuzzy_ip",
            Self::ExactUrl => "exact_url",
            Self::FuzzyUrl => "fuzzy_url",
            Self::Cidr => "cidr",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetGateAction {
    #[default]
    Block,
    Allow,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetGateRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: AssetGateAction,
    pub kind: AssetGateRuleKind,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default)]
    pub builtin: bool,
}

impl AssetGateRule {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "asset gate rule id is invalid")?;
        let pat = self.pattern.trim();
        ensure(
            !pat.is_empty() && pat.len() <= 256,
            "asset gate rule pattern must be 1..=256 chars",
        )?;
        ensure(
            self.note.len() <= 256,
            "asset gate rule note exceeds 256 chars",
        )?;
        if self.kind == AssetGateRuleKind::Cidr {
            parse_cidr(pat).ok_or_else(|| {
                Error::Denied(format!("asset gate CIDR pattern '{pat}' is invalid"))
            })?;
        }
        if self.kind == AssetGateRuleKind::ExactIp {
            pat.parse::<IpAddr>().map_err(|_| {
                Error::Denied(format!(
                    "asset gate exact_ip pattern '{pat}' is not a valid IP"
                ))
            })?;
        }
        Ok(())
    }

    pub fn reason_string(&self) -> String {
        if self.note.trim().is_empty() {
            format!(
                "blocked by asset gate rule [{} : {}]",
                self.kind.label(),
                self.pattern
            )
        } else {
            format!(
                "blocked by asset gate rule [{} : {}] ({})",
                self.kind.label(),
                self.pattern,
                self.note.trim()
            )
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetGateConfig {
    #[serde(default = "default_true")]
    pub builtin_seeded: bool,
    #[serde(default)]
    pub rules: Vec<AssetGateRule>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl Default for AssetGateConfig {
    fn default() -> Self {
        Self {
            builtin_seeded: true,
            rules: default_builtin_asset_gate_rules(),
            updated_at_ms: 0,
        }
    }
}

impl AssetGateConfig {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.rules.len() <= MAX_ASSET_GATE_RULES,
            "asset gate rules exceed limit",
        )?;
        for r in &self.rules {
            r.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetGateDecision {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
}

/// Default built-in sensitive domain blacklist rules (matching ARTEX defaults).
pub fn default_builtin_asset_gate_rules() -> Vec<AssetGateRule> {
    vec![
        AssetGateRule {
            id: "builtin-block-gov".to_string(),
            enabled: true,
            action: AssetGateAction::Block,
            kind: AssetGateRuleKind::FuzzyDomain,
            pattern: ".gov".to_string(),
            note: "Built-in government domain guard (.gov)".to_string(),
            builtin: true,
        },
        AssetGateRule {
            id: "builtin-block-gov-cn".to_string(),
            enabled: true,
            action: AssetGateAction::Block,
            kind: AssetGateRuleKind::FuzzyDomain,
            pattern: ".gov.cn".to_string(),
            note: "Built-in government domain guard (.gov.cn)".to_string(),
            builtin: true,
        },
        AssetGateRule {
            id: "builtin-block-edu".to_string(),
            enabled: true,
            action: AssetGateAction::Block,
            kind: AssetGateRuleKind::FuzzyDomain,
            pattern: ".edu".to_string(),
            note: "Built-in education domain guard (.edu)".to_string(),
            builtin: true,
        },
        AssetGateRule {
            id: "builtin-block-edu-cn".to_string(),
            enabled: true,
            action: AssetGateAction::Block,
            kind: AssetGateRuleKind::FuzzyDomain,
            pattern: ".edu.cn".to_string(),
            note: "Built-in education domain guard (.edu.cn)".to_string(),
            builtin: true,
        },
    ]
}

pub fn new_asset_gate_rule_id() -> String {
    let seq = GATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let material = format!("gate\0{}\0{}\0{seq}", unix_millis(), std::process::id());
    let hash = blake3::hash(material.as_bytes()).to_hex();
    format!("gate-{}", &hash[..10])
}

fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let ip: IpAddr = addr_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    match ip {
        IpAddr::V4(_) if prefix <= 32 => Some((ip, prefix)),
        IpAddr::V6(_) if prefix <= 128 => Some((ip, prefix)),
        _ => None,
    }
}

fn cidr_contains(cidr: &str, candidate: IpAddr) -> bool {
    let Some((net_ip, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    match (net_ip, candidate) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(net) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(net) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

fn fuzzy_domain_matches(domain: &str, pattern: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || p.is_empty() {
        return false;
    }
    if let Some(bare) = p.strip_prefix('.') {
        // Suffix boundary match so ".gov" matches "foo.gov" and "foo.gov.cn", not "mygov.com".
        d == bare || d.ends_with(&p) || d.contains(&format!("{p}."))
    } else {
        d.contains(&p)
    }
}

fn rule_matches(rule: &AssetGateRule, domains: &[String], ips: &[String], urls: &[String]) -> bool {
    if !rule.enabled {
        return false;
    }
    let pat = rule.pattern.trim();
    if pat.is_empty() {
        return false;
    }
    let pat_lc = pat.to_ascii_lowercase();
    match rule.kind {
        AssetGateRuleKind::ExactDomain => domains.iter().any(|d| {
            d.trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(pat.trim_end_matches('.'))
        }),
        AssetGateRuleKind::FuzzyDomain => domains.iter().any(|d| fuzzy_domain_matches(d, pat)),
        AssetGateRuleKind::ExactIp => ips.iter().any(|ip| ip.trim() == pat),
        AssetGateRuleKind::FuzzyIp => ips.iter().any(|ip| ip.contains(pat)),
        AssetGateRuleKind::ExactUrl => urls.iter().any(|u| u.trim().eq_ignore_ascii_case(pat)),
        AssetGateRuleKind::FuzzyUrl => urls
            .iter()
            .any(|u| u.to_ascii_lowercase().contains(&pat_lc)),
        AssetGateRuleKind::Cidr => ips
            .iter()
            .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
            .any(|ip| cidr_contains(pat, ip)),
    }
}

/// Evaluate "block first, then allow" asset gate rules against one candidate asset.
///
/// - Any enabled `Block` rule in `global_rules ∪ program_rules` rejects immediately.
/// - If any enabled `Allow` rule exists in `global_rules ∪ program_rules`, the candidate
///   must match at least one `Allow` rule; otherwise it is rejected.
/// - When no enabled `Allow` rule exists, unmatched non-blocked assets are allowed.
pub fn evaluate_asset_gate(
    global_rules: &[AssetGateRule],
    program_rules: &[AssetGateRule],
    kind: AssetKind,
    value: &str,
    ips: &[String],
    url_opt: Option<&str>,
) -> AssetGateDecision {
    let mut domains = Vec::new();
    let mut cand_ips: Vec<String> = ips
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut urls = Vec::new();

    let trimmed = value.trim();
    match kind {
        AssetKind::Domain | AssetKind::Subdomain => {
            if !trimmed.is_empty() {
                domains.push(trimmed.to_ascii_lowercase());
            }
        }
        AssetKind::Ip => {
            if !trimmed.is_empty() && !cand_ips.iter().any(|x| x == trimmed) {
                cand_ips.push(trimmed.to_string());
            }
        }
        AssetKind::Url => {
            if !trimmed.is_empty() {
                urls.push(trimmed.to_string());
                if let Ok(parsed) = url::Url::parse(trimmed)
                    && let Some(host) = parsed.host_str()
                {
                    let clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
                    if clean.parse::<IpAddr>().is_ok() {
                        if !cand_ips.iter().any(|x| x == &clean) {
                            cand_ips.push(clean);
                        }
                    } else if !clean.is_empty() {
                        domains.push(clean);
                    }
                }
            }
        }
    }
    if let Some(u) = url_opt.map(str::trim).filter(|s| !s.is_empty()) {
        if !urls.iter().any(|x| x == u) {
            urls.push(u.to_string());
        }
        if let Ok(parsed) = url::Url::parse(u)
            && let Some(host) = parsed.host_str()
        {
            let clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
            if clean.parse::<IpAddr>().is_ok() {
                if !cand_ips.iter().any(|x| x == &clean) {
                    cand_ips.push(clean);
                }
            } else if !clean.is_empty() && !domains.iter().any(|x| x == &clean) {
                domains.push(clean);
            }
        }
    }

    let all_rules = global_rules.iter().chain(program_rules.iter());
    for r in all_rules.clone() {
        if r.action == AssetGateAction::Block && rule_matches(r, &domains, &cand_ips, &urls) {
            return AssetGateDecision {
                allowed: false,
                reason: Some(r.reason_string()),
                matched_rule_id: Some(r.id.clone()),
            };
        }
    }

    let mut has_enabled_allow = false;
    for r in all_rules {
        if r.action == AssetGateAction::Allow && r.enabled {
            has_enabled_allow = true;
            if rule_matches(r, &domains, &cand_ips, &urls) {
                return AssetGateDecision {
                    allowed: true,
                    reason: None,
                    matched_rule_id: Some(r.id.clone()),
                };
            }
        }
    }

    if has_enabled_allow {
        return AssetGateDecision {
            allowed: false,
            reason: Some("asset does not match any active allow-list gate rule".to_string()),
            matched_rule_id: None,
        };
    }

    AssetGateDecision {
        allowed: true,
        reason: None,
        matched_rule_id: None,
    }
}

pub fn global_asset_gate_path(platform_root: &Path) -> PathBuf {
    platform_root
        .join("runtime")
        .join("configs")
        .join("asset-gate.json")
}

pub fn load_asset_gate_config(platform_root: &Path) -> Result<AssetGateConfig> {
    let path = global_asset_gate_path(platform_root);
    if !path.exists() {
        return Ok(AssetGateConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    let cfg: AssetGateConfig = serde_json::from_str(&raw)?;
    Ok(cfg)
}

pub fn save_asset_gate_config(
    platform_root: &Path,
    mut cfg: AssetGateConfig,
) -> Result<AssetGateConfig> {
    cfg.validate()?;
    cfg.builtin_seeded = true;
    cfg.updated_at_ms = unix_millis();
    write_atomic_json(&global_asset_gate_path(platform_root), &cfg, false)?;
    Ok(cfg)
}

// =========================================================================
// 2. Declared Local Shell CLI Tools (ARTEX `kind="shell"` zero-schema pattern)
// =========================================================================

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeclaredShellTool {
    pub key: String,
    pub binary: String,
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl DeclaredShellTool {
    pub fn validate(&self) -> Result<()> {
        ensure(
            !self.key.is_empty()
                && self.key.len() <= 64
                && self
                    .key
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'),
            "declared shell tool key must be 1..=64 lowercase ascii/digit/_/- chars",
        )?;
        let bin = self.binary.trim();
        ensure(
            !bin.is_empty()
                && bin.len() <= 256
                && !bin.contains('\n')
                && !bin.contains('\r')
                && !bin.contains(';')
                && !bin.contains('|')
                && !bin.contains('&'),
            "declared shell tool binary name/path is invalid",
        )?;
        ensure(
            !self.description.trim().is_empty() && self.description.len() <= 400,
            "declared shell tool description must be 1..=400 chars",
        )?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeclaredShellToolsConfig {
    #[serde(default)]
    pub tools: Vec<DeclaredShellTool>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl DeclaredShellToolsConfig {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.tools.len() <= MAX_DECLARED_SHELL_TOOLS,
            "declared shell tools exceed limit",
        )?;
        for t in &self.tools {
            t.validate()?;
        }
        Ok(())
    }
}

pub fn declared_shell_tools_path(platform_root: &Path) -> PathBuf {
    platform_root
        .join("runtime")
        .join("configs")
        .join("declared-shell-tools.json")
}

pub fn load_declared_shell_tools(platform_root: &Path) -> Result<DeclaredShellToolsConfig> {
    let path = declared_shell_tools_path(platform_root);
    if !path.exists() {
        return Ok(DeclaredShellToolsConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_declared_shell_tools(
    platform_root: &Path,
    mut cfg: DeclaredShellToolsConfig,
) -> Result<DeclaredShellToolsConfig> {
    cfg.validate()?;
    cfg.updated_at_ms = unix_millis();
    write_atomic_json(&declared_shell_tools_path(platform_root), &cfg, false)?;
    Ok(cfg)
}

/// Format enabled declared CLI tools as a compact prompt block (zero tool-schema bloat).
pub fn format_declared_shell_tools_prompt(tools: &[(DeclaredShellTool, Option<String>)]) -> String {
    let lines: Vec<String> = tools
        .iter()
        .filter(|(t, _)| t.enabled)
        .map(|(t, resolved)| {
            let status = if resolved.is_some() {
                "installed"
            } else {
                "not_found_in_path"
            };
            format!(
                "- {} (`{}` · {}): {}",
                t.key, t.binary, status, t.description
            )
        })
        .collect();
    if lines.is_empty() {
        String::new()
    } else {
        format!(
            "Operator-declared local CLI recon tools:\n{}",
            lines.join("\n")
        )
    }
}

// =========================================================================
// 3. External Discovery Sources (ScopeSentry MCP, FOFA, Hunter)
// =========================================================================

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeSentryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub insecure_tls: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FofaConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_fofa_base_url")]
    pub base_url: String,
    #[serde(default = "default_intel_max_results")]
    pub max_results: u32,
}

impl Default for FofaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            email: String::new(),
            api_key: String::new(),
            base_url: default_fofa_base_url(),
            max_results: default_intel_max_results(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HunterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_hunter_base_url")]
    pub base_url: String,
    #[serde(default = "default_intel_max_results")]
    pub max_results: u32,
}

impl Default for HunterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key: String::new(),
            base_url: default_hunter_base_url(),
            max_results: default_intel_max_results(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalDiscoverySourcesConfig {
    #[serde(default)]
    pub scopesentry: ScopeSentryConfig,
    #[serde(default)]
    pub fofa: FofaConfig,
    #[serde(default)]
    pub hunter: HunterConfig,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl ExternalDiscoverySourcesConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.scopesentry.url.trim().is_empty() {
            let u = url::Url::parse(self.scopesentry.url.trim()).map_err(|_| {
                Error::Denied("ScopeSentry URL must be a valid http(s) URL".to_string())
            })?;
            ensure(
                matches!(u.scheme(), "http" | "https") && u.host_str().is_some(),
                "ScopeSentry URL must use http or https",
            )?;
        }
        if !self.fofa.base_url.trim().is_empty() {
            let u = url::Url::parse(self.fofa.base_url.trim())
                .map_err(|_| Error::Denied("FOFA base_url must be a valid http(s) URL".into()))?;
            ensure(
                matches!(u.scheme(), "http" | "https") && u.host_str().is_some(),
                "FOFA base_url must use http or https",
            )?;
        }
        if !self.hunter.base_url.trim().is_empty() {
            let u = url::Url::parse(self.hunter.base_url.trim())
                .map_err(|_| Error::Denied("Hunter base_url must be a valid http(s) URL".into()))?;
            ensure(
                matches!(u.scheme(), "http" | "https") && u.host_str().is_some(),
                "Hunter base_url must use http or https",
            )?;
        }
        ensure(
            (1..=1_000).contains(&self.fofa.max_results),
            "FOFA max_results must be in 1..=1000",
        )?;
        ensure(
            (1..=1_000).contains(&self.hunter.max_results),
            "Hunter max_results must be in 1..=1000",
        )?;
        Ok(())
    }

    pub fn redacted_view(&self) -> ExternalDiscoverySourcesView {
        ExternalDiscoverySourcesView {
            scopesentry_enabled: self.scopesentry.enabled,
            scopesentry_url: self.scopesentry.url.clone(),
            scopesentry_has_api_key: !self.scopesentry.api_key.trim().is_empty(),
            scopesentry_insecure_tls: self.scopesentry.insecure_tls,
            fofa_enabled: self.fofa.enabled,
            fofa_email: self.fofa.email.clone(),
            fofa_base_url: self.fofa.base_url.clone(),
            fofa_has_api_key: !self.fofa.api_key.trim().is_empty(),
            fofa_max_results: self.fofa.max_results,
            hunter_enabled: self.hunter.enabled,
            hunter_base_url: self.hunter.base_url.clone(),
            hunter_has_api_key: !self.hunter.api_key.trim().is_empty(),
            hunter_max_results: self.hunter.max_results,
            updated_at_ms: self.updated_at_ms,
        }
    }
}

/// Secret-redacted view safe to return over HTTP APIs and display in Web UI.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalDiscoverySourcesView {
    pub scopesentry_enabled: bool,
    pub scopesentry_url: String,
    pub scopesentry_has_api_key: bool,
    pub scopesentry_insecure_tls: bool,
    pub fofa_enabled: bool,
    pub fofa_email: String,
    pub fofa_base_url: String,
    pub fofa_has_api_key: bool,
    pub fofa_max_results: u32,
    pub hunter_enabled: bool,
    pub hunter_base_url: String,
    pub hunter_has_api_key: bool,
    pub hunter_max_results: u32,
    pub updated_at_ms: u64,
}

pub fn external_sources_config_path(platform_root: &Path) -> PathBuf {
    platform_root
        .join("runtime")
        .join("configs")
        .join("external-sources.json")
}

pub fn load_external_sources_config(
    platform_root: &Path,
) -> Result<ExternalDiscoverySourcesConfig> {
    let path = external_sources_config_path(platform_root);
    if !path.exists() {
        return Ok(ExternalDiscoverySourcesConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_external_sources_config(
    platform_root: &Path,
    mut cfg: ExternalDiscoverySourcesConfig,
) -> Result<ExternalDiscoverySourcesConfig> {
    cfg.validate()?;
    cfg.updated_at_ms = unix_millis();
    write_atomic_json(&external_sources_config_path(platform_root), &cfg, true)?;
    Ok(cfg)
}

fn write_atomic_json<T: Serialize>(path: &Path, value: &T, secret_mode: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = GATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(value)?;
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if secret_mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = secret_mode;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_asset_gate_blocks_gov_and_edu_and_honors_allow_rules() {
        let defaults = default_builtin_asset_gate_rules();
        let d1 = evaluate_asset_gate(
            &defaults,
            &[],
            AssetKind::Subdomain,
            "portal.agency.gov.cn",
            &[],
            None,
        );
        assert!(!d1.allowed);
        let d2 = evaluate_asset_gate(
            &defaults,
            &[],
            AssetKind::Url,
            "https://www.mit.edu/about",
            &[],
            None,
        );
        assert!(!d2.allowed);
        // Should NOT false-positive on "mygov.example.com"
        let d3 = evaluate_asset_gate(
            &defaults,
            &[],
            AssetKind::Subdomain,
            "mygov.example.com",
            &[],
            None,
        );
        assert!(d3.allowed);

        // CIDR block + allow whitelist
        let prog_rules = vec![
            AssetGateRule {
                id: "gate-cidr".into(),
                enabled: true,
                action: AssetGateAction::Block,
                kind: AssetGateRuleKind::Cidr,
                pattern: "203.0.113.0/24".into(),
                note: "out-of-scope block".into(),
                builtin: false,
            },
            AssetGateRule {
                id: "gate-allow".into(),
                enabled: true,
                action: AssetGateAction::Allow,
                kind: AssetGateRuleKind::FuzzyDomain,
                pattern: ".example.com".into(),
                note: "allowlist".into(),
                builtin: false,
            },
        ];
        assert!(
            !evaluate_asset_gate(
                &defaults,
                &prog_rules,
                AssetKind::Subdomain,
                "api.example.com",
                &["203.0.113.42".into()],
                None
            )
            .allowed
        );
        assert!(
            evaluate_asset_gate(
                &defaults,
                &prog_rules,
                AssetKind::Subdomain,
                "api.example.com",
                &["198.51.100.7".into()],
                None
            )
            .allowed
        );
        assert!(
            !evaluate_asset_gate(
                &defaults,
                &prog_rules,
                AssetKind::Subdomain,
                "other.org",
                &["198.51.100.7".into()],
                None
            )
            .allowed
        );
    }

    #[test]
    fn gate_shell_tools_and_external_sources_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let gate = load_asset_gate_config(tmp.path()).unwrap();
        assert_eq!(gate.rules.len(), 4);
        save_asset_gate_config(tmp.path(), gate.clone()).unwrap();
        assert_eq!(load_asset_gate_config(tmp.path()).unwrap().rules.len(), 4);

        let shell_cfg = DeclaredShellToolsConfig {
            tools: vec![DeclaredShellTool {
                key: "nmap".into(),
                binary: "nmap".into(),
                description: "Port & service scanner".into(),
                enabled: true,
                tags: vec!["port".into()],
            }],
            updated_at_ms: 0,
        };
        save_declared_shell_tools(tmp.path(), shell_cfg).unwrap();
        let loaded_shell = load_declared_shell_tools(tmp.path()).unwrap();
        assert_eq!(loaded_shell.tools.len(), 1);
        let prompt = format_declared_shell_tools_prompt(&[(
            loaded_shell.tools[0].clone(),
            Some("/usr/bin/nmap".into()),
        )]);
        assert!(prompt.contains("nmap"));
        assert!(prompt.contains("installed"));

        let mut ext = ExternalDiscoverySourcesConfig::default();
        ext.scopesentry.enabled = true;
        ext.scopesentry.url = "https://ss.example.com/mcp".into();
        ext.scopesentry.api_key = "ssk_secret_key".into();
        ext.fofa.enabled = true;
        ext.fofa.email = "ops@example.com".into();
        ext.fofa.api_key = "fofa_secret".into();
        save_external_sources_config(tmp.path(), ext).unwrap();
        let view = load_external_sources_config(tmp.path())
            .unwrap()
            .redacted_view();
        assert!(view.scopesentry_has_api_key);
        assert!(view.fofa_has_api_key);
        assert!(!view.hunter_has_api_key);
    }
}
