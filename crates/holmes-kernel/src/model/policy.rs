use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::target::{host_matches_domain_rule, is_valid_domain_label_sequence};
use crate::{MAX_SUMMARY_BYTES, Result, ensure, valid_id, valid_text};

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

/// Provisional chat-derived endpoint hold awaiting Operator confirmation or C2 auto-release.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct PendingChatHold {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub path_pattern: String,
    pub reason: String,
    pub msg_blake3: String,
    #[serde(default)]
    pub msg_path_count: usize,
    #[serde(default)]
    pub is_broad_root_prefix: bool,
    pub created_at_ms: u64,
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

/// True when `path_pattern` (ignoring a trailing `*`) covers a broad root/API namespace
/// (`"/"`, `"/api"`, `"/v1"`, `"/v2"`, `"/v3"`, `"/app"`, `"/web"`) that must never be
/// auto-released or confirmed into a permanent ban without explicit `Operator` confirmation.
pub fn is_broad_root_ban_prefix(path_pattern: &str) -> bool {
    let norm = normalize_rule_path(path_pattern);
    let core = if norm == "/*" {
        "/"
    } else {
        norm.trim_end_matches('*')
    };
    let core = if core.is_empty() { "/" } else { core };
    matches!(core, "/" | "/api" | "/v1" | "/v2" | "/v3" | "/app" | "/web")
}

impl PendingChatHold {
    pub(crate) fn matches_normalized(&self, host: &str, path: &str) -> bool {
        if let Some(hold_host) = &self.host {
            let rh = normalize_rule_host(hold_host);
            if !host_matches_domain_rule(host, &rh) && rh != host {
                return false;
            }
        }
        path_pattern_matches(&normalize_rule_path(&self.path_pattern), path)
    }
}

/// Lowercase host, normalize path pattern, trim/lowercase `msg_blake3`, and recompute
/// `is_broad_root_prefix` deterministically before storing a `PendingChatHold`.
pub fn normalize_pending_chat_hold(mut hold: PendingChatHold) -> PendingChatHold {
    hold.path_pattern = normalize_rule_path(&hold.path_pattern);
    hold.host = hold
        .host
        .map(|h| normalize_rule_host(&h))
        .filter(|h| !h.is_empty());
    hold.msg_blake3 = hold.msg_blake3.trim().to_ascii_lowercase();
    hold.is_broad_root_prefix = is_broad_root_ban_prefix(&hold.path_pattern);
    hold
}

pub(crate) fn normalized_mention_haystacks(text: &str) -> Vec<String> {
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
    variants
        .into_iter()
        .flat_map(|s| {
            let mut collapsed = s.replace("\\/", "/").replace("/./", "/");
            while collapsed.contains("//") {
                collapsed = collapsed.replace("//", "/");
            }
            [s, collapsed]
        })
        .collect()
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
    /// Provisional chat-derived endpoint holds awaiting confirmation or C2 auto-release.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_chat_holds: Vec<PendingChatHold>,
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
    /// Single-point Web/target hard isolation (`v4.4 A6`): prevents cross-Case Scope,
    /// Credential Vault, `RECON_STATE.md`, `EstateGraph`, and `Mind Palace` EpisodicCard bleed.
    #[serde(default)]
    pub isolate_case_scope: bool,
    /// Operator-only explicit cross-Origin credential sharing peers (`WP8` `B1-Session`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_session_peers: BTreeMap<String, BTreeSet<String>>,
    /// Operator risk switch permitting client-coordinated HTTP race experiments (`WP9` `B2a`).
    #[serde(default)]
    pub allow_http_race: bool,
    /// Operator risk switch allowing stage-completion when async OOB findings remain pending/expired (`WP9` `B2b`).
    #[serde(default)]
    pub accept_pending_async_oob_risk: bool,
    /// Optional opt-in pause when all high-priority lines are blocked on Operator Action Inbox items (`v4.6.7`).
    /// Strictly defaults to `false` so missions never stop unexpectedly while other lines remain runnable.
    #[serde(default)]
    pub auto_pause_when_operator_blocked: bool,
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
            pending_chat_holds: Vec::new(),
            web_intel: WebIntelPolicy::default(),
            ignore_risk_approvals: false,
            mission_mode: MissionMode::Autonomous,
            enable_sandbox_proxy: true,
            preferred_provider_id: None,
            isolate_case_scope: false,
            origin_session_peers: BTreeMap::new(),
            allow_http_race: false,
            accept_pending_async_oob_risk: false,
            auto_pause_when_operator_blocked: false,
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
            validate_single_deny_rule(rule)?;
            ensure(
                rule_ids.insert(rule.id.as_str()),
                "deny rule ids must be unique",
            )?;
        }
        ensure(
            self.pending_chat_holds.len() <= 128,
            "pending_chat_holds exceeds 128 limit",
        )?;
        let mut hold_ids = BTreeSet::new();
        for hold in &self.pending_chat_holds {
            validate_single_pending_chat_hold(hold)?;
            ensure(
                hold_ids.insert(hold.id.as_str()),
                "pending chat hold ids must be unique",
            )?;
        }
        if let Some(pid) = &self.preferred_provider_id {
            ensure(
                !pid.trim().is_empty() && pid.len() <= 128,
                "preferred_provider_id must be non-empty and <= 128 bytes",
            )?;
        }
        ensure(
            self.origin_session_peers.len() <= 64,
            "origin_session_peers exceeds 64 origins",
        )?;
        for (src, peers) in &self.origin_session_peers {
            let norm_src = super::finding::normalize_web_origin_url(src).ok_or_else(|| {
                crate::Error::Denied(format!(
                    "origin_session_peers key '{src}' must be a valid bare http(s)://host[:port] origin"
                ))
            })?;
            ensure(
                src == &norm_src,
                format!(
                    "origin_session_peers key '{src}' must be in canonical normalized form '{norm_src}'"
                ),
            )?;
            ensure(
                peers.len() <= 32,
                format!("origin_session_peers for '{src}' exceeds 32 peers"),
            )?;
            for peer in peers {
                let norm_peer = super::finding::normalize_web_origin_url(peer).ok_or_else(|| {
                    crate::Error::Denied(format!(
                        "origin_session_peers peer '{peer}' must be a valid bare http(s)://host[:port] origin"
                    ))
                })?;
                ensure(
                    peer == &norm_peer,
                    format!(
                        "origin_session_peers peer '{peer}' must be in canonical normalized form '{norm_peer}'"
                    ),
                )?;
            }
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

    /// Active pending chat hold that blocks `(host, path)`, if any (shares identical
    /// host/path anti-bypass normalization with `denied_by`).
    pub fn held_by(&self, host: &str, path: &str) -> Option<&PendingChatHold> {
        let host = normalize_rule_host(host);
        let variants = canonical_path_variants(path);
        self.pending_chat_holds
            .iter()
            .find(|hold| hold.active && variants.iter().any(|v| hold.matches_normalized(&host, v)))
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
        let mut seen_hold_ids = BTreeSet::new();
        let mut norm_holds = Vec::with_capacity(pol.pending_chat_holds.len().min(128));
        for raw_hold in &pol.pending_chat_holds {
            if norm_holds.len() >= 128 {
                break;
            }
            let mut h = normalize_pending_chat_hold(raw_hold.clone());
            if !valid_id(&h.id) || !seen_hold_ids.insert(h.id.clone()) {
                continue;
            }
            if !h.path_pattern.starts_with('/') {
                h.path_pattern = format!("/{}", h.path_pattern);
            }
            norm_holds.push(h);
        }
        pol.pending_chat_holds = norm_holds;
        pol.preferred_provider_id = pol
            .preferred_provider_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 128);
        let mut norm_peers_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (raw_src, raw_peers) in &pol.origin_session_peers {
            if norm_peers_map.len() >= 64 {
                break;
            }
            let Some(norm_src) = super::finding::normalize_web_origin_url(raw_src) else {
                continue;
            };
            let entry = norm_peers_map.entry(norm_src).or_default();
            for raw_p in raw_peers {
                if entry.len() >= 32 {
                    break;
                }
                if let Some(norm_p) = super::finding::normalize_web_origin_url(raw_p) {
                    entry.insert(norm_p);
                }
            }
        }
        norm_peers_map.retain(|_, v| !v.is_empty());
        pol.origin_session_peers = norm_peers_map;
        pol
    }

    /// Active rule that bans every path of `host` (`/*`), if any. Used where only the
    /// host is visible, e.g. an HTTPS `CONNECT` tunnel.
    pub fn denies_host(&self, host: &str) -> Option<&DenyRule> {
        self.denied_by(host, "/")
            .filter(|rule| rule.path_pattern == "/*")
    }

    /// Active pending chat hold that holds every path of `host` (`/*`), if any.
    pub fn holds_host(&self, host: &str) -> Option<&PendingChatHold> {
        self.held_by(host, "/")
            .filter(|hold| hold.path_pattern == "/*")
    }

    /// Active host-wide (any-host) rule whose path appears in `text` (even if percent-encoded
    /// or written with duplicate slashes).
    pub fn deny_rule_mentioned_in(&self, text: &str) -> Option<&DenyRule> {
        let normalized_texts = normalized_mention_haystacks(text);
        self.deny_rules.iter().find(|rule| {
            if !rule.active || rule.host.is_some() {
                return false;
            }
            let needle = normalize_rule_path(rule.path_pattern.trim_end_matches('*'));
            needle.len() > 1 && normalized_texts.iter().any(|hay| hay.contains(&needle))
        })
    }

    /// Active any-host pending chat hold whose path appears in `text` (even if percent-encoded
    /// or written with duplicate slashes).
    pub fn pending_hold_mentioned_in(&self, text: &str) -> Option<&PendingChatHold> {
        let normalized_texts = normalized_mention_haystacks(text);
        self.pending_chat_holds.iter().find(|hold| {
            if !hold.active || hold.host.is_some() {
                return false;
            }
            let needle = normalize_rule_path(hold.path_pattern.trim_end_matches('*'));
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

fn validate_rule_host_and_path(host: Option<&str>, path_pattern: &str, kind: &str) -> Result<()> {
    if let Some(host) = host {
        let h_trim = host.trim();
        let valid_host = if let Some(suffix) = h_trim.to_ascii_lowercase().strip_prefix("*.") {
            is_valid_domain_label_sequence(suffix) && suffix.contains('.')
        } else if h_trim.contains(':') {
            !h_trim.contains('[') && !h_trim.contains(']') && h_trim.parse::<IpAddr>().is_ok()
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
            format!(
                "{kind} host must be a bare hostname, *.domain, or IP address (without port, scheme, or path)"
            ),
        )?;
    }
    ensure(
        path_pattern.starts_with('/')
            && path_pattern.len() <= 256
            && !path_pattern
                .chars()
                .any(|c| c.is_whitespace() || c == '?' || c == '#'),
        format!(
            "{kind} path_pattern must be an absolute path without whitespace, query, or fragment"
        ),
    )?;
    ensure(
        !path_pattern.trim_end_matches('*').contains('*'),
        format!("{kind} path_pattern may only end with a single '*' glob"),
    )?;
    Ok(())
}

pub(crate) fn validate_single_deny_rule(rule: &DenyRule) -> Result<()> {
    ensure(valid_id(&rule.id), "deny rule id is invalid")?;
    ensure(valid_text(&rule.label, 256), "deny rule label is invalid")?;
    ensure(
        valid_text(&rule.reason, MAX_SUMMARY_BYTES),
        "deny rule reason is invalid",
    )?;
    validate_rule_host_and_path(rule.host.as_deref(), &rule.path_pattern, "deny rule")
}

pub(crate) fn validate_single_pending_chat_hold(hold: &PendingChatHold) -> Result<()> {
    ensure(valid_id(&hold.id), "pending chat hold id is invalid")?;
    ensure(
        valid_text(&hold.label, 256),
        "pending chat hold label is invalid",
    )?;
    ensure(
        valid_text(&hold.reason, MAX_SUMMARY_BYTES),
        "pending chat hold reason is invalid",
    )?;
    ensure(
        !hold.msg_blake3.trim().is_empty() && hold.msg_blake3.len() <= 128,
        "pending chat hold msg_blake3 must be 1..=128 bytes",
    )?;
    validate_rule_host_and_path(
        hold.host.as_deref(),
        &hold.path_pattern,
        "pending chat hold",
    )
}
