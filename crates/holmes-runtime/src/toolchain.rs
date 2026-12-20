//! Local managed open-source OSINT toolchain & GitHub DNS wordlist manager (`v4.6.7`).
//!
//! Layout under `<platform_root>/runtime/`:
//! - `tools/bin/<tool>` — managed ProjectDiscovery single-binary executables
//! - `tools/manifest.json` — installed receipts (version, platform, SHA-256)
//! - `wordlists/dns-{quick,standard,deep}.txt` — sanitized DNS brute-force wordlists
//! - `wordlists/resolvers-local.txt` — trusted local DNS resolvers
//! - `wordlists/manifest.json` — wordlist sync receipts
//! - `configs/subfinder-providers.yaml` — optional operator API keys (`0600`)
//!
//! Security invariants:
//! 1. **Pinned SHA-256 Supply-Chain Verification**: tool versions and per-platform archive
//!    SHA-256 digests are compiled into this module — never fetched dynamically from untrusted mirrors.
//! 2. **Binary Name-Collision Fingerprinting**: before reusing a `$PATH` binary (such as `httpx`),
//!    `-version` output MUST match ProjectDiscovery's fingerprint so Python `httpx` or unrelated
//!    same-name tools are flagged as `path_conflict` and never mis-invoked.
//! 3. **Wordlist Sanitization**: every downloaded DNS wordlist is scrubbed line-by-line to keep
//!    strictly valid lowercase DNS labels (`[a-z0-9_-]`, length `1..=63`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use futures_util::StreamExt;
use holmes_kernel::{
    DeclaredShellTool, UpstreamProxyConfig, WordlistTier, load_declared_shell_tools,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::broker::RuntimeBroker;
use crate::browser::BrowserPlatform;
use crate::{Result, RuntimeError, now_ms};

const DEFAULT_GITHUB_ROOT: &str = "https://github.com";
const DEFAULT_RAW_GITHUB_ROOT: &str = "https://raw.githubusercontent.com";
const MAX_TOOL_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_WORDLIST_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_WORDLIST_LINES_QUICK: usize = 10_000;
const MAX_WORDLIST_LINES_STANDARD: usize = 150_000;
const MAX_WORDLIST_LINES_DEEP: usize = 1_200_000;
const TOOLCHAIN_UA: &str = "Holmes-Toolchain/4.6.7";

pub const CORE_DISCOVERY_TOOLS: &[&str] = &["subfinder", "dnsx", "alterx", "tlsx", "httpx"];
pub const EXTENDED_DISCOVERY_TOOLS: &[&str] = &["naabu", "katana", "gau"];
pub const ALL_MANAGED_DISCOVERY_TOOLS: &[&str] = &[
    "subfinder",
    "dnsx",
    "alterx",
    "tlsx",
    "httpx",
    "naabu",
    "katana",
    "gau",
];

/// Built-in offline fallback prefix list (~220 high-signal cloud/enterprise subdomains) so
/// `WordlistTier::Quick` still provides real DNS brute-force even with zero GitHub access.
const BUILTIN_QUICK_PREFIXES: &[&str] = &[
    "www",
    "api",
    "app",
    "admin",
    "auth",
    "sso",
    "login",
    "signin",
    "portal",
    "console",
    "dashboard",
    "manage",
    "mgmt",
    "panel",
    "ops",
    "devops",
    "ci",
    "cd",
    "git",
    "gitlab",
    "jenkins",
    "harbor",
    "registry",
    "docker",
    "k8s",
    "kube",
    "rancher",
    "grafana",
    "prometheus",
    "kibana",
    "elastic",
    "es",
    "sentry",
    "jaeger",
    "trace",
    "metrics",
    "monitor",
    "status",
    "health",
    "docs",
    "doc",
    "wiki",
    "confluence",
    "jira",
    "help",
    "support",
    "service",
    "desk",
    "dev",
    "test",
    "testing",
    "qa",
    "uat",
    "stg",
    "stage",
    "staging",
    "pre",
    "preprod",
    "prod",
    "beta",
    "alpha",
    "preview",
    "sandbox",
    "demo",
    "lab",
    "exp",
    "trial",
    "canary",
    "nightly",
    "internal",
    "intranet",
    "corp",
    "office",
    "oa",
    "hr",
    "erp",
    "crm",
    "bi",
    "data",
    "analytics",
    "report",
    "reports",
    "billing",
    "pay",
    "payment",
    "checkout",
    "order",
    "orders",
    "shop",
    "store",
    "market",
    "mall",
    "partner",
    "partners",
    "vendor",
    "b2b",
    "b2c",
    "cloud",
    "cdn",
    "static",
    "assets",
    "img",
    "images",
    "media",
    "video",
    "vod",
    "live",
    "stream",
    "file",
    "files",
    "upload",
    "download",
    "dl",
    "s3",
    "oss",
    "tos",
    "storage",
    "bucket",
    "backup",
    "mail",
    "smtp",
    "imap",
    "pop",
    "webmail",
    "mx",
    "ns",
    "ns1",
    "ns2",
    "dns",
    "vpn",
    "sslvpn",
    "gateway",
    "gw",
    "edge",
    "proxy",
    "lb",
    "waf",
    "sec",
    "security",
    "soc",
    "siem",
    "iam",
    "oauth",
    "oidc",
    "id",
    "identity",
    "account",
    "accounts",
    "user",
    "users",
    "member",
    "profile",
    "m",
    "mobile",
    "wap",
    "h5",
    "mini",
    "wechat",
    "wx",
    "ios",
    "android",
    "sdk",
    "open",
    "openapi",
    "developer",
    "developers",
    "devportal",
    "graphql",
    "gql",
    "rpc",
    "grpc",
    "ws",
    "wss",
    "socket",
    "push",
    "notify",
    "msg",
    "im",
    "chat",
    "ai",
    "llm",
    "ml",
    "model",
    "models",
    "ark",
    "agent",
    "bot",
    "search",
    "aisearch",
    "vector",
    "rag",
    "mcp",
    "prompt",
    "studio",
    "workbench",
    "ide",
    "code",
    "repo",
    "mirror",
    "npm",
    "pypi",
    "maven",
    "cargo",
    "blog",
    "news",
    "community",
    "forum",
    "bbs",
    "edu",
    "learn",
    "academy",
    "train",
    "event",
    "events",
    "activity",
    "campaign",
    "cms",
    "admin-api",
    "api-v1",
    "api-v2",
    "v1",
    "v2",
    "v3",
    "public",
    "private",
    "external",
    "cn",
    "us",
    "eu",
    "ap",
    "sg",
    "jp",
    "hk",
    "global",
    "intl",
    "overseas",
    "cn-beijing",
    "cn-shanghai",
    "cn-guangzhou",
    "ap-southeast-1",
    "us-east-1",
    "eu-west-1",
];

const DEFAULT_LOCAL_RESOLVERS: &[&str] = &[
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    "180.76.76.76",
    "8.8.8.8",
    "1.1.1.1",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolArchiveKind {
    ProjectDiscoveryZip,
    GauTarGzOrWinZip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolFingerprintKind {
    ProjectDiscovery,
    Gau,
}

#[derive(Clone, Copy, Debug)]
pub struct PinnedToolSpec {
    pub name: &'static str,
    pub owner: &'static str,
    pub repo: &'static str,
    pub version: &'static str,
    pub tier: &'static str,
    pub archive_kind: ToolArchiveKind,
    pub fingerprint_kind: ToolFingerprintKind,
    pub description: &'static str,
    pub sha256_macos_arm64: &'static str,
    pub sha256_macos_amd64: &'static str,
    pub sha256_linux_amd64: &'static str,
    pub sha256_linux_arm64: &'static str,
    pub sha256_windows_amd64: &'static str,
}

impl PinnedToolSpec {
    pub fn archive_and_sha256(&self, platform: &BrowserPlatform) -> Option<(String, &'static str)> {
        let (suffix, sha) = match (self.archive_kind, platform) {
            (ToolArchiveKind::ProjectDiscoveryZip, BrowserPlatform::MacosAarch64) => {
                ("macOS_arm64.zip", self.sha256_macos_arm64)
            }
            (ToolArchiveKind::ProjectDiscoveryZip, BrowserPlatform::MacosX86_64) => {
                ("macOS_amd64.zip", self.sha256_macos_amd64)
            }
            (ToolArchiveKind::ProjectDiscoveryZip, BrowserPlatform::LinuxX86_64) => {
                ("linux_amd64.zip", self.sha256_linux_amd64)
            }
            (ToolArchiveKind::ProjectDiscoveryZip, BrowserPlatform::LinuxAarch64) => {
                ("linux_arm64.zip", self.sha256_linux_arm64)
            }
            (ToolArchiveKind::ProjectDiscoveryZip, BrowserPlatform::WindowsX86_64) => {
                ("windows_amd64.zip", self.sha256_windows_amd64)
            }
            (ToolArchiveKind::GauTarGzOrWinZip, BrowserPlatform::MacosAarch64) => {
                ("darwin_arm64.tar.gz", self.sha256_macos_arm64)
            }
            (ToolArchiveKind::GauTarGzOrWinZip, BrowserPlatform::MacosX86_64) => {
                ("darwin_amd64.tar.gz", self.sha256_macos_amd64)
            }
            (ToolArchiveKind::GauTarGzOrWinZip, BrowserPlatform::LinuxX86_64) => {
                ("linux_amd64.tar.gz", self.sha256_linux_amd64)
            }
            (ToolArchiveKind::GauTarGzOrWinZip, BrowserPlatform::LinuxAarch64) => {
                ("linux_arm64.tar.gz", self.sha256_linux_arm64)
            }
            (ToolArchiveKind::GauTarGzOrWinZip, BrowserPlatform::WindowsX86_64) => {
                ("windows_amd64.zip", self.sha256_windows_amd64)
            }
            (_, BrowserPlatform::Unsupported(_)) => return None,
        };
        Some((format!("{}_{}_{suffix}", self.name, self.version), sha))
    }

    pub fn download_url(
        &self,
        platform: &BrowserPlatform,
        github_mirror: Option<&str>,
    ) -> Option<(String, &'static str)> {
        let (archive, sha) = self.archive_and_sha256(platform)?;
        let root = github_mirror
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GITHUB_ROOT)
            .trim_end_matches('/');
        let url = format!(
            "{root}/{}/{}/releases/download/v{}/{archive}",
            self.owner, self.repo, self.version
        );
        Some((url, sha))
    }
}

/// Official releases with compile-time pinned SHA-256 digests (core P0 + extended P1 recon).
pub const PINNED_TOOL_SPECS: &[PinnedToolSpec] = &[
    PinnedToolSpec {
        name: "subfinder",
        owner: "projectdiscovery",
        repo: "subfinder",
        version: "2.17.0",
        tier: "core",
        archive_kind: ToolArchiveKind::ProjectDiscoveryZip,
        fingerprint_kind: ToolFingerprintKind::ProjectDiscovery,
        description: "Multi-source passive subdomain discovery (40+ OSINT sources)",
        sha256_macos_arm64: "012d6ff91ef932ac6d1a321fb5735cf1412168d163e6adbc6cbe5fc42fe03c3b",
        sha256_macos_amd64: "75bf5990b409c6fd1116c81cd64fbdfd2cfd5bfb1f43542035b42344cb9fdffa",
        sha256_linux_amd64: "a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37",
        sha256_linux_arm64: "24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190",
        sha256_windows_amd64: "a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103",
    },
    PinnedToolSpec {
        name: "dnsx",
        owner: "projectdiscovery",
        repo: "dnsx",
        version: "1.3.1",
        tier: "core",
        archive_kind: ToolArchiveKind::ProjectDiscoveryZip,
        fingerprint_kind: ToolFingerprintKind::ProjectDiscovery,
        description: "High-speed DNS resolution, wildcard filtering, and DNS wordlist enumeration",
        sha256_macos_arm64: "6b1681e4168cf6175facea723e16fca4ca2f99c3f9f83dea8c2b79ed20a3f417",
        sha256_macos_amd64: "ade8207185467df3768f08993a1b0140cdec5b5d2b735dc2213b90de5a2d3a1c",
        sha256_linux_amd64: "438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533",
        sha256_linux_arm64: "dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1",
        sha256_windows_amd64: "112c2d62d67d26a1b940ed9d10d500d2aa1ee3e3e18393d181ac4969936b9d96",
    },
    PinnedToolSpec {
        name: "alterx",
        owner: "projectdiscovery",
        repo: "alterx",
        version: "0.1.0",
        tier: "core",
        archive_kind: ToolArchiveKind::ProjectDiscoveryZip,
        fingerprint_kind: ToolFingerprintKind::ProjectDiscovery,
        description: "Pattern-based subdomain permutation & alteration generator",
        sha256_macos_arm64: "57b6dc889e92fc7541b10a21e9979992cb67e0b175d525771f254fa0e5e9c508",
        sha256_macos_amd64: "ae1b9182747ff0e4987d84aa1b6d9f8f946f205e5654244cdce392e0e6adfb09",
        sha256_linux_amd64: "ffae5b25138cb27b58900b9b5849e02d0390385fce404252d32e469f2a0e97ac",
        sha256_linux_arm64: "14dfdaebfee0ecce559afacf62e9e15e9f8aa7dd8a2a659d9e0b3bc2dbb4419f",
        sha256_windows_amd64: "d50bd6d18bc3333300e30e78b1419afbaeab50633232423c585667182c311c37",
    },
    PinnedToolSpec {
        name: "tlsx",
        owner: "projectdiscovery",
        repo: "tlsx",
        version: "1.5.0",
        tier: "core",
        archive_kind: ToolArchiveKind::ProjectDiscoveryZip,
        fingerprint_kind: ToolFingerprintKind::ProjectDiscovery,
        description: "TLS certificate SAN, CN, and organization extractor for cross-domain attribution",
        sha256_macos_arm64: "d3954d69248040609e08c37c0391cbad81e9fcfa758efbe101b2e3f849f22987",
        sha256_macos_amd64: "5629ca41de546673418a50653e9c449a2ebcf597eacd08f18b0ed91353ebf3a1",
        sha256_linux_amd64: "9458e2066d311f9d96973a6a103922fe2529ee98f1061eff464917f6f22809d4",
        sha256_linux_arm64: "04238d8df8f4e3ec4bd11608d2bcb9528287c0e8723bd57f5687818b9d71b9af",
        sha256_windows_amd64: "68cc3795d14e6c7eaf9b7e4f3355afd514790774bdb667a0cf75286a0adc66c8",
    },
    PinnedToolSpec {
        name: "httpx",
        owner: "projectdiscovery",
        repo: "httpx",
        version: "1.13.1",
        tier: "core",
        archive_kind: ToolArchiveKind::ProjectDiscoveryZip,
        fingerprint_kind: ToolFingerprintKind::ProjectDiscovery,
        description: "HTTP/HTTPS liveness, title, tech stack, favicon hash, CDN/WAF, and redirect fingerprinting",
        sha256_macos_arm64: "9c4a98da3f6120cd0ad5f996df7830fd3b57378a03c22b718598976b0c88906f",
        sha256_macos_amd64: "bbd19f58af9a77f285a4792a2d45d5931f572616f912b6b213820549f989f337",
        sha256_linux_amd64: "04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866",
        sha256_linux_arm64: "b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91",
        sha256_windows_amd64: "fcc86df0f8d72e98c9e14f2c43f8022f947edf08e90885124b1af04add69605e",
    },
    PinnedToolSpec {
        name: "naabu",
        owner: "projectdiscovery",
        repo: "naabu",
        version: "2.8.0",
        tier: "extended",
        archive_kind: ToolArchiveKind::ProjectDiscoveryZip,
        fingerprint_kind: ToolFingerprintKind::ProjectDiscovery,
        description: "Fast port discovery (passive Shodan InternetDB + non-root TCP connect)",
        sha256_macos_arm64: "1dddd4c93416643fcdf7c553cb49bd31c9108d00a391fd2bdfc92e448e081e0e",
        sha256_macos_amd64: "340acac0dfc54e0f6eca9ee371dade2d37bf10c70174807845971081e64f6a1f",
        sha256_linux_amd64: "6b93fd5d512fc571398cc1c3aae47afcd8573741a4cb9245ff6b30e88700b2e7",
        sha256_linux_arm64: "855d3d383183ff9d8549f889cfb4c0530882942973d1dfa7a19d34c0345901dc",
        sha256_windows_amd64: "ac93f42a05882be3c15dd19e367cd0776ca083af5f9ba1777b0b34c225207ef3",
    },
    PinnedToolSpec {
        name: "katana",
        owner: "projectdiscovery",
        repo: "katana",
        version: "1.9.0",
        tier: "extended",
        archive_kind: ToolArchiveKind::ProjectDiscoveryZip,
        fingerprint_kind: ToolFingerprintKind::ProjectDiscovery,
        description: "Next-gen web crawler and JavaScript API endpoint extractor",
        sha256_macos_arm64: "6e5c8eeb91ae5db71a11f8fb1dac17b3ae08d6b6cbeb1bc90ae014d564f57d3a",
        sha256_macos_amd64: "a493cdaceb10c4e86a86aec16d74f737ba9c7f8f4a1e67ad86708465c6a3a385",
        sha256_linux_amd64: "143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f",
        sha256_linux_arm64: "363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db",
        sha256_windows_amd64: "9e74ba15955c6dcff1548d027f0b2bbad9addffba2c6817cc2a237754d6e62bd",
    },
    PinnedToolSpec {
        name: "gau",
        owner: "lc",
        repo: "gau",
        version: "2.2.4",
        tier: "extended",
        archive_kind: ToolArchiveKind::GauTarGzOrWinZip,
        fingerprint_kind: ToolFingerprintKind::Gau,
        description: "Passive historical URL & endpoint collector (Wayback, CommonCrawl, OTX, URLScan)",
        sha256_macos_arm64: "228b149beaa115f4bccff872bb85c01b7a2a740a01a4cdfb5a2c28950f806ab1",
        sha256_macos_amd64: "03431aaa60e3efcd75235fcfa00f410088dfbf9fcc1eacdf39fa5a585090ee39",
        sha256_linux_amd64: "10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9",
        sha256_linux_arm64: "c194992df360d3a24e021c6dc5a5a0576cfd769be1d19cccb29adc1d3759637d",
        sha256_windows_amd64: "46eac6d96c9479368d3006191611a33084f177fe4025efed985f40f4b7e51e64",
    },
];

pub fn find_pinned_tool_spec(name: &str) -> Option<&'static PinnedToolSpec> {
    let lc = name.trim().to_ascii_lowercase();
    PINNED_TOOL_SPECS.iter().find(|s| s.name == lc)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolResolutionState {
    Managed,
    SystemPath,
    PathConflict,
    BinaryCrashed,
    NotInstalled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedToolStatus {
    pub name: String,
    #[serde(default = "default_core_tier")]
    pub tier: String,
    pub description: String,
    pub pinned_version: String,
    pub state: ToolResolutionState,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_detail: Option<String>,
    #[serde(default)]
    pub sha256_verified: bool,
}

fn default_core_tier() -> String {
    "core".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeclaredShellToolStatus {
    pub tool: DeclaredShellTool,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedWordlistStatus {
    pub tier: WordlistTier,
    pub filename: String,
    pub ready: bool,
    pub line_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalToolchainStatus {
    pub platform: String,
    pub tools_dir: String,
    pub wordlists_dir: String,
    pub tools: Vec<ManagedToolStatus>,
    pub wordlists: Vec<ManagedWordlistStatus>,
    #[serde(default)]
    pub declared_shell_tools: Vec<DeclaredShellToolStatus>,
    pub resolvers_ready: bool,
    pub resolvers_count: usize,
    pub subfinder_config_present: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolchainDoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolchainDoctorReport {
    pub ok: bool,
    pub platform: String,
    pub checks: Vec<ToolchainDoctorCheck>,
    pub status: LocalToolchainStatus,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ToolManifest {
    #[serde(default)]
    installed: BTreeMap<String, ToolReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ToolReceipt {
    version: String,
    platform: String,
    archive_sha256: String,
    installed_at_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct WordlistManifest {
    #[serde(default)]
    entries: BTreeMap<String, WordlistReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WordlistReceipt {
    tier: WordlistTier,
    line_count: usize,
    sha256: String,
    source_url: String,
    updated_at_ms: u64,
}

pub fn runtime_tools_dir(root_dir: &Path) -> PathBuf {
    root_dir.join("runtime/tools")
}

pub fn runtime_tools_bin_dir(root_dir: &Path) -> PathBuf {
    runtime_tools_dir(root_dir).join("bin")
}

pub fn runtime_wordlists_dir(root_dir: &Path) -> PathBuf {
    root_dir.join("runtime/wordlists")
}

pub fn runtime_configs_dir(root_dir: &Path) -> PathBuf {
    root_dir.join("runtime/configs")
}

fn exe_name(tool: &str) -> String {
    if cfg!(windows) {
        format!("{tool}.exe")
    } else {
        tool.to_string()
    }
}

fn load_tool_manifest(root_dir: &Path) -> ToolManifest {
    let p = runtime_tools_dir(root_dir).join("manifest.json");
    fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_tool_manifest(root_dir: &Path, manifest: &ToolManifest) -> Result<()> {
    let dir = runtime_tools_dir(root_dir);
    fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec_pretty(manifest)?;
    fs::write(dir.join("manifest.json"), bytes)?;
    Ok(())
}

fn load_wordlist_manifest(root_dir: &Path) -> WordlistManifest {
    let p = runtime_wordlists_dir(root_dir).join("manifest.json");
    fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_wordlist_manifest(root_dir: &Path, manifest: &WordlistManifest) -> Result<()> {
    let dir = runtime_wordlists_dir(root_dir);
    fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec_pretty(manifest)?;
    fs::write(dir.join("manifest.json"), bytes)?;
    Ok(())
}

/// Probe an executable via `-version` and verify it belongs to ProjectDiscovery (rejects
/// name-colliding binaries such as Python's `httpx` CLI).
pub fn fingerprint_projectdiscovery_binary(path: &Path) -> std::result::Result<String, String> {
    let output = std::process::Command::new(path)
        .arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", path.display()))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let lc = combined.to_ascii_lowercase();
    let is_pd = output.status.success()
        && (lc.contains("current version:") || lc.contains("projectdiscovery"));
    if !is_pd {
        let preview: String = combined.trim().chars().take(160).collect();
        let crashed = output.status.code().is_none()
            || lc.contains("sigsegv")
            || lc.contains("segmentation violation")
            || lc.contains("fatal error:")
            || lc.contains("panic:");
        if crashed {
            return Err(format!(
                "CRASHED: binary '{}' crashed on -version (exit={:?}, output='{}'). Install the official prebuilt managed binary in Settings to override.",
                path.display(),
                output.status.code(),
                preview
            ));
        }
        return Err(format!(
            "binary '{}' is not a ProjectDiscovery tool (exit={:?}, output='{}')",
            path.display(),
            output.status.code(),
            preview
        ));
    }
    for line in combined.lines() {
        if let Some(idx) = line.to_ascii_lowercase().find("current version:") {
            let ver = line[idx + "current version:".len()..].trim();
            if !ver.is_empty() {
                return Ok(ver.to_string());
            }
        }
    }
    Ok("verified".to_string())
}

/// Probe an executable via `--version` to confirm it belongs to `lc/gau`.
pub fn fingerprint_gau_binary(path: &Path) -> std::result::Result<String, String> {
    let output = std::process::Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", path.display()))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let lc = combined.to_ascii_lowercase();
    if output.status.success() && (lc.contains("gau version") || lc.contains("gau ")) {
        let ver = combined
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_string())
            .unwrap_or_else(|| "verified".to_string());
        return Ok(ver);
    }
    let preview: String = combined.trim().chars().take(120).collect();
    Err(format!(
        "binary '{}' is not lc/gau (exit={:?}, output='{}')",
        path.display(),
        output.status.code(),
        preview
    ))
}

pub fn fingerprint_tool_binary(
    path: &Path,
    kind: ToolFingerprintKind,
) -> std::result::Result<String, String> {
    match kind {
        ToolFingerprintKind::ProjectDiscovery => fingerprint_projectdiscovery_binary(path),
        ToolFingerprintKind::Gau => fingerprint_gau_binary(path),
    }
}

fn find_in_system_path(tool: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let candidate_path = Path::new(tool);
    if candidate_path.is_absolute() && candidate_path.is_file() {
        found.push(candidate_path.to_path_buf());
        return found;
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return found;
    };
    let name = exe_name(tool);
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(&name);
        if candidate.is_file() {
            found.push(candidate);
        }
    }
    found
}

/// Resolve the usable managed or verified `$PATH` executable path for `tool`.
pub fn resolve_managed_or_path_tool(root_dir: &Path, tool: &str) -> Option<PathBuf> {
    let fp_kind = find_pinned_tool_spec(tool)
        .map(|s| s.fingerprint_kind)
        .unwrap_or(ToolFingerprintKind::ProjectDiscovery);
    let managed = runtime_tools_bin_dir(root_dir).join(exe_name(tool));
    if managed.is_file() && fingerprint_tool_binary(&managed, fp_kind).is_ok() {
        return Some(managed);
    }
    find_in_system_path(tool)
        .into_iter()
        .find(|candidate| fingerprint_tool_binary(candidate, fp_kind).is_ok())
}

/// Inspect operator-declared local shell CLI tools (`kind="shell"` pattern from ARTEX).
pub fn inspect_declared_shell_tools(root_dir: &Path) -> Vec<DeclaredShellToolStatus> {
    let cfg = load_declared_shell_tools(root_dir).unwrap_or_default();
    cfg.tools
        .into_iter()
        .map(|tool| {
            let resolved = find_in_system_path(&tool.binary)
                .into_iter()
                .next()
                .map(|p| p.to_string_lossy().into_owned());
            DeclaredShellToolStatus {
                ready: resolved.is_some(),
                resolved_path: resolved,
                tool,
            }
        })
        .collect()
}

/// Inspect one tool's status (managed, verified system `$PATH`, conflicting `$PATH` binary, or missing).
pub fn inspect_tool_status(root_dir: &Path, spec: &PinnedToolSpec) -> ManagedToolStatus {
    let manifest = load_tool_manifest(root_dir);
    let managed = runtime_tools_bin_dir(root_dir).join(exe_name(spec.name));
    if managed.is_file() {
        match fingerprint_tool_binary(&managed, spec.fingerprint_kind) {
            Ok(ver) => {
                let sha_ok = manifest.installed.contains_key(spec.name);
                return ManagedToolStatus {
                    name: spec.name.into(),
                    tier: spec.tier.into(),
                    description: spec.description.into(),
                    pinned_version: spec.version.into(),
                    state: ToolResolutionState::Managed,
                    ready: true,
                    binary_path: Some(managed.to_string_lossy().into_owned()),
                    detected_version: Some(ver),
                    conflict_detail: None,
                    sha256_verified: sha_ok,
                };
            }
            Err(err) => {
                let state = if err.starts_with("CRASHED:") {
                    ToolResolutionState::BinaryCrashed
                } else {
                    ToolResolutionState::PathConflict
                };
                return ManagedToolStatus {
                    name: spec.name.into(),
                    tier: spec.tier.into(),
                    description: spec.description.into(),
                    pinned_version: spec.version.into(),
                    state,
                    ready: false,
                    binary_path: Some(managed.to_string_lossy().into_owned()),
                    detected_version: None,
                    conflict_detail: Some(err),
                    sha256_verified: false,
                };
            }
        }
    }

    let mut first_conflict: Option<(PathBuf, String)> = None;
    for candidate in find_in_system_path(spec.name) {
        match fingerprint_tool_binary(&candidate, spec.fingerprint_kind) {
            Ok(ver) => {
                return ManagedToolStatus {
                    name: spec.name.into(),
                    tier: spec.tier.into(),
                    description: spec.description.into(),
                    pinned_version: spec.version.into(),
                    state: ToolResolutionState::SystemPath,
                    ready: true,
                    binary_path: Some(candidate.to_string_lossy().into_owned()),
                    detected_version: Some(ver),
                    conflict_detail: None,
                    sha256_verified: false,
                };
            }
            Err(err) => {
                if first_conflict.is_none() {
                    first_conflict = Some((candidate, err));
                }
            }
        }
    }

    if let Some((path, detail)) = first_conflict {
        let state = if detail.starts_with("CRASHED:") {
            ToolResolutionState::BinaryCrashed
        } else {
            ToolResolutionState::PathConflict
        };
        return ManagedToolStatus {
            name: spec.name.into(),
            tier: spec.tier.into(),
            description: spec.description.into(),
            pinned_version: spec.version.into(),
            state,
            ready: false,
            binary_path: Some(path.to_string_lossy().into_owned()),
            detected_version: None,
            conflict_detail: Some(detail),
            sha256_verified: false,
        };
    }

    ManagedToolStatus {
        name: spec.name.into(),
        tier: spec.tier.into(),
        description: spec.description.into(),
        pinned_version: spec.version.into(),
        state: ToolResolutionState::NotInstalled,
        ready: false,
        binary_path: None,
        detected_version: None,
        conflict_detail: None,
        sha256_verified: false,
    }
}

pub fn wordlist_filename(tier: WordlistTier) -> Option<&'static str> {
    match tier {
        WordlistTier::Off => None,
        WordlistTier::Quick => Some("dns-quick-5k.txt"),
        WordlistTier::Standard => Some("dns-standard-110k.txt"),
        WordlistTier::Deep => Some("dns-deep-1m.txt"),
    }
}

pub fn wordlist_path(root_dir: &Path, tier: WordlistTier) -> Option<PathBuf> {
    wordlist_filename(tier).map(|f| runtime_wordlists_dir(root_dir).join(f))
}

pub fn resolvers_path(root_dir: &Path) -> PathBuf {
    runtime_wordlists_dir(root_dir).join("resolvers-local.txt")
}

/// Ensure the default local trusted DNS resolver file exists (creates it if absent).
pub fn ensure_local_resolvers_file(root_dir: &Path) -> Result<PathBuf> {
    let dir = runtime_wordlists_dir(root_dir);
    fs::create_dir_all(&dir)?;
    let path = resolvers_path(root_dir);
    if !path.is_file() {
        let content = format!("{}\n", DEFAULT_LOCAL_RESOLVERS.join("\n"));
        fs::write(&path, content)?;
    }
    Ok(path)
}

/// Ensure a quick DNS wordlist file exists (seeding the compiled-in offline prefix list if the
/// user hasn't synced the full 5k GitHub SecLists file yet).
pub fn ensure_wordlist_for_tier(root_dir: &Path, tier: WordlistTier) -> Result<Option<PathBuf>> {
    let Some(path) = wordlist_path(root_dir, tier) else {
        return Ok(None);
    };
    if path.is_file() {
        return Ok(Some(path));
    }
    if tier == WordlistTier::Quick {
        let dir = runtime_wordlists_dir(root_dir);
        fs::create_dir_all(&dir)?;
        let content = format!("{}\n", BUILTIN_QUICK_PREFIXES.join("\n"));
        fs::write(&path, content)?;
        return Ok(Some(path));
    }
    // Fallback to quick if Standard/Deep was requested before syncing.
    ensure_wordlist_for_tier(root_dir, WordlistTier::Quick)
}

/// Scrub raw DNS wordlist text line-by-line, keeping strictly valid lowercase DNS labels
/// (`[a-z0-9_-]`, length `1..=63`, no leading/trailing `-`) and deduplicating.
pub fn sanitize_dns_wordlist(raw: &str, max_lines: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim().trim_start_matches('.').trim_end_matches('.');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lc = trimmed.to_ascii_lowercase();
        let valid = lc.len() <= 200
            && lc.split('.').all(|lbl| {
                !lbl.is_empty()
                    && lbl.len() <= 63
                    && !lbl.starts_with('-')
                    && !lbl.ends_with('-')
                    && lbl
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            });
        if valid && seen.insert(lc.clone()) {
            out.push(lc);
            if out.len() >= max_lines {
                break;
            }
        }
    }
    out
}

fn count_file_lines(path: &Path) -> usize {
    fs::read_to_string(path)
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

pub fn local_toolchain_status(root_dir: &Path) -> LocalToolchainStatus {
    let platform = BrowserPlatform::current().as_slug();
    let tools: Vec<ManagedToolStatus> = PINNED_TOOL_SPECS
        .iter()
        .map(|spec| inspect_tool_status(root_dir, spec))
        .collect();
    let wl_manifest = load_wordlist_manifest(root_dir);
    let mut wordlists = Vec::new();
    for tier in [
        WordlistTier::Quick,
        WordlistTier::Standard,
        WordlistTier::Deep,
    ] {
        let fname = wordlist_filename(tier).unwrap().to_string();
        let path = runtime_wordlists_dir(root_dir).join(&fname);
        let ready = path.is_file();
        let line_count = if ready { count_file_lines(&path) } else { 0 };
        let receipt = wl_manifest.entries.get(tier.as_str());
        wordlists.push(ManagedWordlistStatus {
            tier,
            filename: fname,
            ready,
            line_count,
            path: ready.then(|| path.to_string_lossy().into_owned()),
            source_url: receipt.map(|r| r.source_url.clone()),
            sha256: receipt.map(|r| r.sha256.clone()),
            updated_at_ms: receipt.map(|r| r.updated_at_ms),
        });
    }
    let res_path = resolvers_path(root_dir);
    let resolvers_ready = res_path.is_file();
    let resolvers_count = if resolvers_ready {
        count_file_lines(&res_path)
    } else {
        0
    };
    let subfinder_config_present = runtime_configs_dir(root_dir)
        .join("subfinder-providers.yaml")
        .is_file();
    let declared_shell_tools = inspect_declared_shell_tools(root_dir);
    LocalToolchainStatus {
        platform,
        tools_dir: runtime_tools_bin_dir(root_dir)
            .to_string_lossy()
            .into_owned(),
        wordlists_dir: runtime_wordlists_dir(root_dir)
            .to_string_lossy()
            .into_owned(),
        tools,
        wordlists,
        declared_shell_tools,
        resolvers_ready,
        resolvers_count,
        subfinder_config_present,
    }
}

fn build_download_client(proxy_cfg: Option<&UpstreamProxyConfig>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent(TOOLCHAIN_UA);
    if let Some(cfg) = proxy_cfg
        && cfg.enabled
    {
        let proxy = RuntimeBroker::build_reqwest_proxy_from_config(cfg)?;
        builder = builder.proxy(proxy);
    }
    Ok(builder.build()?)
}

/// Download a single pinned ProjectDiscovery tool archive, verify its compile-time pinned
/// SHA-256 digest, extract safely (anti Zip-Slip), and persist its receipt.
pub async fn install_managed_tool(
    root_dir: &Path,
    tool_name: &str,
    github_mirror: Option<&str>,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<ManagedToolStatus> {
    let spec = find_pinned_tool_spec(tool_name).ok_or_else(|| {
        RuntimeError::Denied(format!(
            "unsupported managed tool '{tool_name}'; allowed: {}",
            ALL_MANAGED_DISCOVERY_TOOLS.join(", ")
        ))
    })?;
    let platform = BrowserPlatform::current();
    let (url, expected_sha) = spec.download_url(&platform, github_mirror).ok_or_else(|| {
        RuntimeError::Denied(format!(
            "platform '{}' is not supported by pinned tool manifest",
            platform.as_slug()
        ))
    })?;
    install_tool_from_url_with_expected_sha256(
        root_dir,
        spec,
        &url,
        expected_sha,
        &platform.as_slug(),
        proxy_cfg,
    )
    .await
}

/// Download + verify + safely extract a tool binary from an explicit URL and pinned SHA-256.
/// Exposed for deterministic offline loopback tests as well as production installs.
pub async fn install_tool_from_url_with_expected_sha256(
    root_dir: &Path,
    spec: &PinnedToolSpec,
    url: &str,
    expected_sha256: &str,
    platform_slug: &str,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<ManagedToolStatus> {
    let client = build_download_client(proxy_cfg)?;
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(RuntimeError::Http(format!(
            "download {} failed with HTTP {}",
            spec.name,
            resp.status()
        )));
    }

    let bin_dir = runtime_tools_bin_dir(root_dir);
    fs::create_dir_all(&bin_dir)?;
    let tmp_zip = runtime_tools_dir(root_dir).join(format!(".dl-{}-{}.zip", spec.name, now_ms()));

    let mut file = File::create(&tmp_zip)?;
    let mut hasher = Sha256::new();
    let mut total_bytes: usize = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        total_bytes = total_bytes.saturating_add(chunk.len());
        if total_bytes > MAX_TOOL_ARCHIVE_BYTES {
            let _ = fs::remove_file(&tmp_zip);
            return Err(RuntimeError::Denied(format!(
                "tool archive for '{}' exceeded {MAX_TOOL_ARCHIVE_BYTES} bytes",
                spec.name
            )));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)?;
    }
    file.sync_all()?;
    drop(file);

    let actual_sha = format!("{:x}", hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&tmp_zip);
        return Err(RuntimeError::Denied(format!(
            "SHA-256 mismatch for '{}' (expected {}, got {})",
            spec.name, expected_sha256, actual_sha
        )));
    }

    // Safely extract ONLY the target executable (rejecting any Zip-Slip / Tar-Slip entry).
    let target_exe = exe_name(spec.name);
    let dest_path = bin_dir.join(&target_exe);
    let tmp_exe = bin_dir.join(format!(".{target_exe}.tmp.{}", now_ms()));
    let is_targz =
        url.to_ascii_lowercase().ends_with(".tar.gz") || url.to_ascii_lowercase().ends_with(".tgz");
    let extract_res = if is_targz {
        extract_single_binary_from_targz(&tmp_zip, &target_exe, &tmp_exe)
    } else {
        extract_single_binary_safely(&tmp_zip, &target_exe, &tmp_exe)
    };
    let _ = fs::remove_file(&tmp_zip);
    extract_res?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_exe, fs::Permissions::from_mode(0o755))?;
    }
    fs::rename(&tmp_exe, &dest_path)?;

    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("xattr")
            .args(["-d", "com.apple.quarantine"])
            .arg(&dest_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    let mut manifest = load_tool_manifest(root_dir);
    manifest.installed.insert(
        spec.name.to_string(),
        ToolReceipt {
            version: spec.version.to_string(),
            platform: platform_slug.to_string(),
            archive_sha256: actual_sha,
            installed_at_ms: now_ms(),
        },
    );
    save_tool_manifest(root_dir, &manifest)?;
    Ok(inspect_tool_status(root_dir, spec))
}

fn extract_single_binary_safely(zip_path: &Path, target_name: &str, dest: &Path) -> Result<()> {
    let f = File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(f)
        .map_err(|e| RuntimeError::Denied(format!("invalid tool zip archive: {e}")))?;

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| RuntimeError::Denied(format!("zip entry error: {e}")))?;
        let raw_name = entry.name().to_string();
        let rel = Path::new(&raw_name);
        for comp in rel.components() {
            if matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ) {
                return Err(RuntimeError::Denied(format!(
                    "rejected zip-slip path '{raw_name}' inside tool archive"
                )));
            }
        }
    }

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| RuntimeError::Denied(format!("zip entry error: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let fname = Path::new(entry.name())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if fname.eq_ignore_ascii_case(target_name) {
            let mut out = File::create(dest)?;
            let mut buf = [0u8; 32 * 1024];
            let mut copied: usize = 0;
            loop {
                let n = entry.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                copied = copied.saturating_add(n);
                if copied > MAX_TOOL_ARCHIVE_BYTES {
                    let _ = fs::remove_file(dest);
                    return Err(RuntimeError::Denied(
                        "extracted tool binary exceeded max size cap".into(),
                    ));
                }
                out.write_all(&buf[..n])?;
            }
            out.sync_all()?;
            return Ok(());
        }
    }
    Err(RuntimeError::Denied(format!(
        "expected binary '{target_name}' not found inside zip archive"
    )))
}

/// Pure-Rust POSIX ustar `.tar.gz` extractor with path-traversal rejection and size cap (for `gau`).
fn extract_single_binary_from_targz(
    targz_path: &Path,
    target_name: &str,
    dest: &Path,
) -> Result<()> {
    let f = File::open(targz_path)?;
    let mut gz = flate2::read::GzDecoder::new(f);
    let mut header = [0u8; 512];
    let mut found = false;
    let mut total_scanned: usize = 0;

    loop {
        match read_exact_or_eof(&mut gz, &mut header)? {
            0 => break,
            n if n < 512 => break,
            _ => {}
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let raw_name = String::from_utf8_lossy(&header[0..name_end]).to_string();
        let rel = Path::new(&raw_name);
        for comp in rel.components() {
            if matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ) {
                return Err(RuntimeError::Denied(format!(
                    "rejected tar-slip path '{raw_name}' inside tool archive"
                )));
            }
        }
        let size_field = String::from_utf8_lossy(&header[124..136]);
        let size_str = size_field.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let entry_size = usize::from_str_radix(size_str, 8).unwrap_or(0);
        total_scanned = total_scanned.saturating_add(entry_size);
        if entry_size > MAX_TOOL_ARCHIVE_BYTES || total_scanned > MAX_TOOL_ARCHIVE_BYTES * 2 {
            return Err(RuntimeError::Denied(
                "tar.gz entry exceeded maximum allowed size".into(),
            ));
        }

        let typeflag = header[156];
        let is_regular = typeflag == 0 || typeflag == b'0';
        let fname = rel.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let mut remaining = entry_size;
        let mut buf = [0u8; 32 * 1024];

        if is_regular && fname.eq_ignore_ascii_case(target_name) && !found {
            let mut out = File::create(dest)?;
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                gz.read_exact(&mut buf[..to_read])?;
                out.write_all(&buf[..to_read])?;
                remaining -= to_read;
            }
            out.sync_all()?;
            found = true;
        } else {
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                gz.read_exact(&mut buf[..to_read])?;
                remaining -= to_read;
            }
        }

        let pad = (512 - (entry_size % 512)) % 512;
        if pad > 0 {
            gz.read_exact(&mut buf[..pad])?;
        }
    }

    if found {
        Ok(())
    } else {
        Err(RuntimeError::Denied(format!(
            "expected binary '{target_name}' not found inside tar.gz archive"
        )))
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = reader.read(&mut buf[read_total..])?;
        if n == 0 {
            break;
        }
        read_total += n;
    }
    Ok(read_total)
}

pub fn wordlist_download_urls(tier: WordlistTier, raw_mirror: Option<&str>) -> Vec<String> {
    let raw_root = raw_mirror
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_RAW_GITHUB_ROOT)
        .trim_end_matches('/');
    match tier {
        WordlistTier::Off => Vec::new(),
        WordlistTier::Quick => vec![format!(
            "{raw_root}/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt"
        )],
        WordlistTier::Standard => vec![
            format!(
                "{raw_root}/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt"
            ),
            format!(
                "{raw_root}/danielmiessler/SecLists/master/Discovery/DNS/bitquark-subdomains-top100000.txt"
            ),
        ],
        WordlistTier::Deep => vec![
            "https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt".to_string(),
            format!(
                "{raw_root}/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt"
            ),
        ],
    }
}

/// Sync a DNS brute-force wordlist tier from GitHub / Assetnote, sanitize every line, and persist.
pub async fn sync_managed_wordlist(
    root_dir: &Path,
    tier: WordlistTier,
    raw_mirror: Option<&str>,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<ManagedWordlistStatus> {
    let Some(dest) = wordlist_path(root_dir, tier) else {
        return Err(RuntimeError::Denied(
            "cannot sync wordlist for tier 'off'".into(),
        ));
    };
    let max_lines = match tier {
        WordlistTier::Off => 0,
        WordlistTier::Quick => MAX_WORDLIST_LINES_QUICK,
        WordlistTier::Standard => MAX_WORDLIST_LINES_STANDARD,
        WordlistTier::Deep => MAX_WORDLIST_LINES_DEEP,
    };
    let urls = wordlist_download_urls(tier, raw_mirror);
    sync_wordlist_from_urls(root_dir, tier, &dest, &urls, max_lines, proxy_cfg).await
}

pub async fn sync_wordlist_from_urls(
    root_dir: &Path,
    tier: WordlistTier,
    dest: &Path,
    urls: &[String],
    max_lines: usize,
    proxy_cfg: Option<&UpstreamProxyConfig>,
) -> Result<ManagedWordlistStatus> {
    let client = build_download_client(proxy_cfg)?;
    let mut last_err = String::new();
    for url in urls {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let mut buf = Vec::new();
                let mut stream = resp.bytes_stream();
                let mut truncated = false;
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk?;
                    if buf.len().saturating_add(chunk.len()) > MAX_WORDLIST_DOWNLOAD_BYTES {
                        let rem = MAX_WORDLIST_DOWNLOAD_BYTES.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..rem]);
                        truncated = true;
                        break;
                    }
                    buf.extend_from_slice(&chunk);
                }
                let _ = truncated;
                let text = String::from_utf8_lossy(&buf);
                let clean = sanitize_dns_wordlist(&text, max_lines);
                if clean.is_empty() {
                    last_err = format!("downloaded wordlist from {url} contained 0 valid labels");
                    continue;
                }
                let joined = format!("{}\n", clean.join("\n"));
                let sha = format!("{:x}", Sha256::digest(joined.as_bytes()));
                let dir = runtime_wordlists_dir(root_dir);
                fs::create_dir_all(&dir)?;
                let tmp = dir.join(format!(".wl-{}-{}.tmp", tier.as_str(), now_ms()));
                fs::write(&tmp, joined.as_bytes())?;
                fs::rename(&tmp, dest)?;
                let _ = ensure_local_resolvers_file(root_dir);

                let now = now_ms();
                let mut manifest = load_wordlist_manifest(root_dir);
                manifest.entries.insert(
                    tier.as_str().to_string(),
                    WordlistReceipt {
                        tier,
                        line_count: clean.len(),
                        sha256: sha.clone(),
                        source_url: url.clone(),
                        updated_at_ms: now,
                    },
                );
                save_wordlist_manifest(root_dir, &manifest)?;
                return Ok(ManagedWordlistStatus {
                    tier,
                    filename: dest
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string(),
                    ready: true,
                    line_count: clean.len(),
                    path: Some(dest.to_string_lossy().into_owned()),
                    source_url: Some(url.clone()),
                    sha256: Some(sha),
                    updated_at_ms: Some(now),
                });
            }
            Ok(resp) => {
                last_err = format!("{url} returned HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = format!("{url}: {e}");
            }
        }
    }
    Err(RuntimeError::Http(format!(
        "failed to sync {} wordlist: {last_err}",
        tier.as_str()
    )))
}

/// Run local toolchain doctor (checks binary fingerprints, name conflicts, resolvers, and
/// DNS NXDOMAIN hijack/poisoning sanity).
pub async fn local_toolchain_doctor(root_dir: &Path) -> ToolchainDoctorReport {
    let _ = ensure_local_resolvers_file(root_dir);
    let _ = ensure_wordlist_for_tier(root_dir, WordlistTier::Quick);
    let status = local_toolchain_status(root_dir);
    let mut checks = Vec::new();

    for t in &status.tools {
        let detail = match t.state {
            ToolResolutionState::Managed => format!(
                "managed {} ({})",
                t.detected_version.as_deref().unwrap_or("ok"),
                t.binary_path.as_deref().unwrap_or("-")
            ),
            ToolResolutionState::SystemPath => format!(
                "system PATH {} ({})",
                t.detected_version.as_deref().unwrap_or("ok"),
                t.binary_path.as_deref().unwrap_or("-")
            ),
            ToolResolutionState::PathConflict => format!(
                "CONFLICT ignored ({}); install managed binary",
                t.conflict_detail
                    .as_deref()
                    .unwrap_or("non-ProjectDiscovery binary")
            ),
            ToolResolutionState::BinaryCrashed => format!(
                "CRASHED ({}); install official prebuilt managed binary in Settings",
                t.conflict_detail
                    .as_deref()
                    .unwrap_or("binary crashed on -version")
            ),
            ToolResolutionState::NotInstalled => {
                format!("not installed (pinned v{})", t.pinned_version)
            }
        };
        checks.push(ToolchainDoctorCheck {
            name: format!("tool:{}", t.name),
            ok: t.ready,
            detail,
        });
    }

    // DNS NXDOMAIN hijack check: a random label under `.invalid` MUST NOT resolve.
    let canary = format!("holmes-nxcheck-{:x}.invalid", now_ms());
    let dns_clean = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((canary.as_str(), 443)),
    )
    .await
    .map(|r| r.is_err())
    .unwrap_or(true);
    checks.push(ToolchainDoctorCheck {
        name: "dns:nxdomain_integrity".into(),
        ok: dns_clean,
        detail: if dns_clean {
            "Local resolver returns NXDOMAIN cleanly for nonexistent canary domain".into()
        } else {
            "Warning: local resolver hijacked .invalid canary (wildcard/DNS poisoning detected)"
                .into()
        },
    });

    checks.push(ToolchainDoctorCheck {
        name: "wordlists:quick".into(),
        ok: status
            .wordlists
            .iter()
            .any(|w| w.tier == WordlistTier::Quick && w.ready && w.line_count > 0),
        detail: status
            .wordlists
            .iter()
            .find(|w| w.tier == WordlistTier::Quick)
            .map(|w| format!("{} entries ready", w.line_count))
            .unwrap_or_else(|| "missing".into()),
    });

    let all_core_ready = status
        .tools
        .iter()
        .filter(|t| t.tier == "core")
        .all(|t| t.ready)
        && dns_clean;
    ToolchainDoctorReport {
        ok: all_core_ready,
        platform: status.platform.clone(),
        checks,
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn sanitize_dns_wordlist_strips_comments_wildcards_and_injection_chars() {
        let raw = "\
            # comment line\n\
            API\n\
            sub.dev\n\
            bad;rm -rf /\n\
            -leading\n\
            trailing-\n\
            api\n\
            ok_label-1\n\
            *.wildcard\n";
        let out = sanitize_dns_wordlist(raw, 100);
        assert_eq!(out, vec!["api", "sub.dev", "ok_label-1"]);
    }

    #[cfg(unix)]
    #[test]
    fn fingerprint_rejects_python_httpx_and_accepts_projectdiscovery_output() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let fake_py = tmp.path().join("fake-py-httpx");
        fs::write(
            &fake_py,
            "#!/bin/sh\necho 'Usage: httpx [OPTIONS] URL' >&2\nexit 2\n",
        )
        .unwrap();
        fs::set_permissions(&fake_py, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fingerprint_projectdiscovery_binary(&fake_py).is_err());

        let fake_pd = tmp.path().join("fake-pd-httpx");
        fs::write(
            &fake_pd,
            "#!/bin/sh\necho '[INF] Current Version: v1.13.1'\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_pd, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            fingerprint_projectdiscovery_binary(&fake_pd).unwrap(),
            "v1.13.1"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn install_verifies_pinned_sha256_and_rejects_tampering_and_zip_slip() {
        // Build a valid zip containing a mock `httpx` script.
        let mut good_zip = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut good_zip));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("httpx", opts).unwrap();
            zw.write_all(b"#!/bin/sh\necho '[INF] Current Version: v1.13.1'\nexit 0\n")
                .unwrap();
            zw.finish().unwrap();
        }
        let good_sha = format!("{:x}", Sha256::digest(&good_zip));

        // Build a zip-slip archive containing `../evil`.
        let mut slip_zip = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut slip_zip));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("../evil", opts).unwrap();
            zw.write_all(b"boom").unwrap();
            zw.start_file("httpx", opts).unwrap();
            zw.write_all(b"#!/bin/sh\necho '[INF] Current Version: v1.13.1'\n")
                .unwrap();
            zw.finish().unwrap();
        }
        let slip_sha = format!("{:x}", Sha256::digest(&slip_zip));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gz = good_zip.clone();
        let sz = slip_zip.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/slip.zip") { &sz } else { &gz };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });

        let root = tempfile::tempdir().unwrap();
        let spec = find_pinned_tool_spec("httpx").unwrap();

        // 1. Tampered SHA-256 MUST fail.
        let bad = install_tool_from_url_with_expected_sha256(
            root.path(),
            spec,
            &format!("http://{addr}/good.zip"),
            "0000000000000000000000000000000000000000000000000000000000000000",
            "test-plat",
            None,
        )
        .await;
        assert!(bad.is_err());

        // 2. Zip-Slip archive MUST fail even with matching SHA-256.
        let slip = install_tool_from_url_with_expected_sha256(
            root.path(),
            spec,
            &format!("http://{addr}/slip.zip"),
            &slip_sha,
            "test-plat",
            None,
        )
        .await;
        assert!(slip.is_err());

        // 3. Valid archive + matching SHA-256 installs cleanly and passes fingerprint.
        let ok = install_tool_from_url_with_expected_sha256(
            root.path(),
            spec,
            &format!("http://{addr}/good.zip"),
            &good_sha,
            "test-plat",
            None,
        )
        .await
        .unwrap();
        assert_eq!(ok.state, ToolResolutionState::Managed);
        assert!(ok.ready);
        assert!(ok.sha256_verified);
        assert_eq!(ok.detected_version.as_deref(), Some("v1.13.1"));

        srv.abort();
    }
}
