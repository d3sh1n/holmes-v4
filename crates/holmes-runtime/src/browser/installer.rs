//! Five-platform standalone Chrome for Testing (CfT) / Chromium installer & doctor (`#93`).
//!
//! Security & portability invariants:
//! 1. **Rule `#30` Workspace Non-Trust**: Browser binaries are resolved strictly from
//!    `<platform_root>/runtime/browsers/`, portable `<exe_dir>/browsers/`, or trusted system/host
//!    locations — NEVER from inside any Case `workspace/` directory!
//! 2. **Signature Preservation on macOS**: Extracted official Google Chrome for Testing `.app`
//!    bundles ONLY have `com.apple.quarantine` stripped (`xattr -dr com.apple.quarantine`) and
//!    NEVER rewrite `Info.plist` or perform `codesign --force --sign -` ad-hoc re-signing.
//! 3. **SHA-256 Receipt Verification**: Archive downloads compute streaming SHA-256 digests,
//!    validate against expected/mirror SHA-256 digests, and persist `.sha256-verified` receipts.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::browser::launcher::ZERO_KEYRING_MANDATORY_FLAGS;
use crate::{Result, RuntimeError, now_ms};

/// Pinned official Google Chrome for Testing (CfT) release for x86_64 & macOS arm64.
pub const PINNED_CFT_VERSION: &str = "133.0.6943.126";
/// Default Google Chrome for Testing CDN root (overridable via `HOLMES_BROWSER_MIRROR`).
pub const DEFAULT_CFT_MIRROR: &str = "https://storage.googleapis.com/chrome-for-testing-public";
/// Pinned Playwright Chromium revision fallback for `linux-aarch64` (since CfT omits `linux-arm64`).
pub const PINNED_LINUX_ARM64_PW_REVISION: &str = "1155";
/// Default Playwright CDN root for `linux-aarch64` fallback.
pub const DEFAULT_PW_CHROMIUM_MIRROR: &str = "https://playwright.azureedge.net/builds/chromium";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserPlatform {
    MacosAarch64,
    MacosX86_64,
    LinuxX86_64,
    LinuxAarch64,
    WindowsX86_64,
    Unsupported(String),
}

impl BrowserPlatform {
    pub fn current() -> Self {
        Self::from_os_arch(std::env::consts::OS, std::env::consts::ARCH)
    }

    pub fn from_os_arch(os: &str, arch: &str) -> Self {
        match (os, arch) {
            ("macos", "aarch64") => Self::MacosAarch64,
            ("macos", "x86_64") => Self::MacosX86_64,
            ("linux", "x86_64") => Self::LinuxX86_64,
            ("linux", "aarch64") => Self::LinuxAarch64,
            ("windows", "x86_64") => Self::WindowsX86_64,
            (o, a) => Self::Unsupported(format!("{o}-{a}")),
        }
    }

    pub fn as_slug(&self) -> String {
        match self {
            Self::MacosAarch64 => "macos-aarch64".into(),
            Self::MacosX86_64 => "macos-x86_64".into(),
            Self::LinuxX86_64 => "linux-x86_64".into(),
            Self::LinuxAarch64 => "linux-aarch64".into(),
            Self::WindowsX86_64 => "windows-x86_64".into(),
            Self::Unsupported(s) => format!("unsupported-{s}"),
        }
    }

    /// Relative URL path inside a CfT / mirror root and expected relative executable path after unzip.
    pub fn archive_layout(&self, version: &str) -> Option<(String, &'static str, &'static str)> {
        match self {
            Self::MacosAarch64 => Some((
                format!("{version}/mac-arm64/chrome-mac-arm64.zip"),
                "cft",
                "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            )),
            Self::MacosX86_64 => Some((
                format!("{version}/mac-x64/chrome-mac-x64.zip"),
                "cft",
                "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            )),
            Self::LinuxX86_64 => Some((
                format!("{version}/linux64/chrome-linux64.zip"),
                "cft",
                "chrome-linux64/chrome",
            )),
            Self::WindowsX86_64 => Some((
                format!("{version}/win64/chrome-win64.zip"),
                "cft",
                "chrome-win64/chrome.exe",
            )),
            Self::LinuxAarch64 => Some((
                format!("{PINNED_LINUX_ARM64_PW_REVISION}/chromium-linux-arm64.zip"),
                "playwright-arm64",
                "chrome-linux/chrome",
            )),
            Self::Unsupported(_) => None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BrowserInstallOptions {
    /// Optional mirror base URL (overrides `HOLMES_BROWSER_MIRROR` and default CDN; enables
    /// 0-internet loopback `http://127.0.0.1:0` testing).
    pub mirror_base_url: Option<String>,
    /// Optional explicit lowercase hex SHA-256 digest expected for the archive.
    pub expected_sha256: Option<String>,
    /// Optional target platform override (defaults to `BrowserPlatform::current()`).
    pub target_platform: Option<BrowserPlatform>,
    /// Re-download and overwrite even if `.sha256-verified` already exists.
    #[serde(default)]
    pub force: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sha256Receipt {
    pub version: String,
    pub platform: String,
    pub distribution: String,
    pub archive_sha256: String,
    pub binary_rel_path: String,
    pub verified_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserRuntimeStatus {
    pub ready: bool,
    pub platform: String,
    pub pinned_version: String,
    pub binary_path: Option<PathBuf>,
    pub source: String,
    pub sha256_verified: bool,
    pub archive_sha256: Option<String>,
    pub receipt_path: Option<PathBuf>,
    pub browsers_dir: PathBuf,
    pub portable_browsers_dir: Option<PathBuf>,
    pub mirror_override: Option<String>,
    pub zero_keyring_flags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserDoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserDoctorReport {
    pub ok: bool,
    pub status: BrowserRuntimeStatus,
    pub checks: Vec<BrowserDoctorCheck>,
    pub remediation: Option<String>,
}

/// True if `path` (or its canonicalized target) resides inside an agent-writable Case `workspace/`
/// directory (`#30`). Any sibling `events.jsonl` next to a `workspace` ancestor identifies a Case dir.
pub fn is_inside_case_workspace(path: &Path) -> bool {
    let check_single = |p: &Path| -> bool {
        let mut cur = Some(p);
        while let Some(dir) = cur {
            if dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("workspace"))
                && dir
                    .parent()
                    .is_some_and(|parent| parent.join("events.jsonl").exists())
            {
                return true;
            }
            cur = dir.parent();
        }
        false
    };
    if check_single(path) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(path)
        && check_single(&canon)
    {
        return true;
    }
    false
}

fn portable_exe_browsers_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join("browsers")))
}

fn default_browsers_dir(platform_root: Option<&Path>) -> PathBuf {
    if let Some(root) = platform_root {
        root.join("runtime/browsers")
    } else if let Some(portable) = portable_exe_browsers_dir() {
        portable
    } else {
        std::env::temp_dir().join("holmes-runtime/browsers")
    }
}

fn candidate_rel_executables() -> &'static [&'static str] {
    &[
        "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "chrome-mac/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium",
        "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
        "chrome-linux64/chrome",
        "chrome-linux/chrome",
        "chrome-win64/chrome.exe",
        "chrome.exe",
        "chrome",
        "chromium",
    ]
}

type ManagedBrowserProbe = (PathBuf, String, bool, Option<String>, Option<PathBuf>);

fn probe_managed_browsers_dir(
    browsers_dir: &Path,
    source_prefix: &str,
) -> Option<ManagedBrowserProbe> {
    if !browsers_dir.is_dir() || is_inside_case_workspace(browsers_dir) {
        return None;
    }
    let canon_root = fs::canonicalize(browsers_dir).ok()?;

    // 1. Check verified CfT / Playwright install slots containing `.sha256-verified`.
    if let Ok(entries) = fs::read_dir(browsers_dir) {
        let mut subdirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();
        subdirs.reverse();
        for sub in &subdirs {
            let receipt_file = sub.join(".sha256-verified");
            if receipt_file.is_file()
                && let Ok(raw) = fs::read_to_string(&receipt_file)
                && let Ok(receipt) = serde_json::from_str::<Sha256Receipt>(&raw)
            {
                let cand = sub.join(&receipt.binary_rel_path);
                if let Ok(canon_bin) = fs::canonicalize(&cand)
                    && canon_bin.is_file()
                    && canon_bin.starts_with(&canon_root)
                    && !is_inside_case_workspace(&canon_bin)
                {
                    return Some((
                        canon_bin,
                        format!("{source_prefix}:{}", receipt.distribution),
                        true,
                        Some(receipt.archive_sha256),
                        Some(receipt_file),
                    ));
                }
            }
        }

        // 2. Check `.bundled-exe-path` marker strictly confined inside `canon_root`.
        let marker = browsers_dir.join(".bundled-exe-path");
        if marker.is_file()
            && let Ok(raw) = fs::read_to_string(&marker)
            && let Ok(canon_bin) = fs::canonicalize(raw.trim())
            && canon_bin.is_file()
            && canon_bin.starts_with(&canon_root)
            && !is_inside_case_workspace(&canon_bin)
        {
            let sibling_receipt = canon_bin.ancestors().find_map(|anc| {
                if !anc.starts_with(&canon_root) {
                    return None;
                }
                let rf = anc.join(".sha256-verified");
                rf.is_file().then_some(rf)
            });
            let sha = sibling_receipt
                .as_ref()
                .and_then(|rf| fs::read_to_string(rf).ok())
                .and_then(|s| serde_json::from_str::<Sha256Receipt>(&s).ok())
                .map(|r| r.archive_sha256);
            return Some((
                canon_bin,
                format!("{source_prefix}:bundled"),
                sibling_receipt.is_some(),
                sha,
                sibling_receipt,
            ));
        }

        // 3. Scan portable subdirectories (`cft-*`, `ms-playwright/chromium-*`, or direct drop-in).
        for sub in &subdirs {
            for rel in candidate_rel_executables() {
                let cand = sub.join(rel);
                if let Ok(canon_bin) = fs::canonicalize(&cand)
                    && canon_bin.is_file()
                    && canon_bin.starts_with(&canon_root)
                    && !is_inside_case_workspace(&canon_bin)
                {
                    return Some((
                        canon_bin,
                        format!("{source_prefix}:portable"),
                        false,
                        None,
                        None,
                    ));
                }
            }
            if sub
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "ms-playwright")
                && let Ok(pw_entries) = fs::read_dir(sub)
            {
                let mut pw_dirs: Vec<PathBuf> = pw_entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                pw_dirs.sort();
                pw_dirs.reverse();
                for pw_sub in pw_dirs {
                    for rel in candidate_rel_executables() {
                        let cand = pw_sub.join(rel);
                        if let Ok(canon_bin) = fs::canonicalize(&cand)
                            && canon_bin.is_file()
                            && canon_bin.starts_with(&canon_root)
                            && !is_inside_case_workspace(&canon_bin)
                        {
                            return Some((
                                canon_bin,
                                format!("{source_prefix}:ms-playwright"),
                                false,
                                None,
                                None,
                            ));
                        }
                    }
                }
            }
        }
    }

    for rel in candidate_rel_executables() {
        let cand = browsers_dir.join(rel);
        if let Ok(canon_bin) = fs::canonicalize(&cand)
            && canon_bin.is_file()
            && canon_bin.starts_with(&canon_root)
            && !is_inside_case_workspace(&canon_bin)
        {
            return Some((
                canon_bin,
                format!("{source_prefix}:direct"),
                false,
                None,
                None,
            ));
        }
    }

    None
}

/// Resolve the active browser binary with full provenance metadata, strictly enforcing `#30`
/// (never trusting binaries inside any Case `workspace/` directory).
pub fn browser_status(platform_root: Option<&Path>) -> BrowserRuntimeStatus {
    let plat = BrowserPlatform::current();
    let browsers_dir = default_browsers_dir(platform_root);
    let portable_dir = portable_exe_browsers_dir();
    let mirror_override = std::env::var("HOLMES_BROWSER_MIRROR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let zero_keyring_flags = ZERO_KEYRING_MANDATORY_FLAGS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    // 1. Explicit env override (`HOLMES_BUNDLED_BROWSER_BIN` / `HOLMES_CHROME_BIN`), still gated by `#30`!
    for env_key in ["HOLMES_BUNDLED_BROWSER_BIN", "HOLMES_CHROME_BIN"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let cand = PathBuf::from(trimmed);
                if cand.is_file() && !is_inside_case_workspace(&cand) {
                    let canon = fs::canonicalize(&cand).unwrap_or(cand);
                    return BrowserRuntimeStatus {
                        ready: true,
                        platform: plat.as_slug(),
                        pinned_version: PINNED_CFT_VERSION.into(),
                        binary_path: Some(canon),
                        source: format!("env:{env_key}"),
                        sha256_verified: false,
                        archive_sha256: None,
                        receipt_path: None,
                        browsers_dir,
                        portable_browsers_dir: portable_dir,
                        mirror_override,
                        zero_keyring_flags,
                    };
                }
            }
        }
    }

    // 2. Managed `<platform_root>/runtime/browsers/`.
    if let Some((bin, src, verified, sha, receipt)) =
        probe_managed_browsers_dir(&browsers_dir, "managed")
    {
        return BrowserRuntimeStatus {
            ready: true,
            platform: plat.as_slug(),
            pinned_version: PINNED_CFT_VERSION.into(),
            binary_path: Some(bin),
            source: src,
            sha256_verified: verified,
            archive_sha256: sha,
            receipt_path: receipt,
            browsers_dir,
            portable_browsers_dir: portable_dir,
            mirror_override,
            zero_keyring_flags,
        };
    }

    // 3. Portable `<exe_dir>/browsers/` side-by-side directory.
    if let Some(ref pdir) = portable_dir
        && pdir != &browsers_dir
        && let Some((bin, src, verified, sha, receipt)) =
            probe_managed_browsers_dir(pdir, "exe-portable")
    {
        return BrowserRuntimeStatus {
            ready: true,
            platform: plat.as_slug(),
            pinned_version: PINNED_CFT_VERSION.into(),
            binary_path: Some(bin),
            source: src,
            sha256_verified: verified,
            archive_sha256: sha,
            receipt_path: receipt,
            browsers_dir,
            portable_browsers_dir: portable_dir,
            mirror_override,
            zero_keyring_flags,
        };
    }

    // 4. Host Playwright cache (`~/Library/Caches/ms-playwright` or `~/.cache/ms-playwright`), prefer CfT over retail Chrome.
    if let Ok(home) = std::env::var("HOME") {
        for cache_rel in ["Library/Caches/ms-playwright", ".cache/ms-playwright"] {
            let pw_root = Path::new(&home).join(cache_rel);
            if pw_root.is_dir()
                && !is_inside_case_workspace(&pw_root)
                && let Ok(entries) = fs::read_dir(&pw_root)
            {
                let mut dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_dir()
                            && p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.starts_with("chromium-"))
                    })
                    .collect();
                dirs.sort();
                dirs.reverse();
                for d in dirs {
                    for rel in candidate_rel_executables() {
                        let cand = d.join(rel);
                        if cand.is_file() && !is_inside_case_workspace(&cand) {
                            return BrowserRuntimeStatus {
                                ready: true,
                                platform: plat.as_slug(),
                                pinned_version: PINNED_CFT_VERSION.into(),
                                binary_path: Some(cand),
                                source: "host-playwright-cache".into(),
                                sha256_verified: false,
                                archive_sha256: None,
                                receipt_path: None,
                                browsers_dir,
                                portable_browsers_dir: portable_dir,
                                mirror_override,
                                zero_keyring_flags,
                            };
                        }
                    }
                }
            }
        }
    }

    // 5. System Chromium / Chrome fallback (container `/usr/bin/chromium` on Debian/Linux ARM64 & x64, macOS `/Applications/...`, Windows Program Files).
    let mut system_candidates: Vec<PathBuf> = vec![
        PathBuf::from("/usr/bin/chromium"),
        PathBuf::from("/usr/bin/chromium-browser"),
        PathBuf::from("/usr/bin/google-chrome"),
        PathBuf::from("/usr/bin/google-chrome-stable"),
        PathBuf::from(
            "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        ),
        PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
        PathBuf::from("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
    ];
    for win_env in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(win_env) {
            let b = Path::new(&base);
            system_candidates.push(b.join("Google/Chrome/Application/chrome.exe"));
            system_candidates.push(b.join("Chromium/Application/chrome.exe"));
            system_candidates.push(b.join("Microsoft/Edge/Application/msedge.exe"));
        }
    }
    for cand in system_candidates {
        if cand.is_file() && !is_inside_case_workspace(&cand) {
            let label = format!("system:{}", cand.display());
            return BrowserRuntimeStatus {
                ready: true,
                platform: plat.as_slug(),
                pinned_version: PINNED_CFT_VERSION.into(),
                binary_path: Some(cand),
                source: label,
                sha256_verified: false,
                archive_sha256: None,
                receipt_path: None,
                browsers_dir,
                portable_browsers_dir: portable_dir,
                mirror_override,
                zero_keyring_flags,
            };
        }
    }

    BrowserRuntimeStatus {
        ready: false,
        platform: plat.as_slug(),
        pinned_version: PINNED_CFT_VERSION.into(),
        binary_path: None,
        source: "missing".into(),
        sha256_verified: false,
        archive_sha256: None,
        receipt_path: None,
        browsers_dir,
        portable_browsers_dir: portable_dir,
        mirror_override,
        zero_keyring_flags,
    }
}

/// Convenience helper returning the resolved executable path when available.
pub fn locate_managed_or_system_browser_binary(platform_root: Option<&Path>) -> Option<PathBuf> {
    browser_status(platform_root).binary_path
}

/// Run non-destructive diagnostics on the managed/system browser runtime (`holmes browser doctor`).
pub fn browser_doctor(platform_root: Option<&Path>) -> BrowserDoctorReport {
    let status = browser_status(platform_root);
    let mut checks = Vec::new();

    let supported = !status.platform.starts_with("unsupported-");
    checks.push(BrowserDoctorCheck {
        name: "platform_support".into(),
        ok: supported,
        detail: format!("Detected target platform '{}'", status.platform),
    });

    match &status.binary_path {
        Some(bin) => {
            let exists = bin.is_file();
            let outside_ws = !is_inside_case_workspace(bin);
            checks.push(BrowserDoctorCheck {
                name: "binary_present".into(),
                ok: exists,
                detail: format!(
                    "Resolved browser binary '{}' ({})",
                    bin.display(),
                    status.source
                ),
            });
            checks.push(BrowserDoctorCheck {
                name: "workspace_isolation_rule_30".into(),
                ok: outside_ws,
                detail: if outside_ws {
                    "Binary resides outside all Case workspace directories (#30)".into()
                } else {
                    "VIOLATION: binary path is inside a Case workspace directory".into()
                },
            });
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let exec_ok = fs::metadata(bin)
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false);
                checks.push(BrowserDoctorCheck {
                    name: "executable_permissions".into(),
                    ok: exec_ok,
                    detail: if exec_ok {
                        "Executable bit (0o111) is set".into()
                    } else {
                        "Binary is missing executable permission bits".into()
                    },
                });
            }
            checks.push(BrowserDoctorCheck {
                name: "zero_keyring_isolation".into(),
                ok: status
                    .zero_keyring_flags
                    .iter()
                    .any(|f| f == "--use-mock-keychain")
                    && status
                        .zero_keyring_flags
                        .iter()
                        .any(|f| f == "--password-store=basic"),
                detail: format!(
                    "BrowserLauncher enforces: {}",
                    status.zero_keyring_flags.join(" ")
                ),
            });
        }
        None => {
            checks.push(BrowserDoctorCheck {
                name: "binary_present".into(),
                ok: false,
                detail: "No managed CfT or system Chromium binary found".into(),
            });
        }
    }

    let all_ok = checks.iter().all(|c| c.ok);
    let remediation = if all_ok {
        None
    } else {
        Some("Run `holmes browser install` (or set `HOLMES_BROWSER_MIRROR` for offline/air-gapped mirrors) to install standalone Chrome for Testing.".into())
    };

    BrowserDoctorReport {
        ok: all_ok,
        status,
        checks,
        remediation,
    }
}

/// Download, SHA-256-verify, and extract standalone Chrome for Testing (or Playwright `linux-arm64`
/// fallback) into `<platform_root>/runtime/browsers/`.
pub async fn browser_install(
    platform_root: &Path,
    opts: BrowserInstallOptions,
) -> Result<BrowserRuntimeStatus> {
    if is_inside_case_workspace(platform_root) {
        return Err(RuntimeError::Denied(
            "refusing to install browser runtime inside a Case workspace directory (#30)".into(),
        ));
    }

    let plat = opts
        .target_platform
        .clone()
        .unwrap_or_else(BrowserPlatform::current);
    let Some((archive_rel_url, dist_kind, expected_bin_rel)) =
        plat.archive_layout(PINNED_CFT_VERSION)
    else {
        return Err(RuntimeError::Sandbox(format!(
            "automatic browser installation is unsupported on platform '{}'",
            plat.as_slug()
        )));
    };

    // On `linux-aarch64` without an explicit mirror override, prefer an existing container `/usr/bin/chromium`
    // if already present and `!opts.force`, otherwise download Playwright's `chromium-linux-arm64.zip`.
    let custom_mirror = opts.mirror_base_url.clone().or_else(|| {
        std::env::var("HOLMES_BROWSER_MIRROR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    if plat == BrowserPlatform::LinuxAarch64 && custom_mirror.is_none() && !opts.force {
        for sys_cand in ["/usr/bin/chromium", "/usr/bin/chromium-browser"] {
            if Path::new(sys_cand).is_file() {
                return Ok(browser_status(Some(platform_root)));
            }
        }
    }

    let browsers_dir = platform_root.join("runtime/browsers");
    fs::create_dir_all(&browsers_dir)?;

    let slot_name = format!(
        "{}-{}-{}",
        dist_kind,
        if dist_kind == "cft" {
            PINNED_CFT_VERSION
        } else {
            PINNED_LINUX_ARM64_PW_REVISION
        },
        plat.as_slug()
    );
    let install_dir = browsers_dir.join(&slot_name);
    let receipt_path = install_dir.join(".sha256-verified");

    if !opts.force
        && receipt_path.is_file()
        && install_dir.join(expected_bin_rel).is_file()
        && opts.expected_sha256.is_none()
    {
        let marker = browsers_dir.join(".bundled-exe-path");
        let _ = fs::write(
            &marker,
            install_dir
                .join(expected_bin_rel)
                .to_string_lossy()
                .as_bytes(),
        );
        return Ok(browser_status(Some(platform_root)));
    }

    let base_mirror = match custom_mirror.as_deref() {
        Some(m) => m.trim_end_matches('/').to_string(),
        None => {
            if dist_kind == "cft" {
                DEFAULT_CFT_MIRROR.to_string()
            } else {
                DEFAULT_PW_CHROMIUM_MIRROR.to_string()
            }
        }
    };
    let archive_url = format!("{base_mirror}/{archive_rel_url}");

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .build()?;

    // Resolve expected SHA-256:
    // 1. Explicit `opts.expected_sha256` or `HOLMES_BROWSER_SHA256` env var.
    // 2. `<archive_url>.sha256` sidecar on custom mirrors (`HOLMES_BROWSER_MIRROR` / `mirror_base_url`).
    let mut expected_sha256 = opts
        .expected_sha256
        .clone()
        .or_else(|| {
            std::env::var("HOLMES_BROWSER_SHA256")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .map(|s| normalize_sha256_hex(&s))
        .transpose()?;

    if expected_sha256.is_none() && custom_mirror.is_some() {
        let sha_url = format!("{archive_url}.sha256");
        let sha_resp = client.get(&sha_url).send().await?;
        if sha_resp.status().is_success() {
            let body = sha_resp.text().await?;
            let first_tok = body.split_whitespace().next().unwrap_or("");
            expected_sha256 = Some(normalize_sha256_hex(first_tok)?);
        } else if archive_url.starts_with("http://") {
            return Err(RuntimeError::Denied(format!(
                "plain-HTTP browser mirror '{base_mirror}' must serve '{sha_url}' or provide explicit expected_sha256"
            )));
        }
    }

    let staging_dir = browsers_dir.join(format!(
        ".staging-{}-{}",
        plat.as_slug(),
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    ));
    fs::create_dir_all(&staging_dir)?;
    let archive_path = staging_dir.join("browser-archive.zip");

    let download_res: Result<String> = async {
        let resp = client.get(&archive_url).send().await?;
        if !resp.status().is_success() {
            return Err(RuntimeError::Http(format!(
                "browser archive download failed from '{archive_url}': HTTP {}",
                resp.status()
            )));
        }
        let mut out_file = File::create(&archive_path)?;
        let mut hasher = Sha256::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res?;
            hasher.update(&chunk);
            out_file.write_all(&chunk)?;
        }
        out_file.sync_all()?;
        let computed = hex_encode(&hasher.finalize());
        if let Some(ref exp) = expected_sha256
            && &computed != exp
        {
            return Err(RuntimeError::Denied(format!(
                "browser archive SHA-256 verification failed: expected {exp}, got {computed}"
            )));
        }
        Ok(computed)
    }
    .await;

    let computed_sha256 = match download_res {
        Ok(h) => h,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    let extract_dir = staging_dir.join("extracted");
    fs::create_dir_all(&extract_dir)?;
    if let Err(err) = extract_zip_safely(&archive_path, &extract_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }
    let _ = fs::remove_file(&archive_path);

    let extracted_bin = extract_dir.join(expected_bin_rel);
    if !extracted_bin.is_file() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(RuntimeError::Sandbox(format!(
            "extracted browser archive did not contain expected binary '{expected_bin_rel}'"
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&extracted_bin, fs::Permissions::from_mode(0o755));
    }

    // On macOS, ONLY strip `com.apple.quarantine` — NEVER touch `Info.plist` or run `codesign --force --sign -`!
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&extract_dir)
            .output();
    }

    let receipt = Sha256Receipt {
        version: if dist_kind == "cft" {
            PINNED_CFT_VERSION.to_string()
        } else {
            PINNED_LINUX_ARM64_PW_REVISION.to_string()
        },
        platform: plat.as_slug(),
        distribution: dist_kind.to_string(),
        archive_sha256: computed_sha256,
        binary_rel_path: expected_bin_rel.to_string(),
        verified_at_ms: now_ms(),
    };
    fs::write(
        extract_dir.join(".sha256-verified"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;

    if install_dir.exists() {
        let _ = fs::remove_dir_all(&install_dir);
    }
    fs::rename(&extract_dir, &install_dir)?;
    let _ = fs::remove_dir_all(&staging_dir);

    let final_bin = install_dir.join(expected_bin_rel);
    let _ = fs::write(
        browsers_dir.join(".bundled-exe-path"),
        final_bin.to_string_lossy().as_bytes(),
    );

    // Return status scoped to the installed platform (or host platform when matching).
    if plat == BrowserPlatform::current() {
        Ok(browser_status(Some(platform_root)))
    } else {
        Ok(BrowserRuntimeStatus {
            ready: final_bin.is_file(),
            platform: plat.as_slug(),
            pinned_version: receipt.version,
            binary_path: Some(final_bin),
            source: format!("managed:{dist_kind}"),
            sha256_verified: true,
            archive_sha256: Some(receipt.archive_sha256),
            receipt_path: Some(install_dir.join(".sha256-verified")),
            browsers_dir,
            portable_browsers_dir: portable_exe_browsers_dir(),
            mirror_override: custom_mirror,
            zero_keyring_flags: ZERO_KEYRING_MANDATORY_FLAGS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        })
    }
}

fn normalize_sha256_hex(raw: &str) -> Result<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RuntimeError::Denied(format!(
            "invalid SHA-256 hex digest '{raw}' (expected 64 hex characters)"
        )));
    }
    Ok(clean)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Pure-Rust cross-platform `.zip` extractor with strict Zip-Slip traversal prevention and Unix
/// permission / relative bundle symlink preservation (for macOS `.framework` bundles).
pub fn extract_zip_safely(zip_path: &Path, dest_root: &Path) -> Result<()> {
    let file = File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| RuntimeError::Sandbox(format!("invalid browser zip archive: {e}")))?;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| RuntimeError::Sandbox(format!("zip entry {idx} error: {e}")))?;
        let Some(enclosed_rel) = entry.enclosed_name() else {
            return Err(RuntimeError::Denied(format!(
                "zip entry '{}' attempted path traversal outside destination",
                entry.name()
            )));
        };
        let out_path = dest_root.join(&enclosed_rel);

        let unix_mode = entry.unix_mode();
        let is_unix_symlink = unix_mode.is_some_and(|m| (m & 0o170000) == 0o120000);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else if is_unix_symlink {
            let mut target_raw = String::new();
            entry.read_to_string(&mut target_raw)?;
            let link_target = Path::new(target_raw.trim());
            if link_target.is_absolute() {
                return Err(RuntimeError::Denied(format!(
                    "zip symlink '{}' points to forbidden absolute path '{}'",
                    enclosed_rel.display(),
                    link_target.display()
                )));
            }
            // Verify relative symlink resolution never escapes `dest_root`.
            let parent_rel = enclosed_rel.parent().unwrap_or_else(|| Path::new(""));
            let mut depth: isize = parent_rel
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count() as isize;
            for comp in link_target.components() {
                match comp {
                    Component::Normal(_) => depth += 1,
                    Component::CurDir => {}
                    Component::ParentDir => {
                        depth -= 1;
                        if depth < 0 {
                            return Err(RuntimeError::Denied(format!(
                                "zip symlink '{}' escapes destination root via '{}'",
                                enclosed_rel.display(),
                                link_target.display()
                            )));
                        }
                    }
                    _ => {
                        return Err(RuntimeError::Denied(format!(
                            "zip symlink '{}' has unsupported path component",
                            enclosed_rel.display()
                        )));
                    }
                }
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(link_target, &out_path)?;
            }
            #[cfg(not(unix))]
            {
                let _ = json!(link_target.to_string_lossy());
            }
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&out_path)?;
            std::io::copy(&mut entry, &mut out_file)?;
            #[cfg(unix)]
            if let Some(mode) = unix_mode {
                use std::os::unix::fs::PermissionsExt;
                let safe_mode = mode & 0o777;
                if safe_mode != 0 {
                    let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(safe_mode));
                }
            }
        }
    }
    Ok(())
}
