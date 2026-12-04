//! Self-contained bundled Chromium packager & embedded `chrome-hook` runtime manager.
//!
//! Packages Holmes v4 with:
//! 1. Embedded `chrome-hook` MCP server (`server.py`), `jev` indexed DOM snapshotter
//!    (`tools/jev/snapshot.js`), non-intrusive JS runtime hooks (`fetch_log.js`,
//!    `xhr_log.js`, `crypto_log.js`), and offline JS bundle static analyzer (`js_search.py`).
//! 2. Isolated, portable Chromium runtime inside `<platform_root>/runtime/browsers/`:
//!    - On macOS, clones local Playwright/Patchright `Google Chrome for Testing.app`
//!      (or `Chromium.app` / `Google Chrome.app`) via zero-copy APFS `cp -cR` under a
//!      private `CFBundleIdentifier` (`local.holmes.chromium.bundled`), strips extended
//!      attributes, and ad-hoc signs the outer `.app` bundle so headless/headed automation
//!      never touches or steals focus from the operator's daily browser.
//!    - Optionally bootstraps a standalone Chromium download via `<python> -m patchright install chromium`
//!      (or `playwright install chromium`) into `<platform_root>/runtime/browsers/ms-playwright`
//!      when `auto_download_if_missing` is enabled (`holmes browser-pack`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::{Result, RuntimeError};

pub const CHROME_HOOK_SERVER_PY: &str = include_str!("../embedded/chrome_hook/server.py");
pub const JEV_SNAPSHOT_JS: &str = include_str!("../embedded/chrome_hook/tools/jev/snapshot.js");
pub const HOOK_FETCH_LOG_JS: &str =
    include_str!("../embedded/chrome_hook/tools/hooks/fetch_log.js");
pub const HOOK_XHR_LOG_JS: &str = include_str!("../embedded/chrome_hook/tools/hooks/xhr_log.js");
pub const HOOK_CRYPTO_LOG_JS: &str =
    include_str!("../embedded/chrome_hook/tools/hooks/crypto_log.js");
pub const TOOL_JS_SEARCH_PY: &str = include_str!("../embedded/chrome_hook/tools/js_search.py");

static CACHED_DRIVER_PYTHON: OnceLock<Option<PathBuf>> = OnceLock::new();
static LAST_BUNDLED_BROWSER_BIN: Mutex<Option<PathBuf>> = Mutex::new(None);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BundledBrowserRuntime {
    pub runtime_dir: PathBuf,
    pub server_py: PathBuf,
    pub data_root: PathBuf,
    pub browsers_dir: PathBuf,
    pub python_bin: Option<PathBuf>,
    pub browser_bin: Option<PathBuf>,
    pub browser_source: String,
}

#[derive(Clone, Debug, Default)]
pub struct SandboxBrowserEnv {
    pub python_bin_dir: Option<PathBuf>,
    pub browser_bin: Option<PathBuf>,
    pub playwright_browsers_path: Option<PathBuf>,
}

fn embedded_bundle_stamp() -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for chunk in [
        CHROME_HOOK_SERVER_PY.as_bytes(),
        JEV_SNAPSHOT_JS.as_bytes(),
        HOOK_FETCH_LOG_JS.as_bytes(),
        HOOK_XHR_LOG_JS.as_bytes(),
        HOOK_CRYPTO_LOG_JS.as_bytes(),
        TOOL_JS_SEARCH_PY.as_bytes(),
    ] {
        for &b in chunk {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("v1-{h:016x}")
}

fn write_executable_if_needed(path: &Path, content: &str, executable: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content.as_bytes())?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

/// Seed non-intrusive JS runtime hooks (`fetch_log.js`, `xhr_log.js`, `crypto_log.js`)
/// and static bundle analyzer (`js_search.py`) into every Case `workspace/tools/` directory,
/// refusing to follow symlinks anywhere along `workspace/tools[/hooks]` (`#56`).
pub fn seed_workspace_browser_tools(workspace_dir: &Path) -> Result<()> {
    let _ = crate::sandbox::ensure_real_dir_within_workspace(workspace_dir, "tools")?;
    let _ = crate::sandbox::ensure_real_dir_within_workspace(workspace_dir, "tools/hooks")?;
    let files = [
        ("tools/hooks/fetch_log.js", HOOK_FETCH_LOG_JS, false),
        ("tools/hooks/xhr_log.js", HOOK_XHR_LOG_JS, false),
        ("tools/hooks/crypto_log.js", HOOK_CRYPTO_LOG_JS, false),
        ("tools/js_search.py", TOOL_JS_SEARCH_PY, true),
    ];
    for (rel, body, exec) in files {
        let target =
            crate::sandbox::resolve_jailed_path_within(workspace_dir, workspace_dir, rel, false)?;
        let up_to_date = crate::sandbox::open_nofollow_read(&target)
            .and_then(|mut f| {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut f, &mut s)?;
                Ok(s == body)
            })
            .unwrap_or(false);
        if !up_to_date {
            let mode = if exec { 0o755 } else { 0o644 };
            crate::sandbox::write_jailed_file_at(workspace_dir, rel, body.as_bytes(), mode, false)?;
        }
    }
    Ok(())
}

/// Discover a Python 3 interpreter that has `mcp` AND (`patchright` or `playwright`) installed.
pub fn discover_driver_python(platform_root: Option<&Path>) -> Option<PathBuf> {
    if let Some(root) = platform_root {
        let venv_py = root.join("runtime/venv/bin/python3");
        if venv_py.is_file() && python_has_mcp_and_playwright(&venv_py) {
            return Some(venv_py);
        }
    }
    CACHED_DRIVER_PYTHON
        .get_or_init(|| {
            let mut candidates: Vec<PathBuf> = Vec::new();
            if let Ok(explicit) = std::env::var("HOLMES_PYTHON")
                && !explicit.trim().is_empty()
            {
                candidates.push(PathBuf::from(explicit.trim()));
            }
            if let Ok(home) = std::env::var("HOME") {
                let pyenv_versions = Path::new(&home).join(".pyenv/versions");
                if let Ok(entries) = fs::read_dir(&pyenv_versions) {
                    let mut vers: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path().join("bin/python3"))
                        .filter(|p| p.is_file())
                        .collect();
                    vers.sort();
                    vers.reverse();
                    candidates.extend(vers);
                }
                let pyenv_shim = Path::new(&home).join(".pyenv/shims/python3");
                if pyenv_shim.is_file() {
                    candidates.push(pyenv_shim);
                }
            }
            for fixed in [
                "/opt/homebrew/bin/python3",
                "/usr/local/bin/python3",
                "/usr/bin/python3",
                "python3",
            ] {
                candidates.push(PathBuf::from(fixed));
            }
            let mut seen = std::collections::BTreeSet::new();
            for cand in candidates {
                let key = cand.to_string_lossy().into_owned();
                if !seen.insert(key) {
                    continue;
                }
                if python_has_mcp_and_playwright(&cand) {
                    return Some(cand);
                }
            }
            None
        })
        .clone()
}

fn python_has_mcp_and_playwright(py: &Path) -> bool {
    Command::new(py)
        .args([
            "-c",
            "import mcp\ntry:\n import patchright\nexcept ImportError:\n import playwright",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Extract embedded `chrome-hook` assets and package/provision a dedicated Chromium runtime
/// under `<platform_root>/runtime/`.
pub fn ensure_bundled_browser_runtime(
    platform_root: &Path,
    auto_download_if_missing: bool,
) -> Result<BundledBrowserRuntime> {
    let runtime_dir = platform_root.join("runtime/chrome-hook");
    let data_root = platform_root.join("runtime/chrome-hook-data");
    let browsers_dir = platform_root.join("runtime/browsers");
    fs::create_dir_all(&runtime_dir)?;
    fs::create_dir_all(&data_root)?;
    fs::create_dir_all(&browsers_dir)?;

    let server_py = runtime_dir.join("server.py");
    let stamp_file = runtime_dir.join(".bundle-stamp");
    let expected_stamp = embedded_bundle_stamp();
    let current_stamp = fs::read_to_string(&stamp_file).unwrap_or_default();
    if current_stamp.trim() != expected_stamp || !server_py.is_file() {
        write_executable_if_needed(&server_py, CHROME_HOOK_SERVER_PY, true)?;
        write_executable_if_needed(
            &runtime_dir.join("tools/jev/snapshot.js"),
            JEV_SNAPSHOT_JS,
            false,
        )?;
        write_executable_if_needed(
            &runtime_dir.join("tools/hooks/fetch_log.js"),
            HOOK_FETCH_LOG_JS,
            false,
        )?;
        write_executable_if_needed(
            &runtime_dir.join("tools/hooks/xhr_log.js"),
            HOOK_XHR_LOG_JS,
            false,
        )?;
        write_executable_if_needed(
            &runtime_dir.join("tools/hooks/crypto_log.js"),
            HOOK_CRYPTO_LOG_JS,
            false,
        )?;
        write_executable_if_needed(
            &runtime_dir.join("tools/js_search.py"),
            TOOL_JS_SEARCH_PY,
            true,
        )?;
        fs::write(&stamp_file, expected_stamp.as_bytes())?;
    }

    let python_bin = discover_driver_python(Some(platform_root));
    let (browser_bin, browser_source) = provision_bundled_chromium(
        platform_root,
        &browsers_dir,
        python_bin.as_deref(),
        auto_download_if_missing,
    );

    if let Some(ref bin) = browser_bin
        && let Ok(mut g) = LAST_BUNDLED_BROWSER_BIN.lock()
    {
        *g = Some(bin.clone());
    }

    Ok(BundledBrowserRuntime {
        runtime_dir,
        server_py,
        data_root,
        browsers_dir,
        python_bin,
        browser_bin,
        browser_source,
    })
}

fn provision_bundled_chromium(
    platform_root: &Path,
    browsers_dir: &Path,
    python_bin: Option<&Path>,
    auto_download_if_missing: bool,
) -> (Option<PathBuf>, String) {
    let status = crate::browser::installer::browser_status(Some(platform_root));
    if let Some(bin) = status.binary_path {
        if bin.starts_with(browsers_dir) {
            let marker = browsers_dir.join(".bundled-exe-path");
            let _ = fs::write(&marker, bin.to_string_lossy().as_bytes());
        }
        return (Some(bin), status.source);
    }

    let local_pw_dir = browsers_dir.join("ms-playwright");
    if auto_download_if_missing
        && let Some(py) = python_bin
        && download_chromium_into(py, &local_pw_dir).is_ok()
        && let Some(exe) = find_playwright_chromium_in_dir(&local_pw_dir)
    {
        let marker = browsers_dir.join(".bundled-exe-path");
        let _ = fs::write(&marker, exe.to_string_lossy().as_bytes());
        return (Some(exe), "downloaded-ms-playwright".into());
    }

    (None, "missing".into())
}

fn find_playwright_chromium_in_dir(ms_pw_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(ms_pw_dir).ok()?;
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
        for rel in [
            "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium",
            "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
            "chrome-linux/chrome",
            "chrome-linux64/chrome",
        ] {
            let cand = d.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn download_chromium_into(py: &Path, target_ms_pw_dir: &Path) -> Result<()> {
    fs::create_dir_all(target_ms_pw_dir)?;
    for driver in ["patchright", "playwright"] {
        let status = Command::new(py)
            .args(["-m", driver, "install", "chromium"])
            .env("PLAYWRIGHT_BROWSERS_PATH", target_ms_pw_dir)
            .status();
        if status.is_ok_and(|s| s.success()) {
            return Ok(());
        }
    }
    Err(RuntimeError::Sandbox(
        "failed to download Chromium via patchright/playwright install".into(),
    ))
}

/// Resolve cached driver Python & bundled Chromium env vars for `LocalWorkspaceSandbox`.
pub fn resolve_sandbox_browser_env(workspace_dir: &Path) -> SandboxBrowserEnv {
    let platform_root = workspace_dir.parent().and_then(Path::parent);
    let python_bin_dir = discover_driver_python(platform_root)
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .filter(|d| d.is_dir());

    let browser_bin = locate_best_browser_binary(platform_root).map(PathBuf::from);
    let playwright_browsers_path = platform_root
        .map(|r| r.join("runtime/browsers/ms-playwright"))
        .filter(|d| d.is_dir());

    SandboxBrowserEnv {
        python_bin_dir,
        browser_bin,
        playwright_browsers_path,
    }
}

/// Locate the isolated bundled Chromium binary first, falling back to host Playwright/Chrome.
///
/// Strictly enforces `#30` via [`crate::browser::installer::browser_status`] (never trusting
/// binaries inside a Case's writable `workspace/`).
pub fn locate_best_browser_binary(platform_root: Option<&Path>) -> Option<String> {
    if let Ok(g) = LAST_BUNDLED_BROWSER_BIN.lock()
        && let Some(ref p) = *g
        && p.is_file()
        && !crate::browser::installer::is_inside_case_workspace(p)
    {
        return Some(p.to_string_lossy().into_owned());
    }
    crate::browser::installer::locate_managed_or_system_browser_binary(platform_root)
        .map(|p| p.to_string_lossy().into_owned())
}
