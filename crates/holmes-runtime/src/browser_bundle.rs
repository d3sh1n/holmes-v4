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
            crate::sandbox::write_nofollow_file(&target, body.as_bytes())?;
            #[cfg(unix)]
            if exec {
                use std::os::unix::fs::PermissionsExt;
                if fs::symlink_metadata(&target).is_ok_and(|m| !m.file_type().is_symlink()) {
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o755));
                }
            }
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

fn read_trusted_bundled_marker(browsers_dir: &Path) -> Option<PathBuf> {
    let marker = browsers_dir.join(".bundled-exe-path");
    let raw = fs::read_to_string(&marker).ok()?;
    let p = PathBuf::from(raw.trim());
    let canon_bin = fs::canonicalize(&p).ok()?;
    let canon_browsers = fs::canonicalize(browsers_dir).ok()?;
    if canon_bin.is_file() && canon_bin.starts_with(&canon_browsers) {
        Some(canon_bin)
    } else {
        None
    }
}

fn provision_bundled_chromium(
    browsers_dir: &Path,
    python_bin: Option<&Path>,
    auto_download_if_missing: bool,
) -> (Option<PathBuf>, String) {
    if let Ok(explicit) = std::env::var("HOLMES_BUNDLED_BROWSER_BIN")
        && !explicit.trim().is_empty()
    {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return (Some(p), "env:HOLMES_BUNDLED_BROWSER_BIN".into());
        }
    }

    let marker = browsers_dir.join(".bundled-exe-path");
    if let Some(canon_bin) = read_trusted_bundled_marker(browsers_dir) {
        return (Some(canon_bin), "bundled-cache".into());
    }

    // Check any previously downloaded standalone ms-playwright cache inside `<browsers_dir>/ms-playwright`.
    let local_pw_dir = browsers_dir.join("ms-playwright");
    if let Some(exe) = find_playwright_chromium_in_dir(&local_pw_dir) {
        let _ = fs::write(&marker, exe.to_string_lossy().as_bytes());
        return (Some(exe), "bundled-ms-playwright".into());
    }

    #[cfg(target_os = "macos")]
    {
        if let Some((src_app, src_label)) = find_macos_source_browser_bundle()
            && let Ok(cloned_exe) = package_macos_isolated_app_bundle(&src_app, browsers_dir)
        {
            let _ = fs::write(&marker, cloned_exe.to_string_lossy().as_bytes());
            return (Some(cloned_exe), format!("packaged-apfs:{src_label}"));
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        if let Some((exe, label)) = find_linux_source_browser_binary() {
            let _ = fs::write(&marker, exe.to_string_lossy().as_bytes());
            return (Some(exe), label);
        }
    }

    if auto_download_if_missing
        && let Some(py) = python_bin
        && download_chromium_into(py, &local_pw_dir).is_ok()
        && let Some(exe) = find_playwright_chromium_in_dir(&local_pw_dir)
    {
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

#[cfg(target_os = "macos")]
fn find_macos_source_browser_bundle() -> Option<(PathBuf, String)> {
    if let Ok(home) = std::env::var("HOME") {
        let pw_cache = Path::new(&home).join("Library/Caches/ms-playwright");
        if let Ok(entries) = fs::read_dir(&pw_cache) {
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
                    "chrome-mac-arm64/Google Chrome for Testing.app",
                    "chrome-mac-x64/Google Chrome for Testing.app",
                    "chrome-mac/Google Chrome for Testing.app",
                    "chrome-mac-arm64/Chromium.app",
                    "chrome-mac/Chromium.app",
                ] {
                    let app = d.join(rel);
                    if app.join("Contents/Info.plist").is_file() {
                        let tag = d
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("ms-playwright");
                        return Some((app, format!("ms-playwright/{tag}")));
                    }
                }
            }
        }
    }
    for (app_str, label) in [
        (
            "/Applications/Google Chrome for Testing.app",
            "Google Chrome for Testing",
        ),
        ("/Applications/Chromium.app", "Chromium"),
        ("/Applications/Google Chrome.app", "Google Chrome"),
        ("/Applications/Brave Browser.app", "Brave Browser"),
    ] {
        let app = PathBuf::from(app_str);
        if app.join("Contents/Info.plist").is_file() {
            return Some((app, label.to_string()));
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn package_macos_isolated_app_bundle(src_app: &Path, browsers_dir: &Path) -> Result<PathBuf> {
    let slot_dir = browsers_dir.join("chromium-bundled");
    let app_name = src_app
        .file_name()
        .ok_or_else(|| RuntimeError::Sandbox("invalid .app bundle path".into()))?;
    let dest_app = slot_dir.join(app_name);
    if slot_dir.exists() {
        let _ = fs::remove_dir_all(&slot_dir);
    }
    fs::create_dir_all(&slot_dir)?;

    // Prefer instant zero-space APFS clonefile (`cp -cR`), falling back to `cp -R`.
    let cloned = Command::new("cp")
        .args(["-cR"])
        .arg(src_app)
        .arg(&dest_app)
        .output()
        .is_ok_and(|o| o.status.success());
    if !cloned {
        let copied = Command::new("cp")
            .args(["-R"])
            .arg(src_app)
            .arg(&dest_app)
            .output()
            .map_err(RuntimeError::Io)?;
        if !copied.status.success() {
            return Err(RuntimeError::Sandbox(format!(
                "failed to copy browser bundle: {}",
                String::from_utf8_lossy(&copied.stderr)
            )));
        }
    }

    let plist_path = dest_app.join("Contents/Info.plist");
    let py_patch = r#"
import plistlib, pathlib, sys
p = pathlib.Path(sys.argv[1])
info = plistlib.loads(p.read_bytes())
exe = str(info.get("CFBundleExecutable") or "")
info["CFBundleIdentifier"] = "local.holmes.chromium.bundled"
info["CFBundleName"] = "Holmes Chromium"
info["CFBundleDisplayName"] = "Holmes Chromium"
info["CFBundleGetInfoString"] = "Holmes Chromium — Bundled Security Research Browser"
info["CFBundleDocumentTypes"] = []
info["CFBundleURLTypes"] = []
p.write_bytes(plistlib.dumps(info))
print(exe)
"#;
    let plist_out = Command::new("/usr/bin/python3")
        .args(["-c", py_patch])
        .arg(&plist_path)
        .output()
        .or_else(|_| {
            Command::new("python3")
                .args(["-c", py_patch])
                .arg(&plist_path)
                .output()
        })
        .map_err(RuntimeError::Io)?;
    if !plist_out.status.success() {
        return Err(RuntimeError::Sandbox(format!(
            "failed to rewrite bundled Info.plist: {}",
            String::from_utf8_lossy(&plist_out.stderr)
        )));
    }
    let exe_name = String::from_utf8_lossy(&plist_out.stdout)
        .trim()
        .to_string();
    if exe_name.is_empty() {
        return Err(RuntimeError::Sandbox(
            "CFBundleExecutable missing from browser Info.plist".into(),
        ));
    }

    let _ = Command::new("xattr").args(["-cr"]).arg(&dest_app).output();
    let sign_out = Command::new("codesign")
        .args(["--force", "--sign", "-"])
        .arg(&dest_app)
        .output()
        .map_err(RuntimeError::Io)?;
    if !sign_out.status.success() {
        let _ = fs::remove_dir_all(&slot_dir);
        return Err(RuntimeError::Sandbox(format!(
            "codesign failed for bundled Chromium: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        )));
    }

    let exe_path = dest_app.join("Contents/MacOS").join(exe_name);
    if !exe_path.is_file() {
        return Err(RuntimeError::Sandbox(format!(
            "bundled browser executable not found at {}",
            exe_path.display()
        )));
    }
    Ok(exe_path)
}

#[cfg(not(target_os = "macos"))]
fn find_linux_source_browser_binary() -> Option<(PathBuf, String)> {
    if let Ok(home) = std::env::var("HOME") {
        let pw_cache = Path::new(&home).join(".cache/ms-playwright");
        if let Some(exe) = find_playwright_chromium_in_dir(&pw_cache) {
            return Some((exe, "ms-playwright".into()));
        }
    }
    for cand in [
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Some((p, format!("system:{cand}")));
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

/// Resolve cached driver Python & bundled Chromium env vars for `LocalWorkspaceSandbox`
/// so Worker Python scripts can `import patchright` / `playwright` and launch the
/// isolated bundled browser out-of-the-box.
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
/// Only trusts `.bundled-exe-path` markers located under `<platform_root>/runtime/browsers/`
/// pointing inside that trusted runtime directory (never inside a Case's writable `workspace/`).
pub fn locate_best_browser_binary(platform_root: Option<&Path>) -> Option<String> {
    for env_key in ["HOLMES_BUNDLED_BROWSER_BIN", "HOLMES_CHROME_BIN"] {
        if let Ok(custom) = std::env::var(env_key)
            && !custom.trim().is_empty()
            && Path::new(custom.trim()).is_file()
        {
            return Some(custom.trim().to_string());
        }
    }
    if let Ok(g) = LAST_BUNDLED_BROWSER_BIN.lock()
        && let Some(ref p) = *g
        && p.is_file()
    {
        return Some(p.to_string_lossy().into_owned());
    }
    if let Some(root) = platform_root {
        let browsers_dir = root.join("runtime/browsers");
        if let Some(canon_bin) = read_trusted_bundled_marker(&browsers_dir) {
            return Some(canon_bin.to_string_lossy().into_owned());
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        for sub in ["Library/Caches/ms-playwright", ".cache/ms-playwright"] {
            if let Some(exe) = find_playwright_chromium_in_dir(&Path::new(&home).join(sub)) {
                return Some(exe.to_string_lossy().into_owned());
            }
        }
    }
    for c in [
        "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
    ] {
        if Path::new(c).is_file() {
            return Some(c.to_string());
        }
    }
    None
}
