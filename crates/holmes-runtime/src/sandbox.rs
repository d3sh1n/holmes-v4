//! Isolated execution sandboxes:
//! - [`LocalWorkspaceSandbox`]: default zero-setup per-Case private workspace
//!   jail with environment sanitization, process-group timeout cleanup, and
//!   bounded output capture.
//! - [`DockerSandbox`]: optional per-Case container isolation with read-only
//!   target mounts, configurable network isolation, and label-based cleanup.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holmes_kernel::TargetSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::{Result, RuntimeError};

const MAX_STREAM_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
const PIPE_DRAIN_AFTER_EXIT_SECS: u64 = 2;
const SAFE_DEFAULT_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
/// `tools/holmes_http.py`: request helper whose receipts let the runtime fold a custom
/// script's traffic into the endpoint ledger (as self-reported evidence).
pub const HOLMES_HTTP_PY: &str = include_str!("../embedded/tools/holmes_http.py");

const BUILTIN_HOLMES_AUTO_ENUM_PY: &str = r##"#!/usr/bin/env python3
"""Holmes v4 Built-in Concurrent Baseline & Endpoint Enumerator (Soft-404 & 404 deduplicating)."""
import argparse, concurrent.futures, json, os, ssl, urllib.error, urllib.request, uuid

DEFAULT_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/crossdomain.xml",
    "/swagger-ui.html", "/swagger-ui/index.html", "/v2/api-docs", "/v3/api-docs", "/openapi.json",
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings", "/graphql",
    "/api", "/api/health", "/api/version", "/api/config", "/config.json", "/env.json",
    "/sso/login", "/k/mobile3/free", "/server-status", "/metrics",
]

def build_opener(proxy_url, origin):
    import base64, urllib.parse
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    env_egress = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or ""
    is_loopback = any(h in origin for h in ("//127.0.0.1", "//localhost", "//[::1]"))
    eff_proxy = proxy_url or env_egress or ("" if is_loopback else os.environ.get("HOLMES_UPSTREAM_PROXY") or "")
    extra_proxy_auth = None
    if eff_proxy:
        parsed_px = urllib.parse.urlsplit(eff_proxy if "://" in eff_proxy else "http://" + eff_proxy)
        if parsed_px.username is not None or parsed_px.password is not None:
            u = urllib.parse.unquote(parsed_px.username or "")
            p = urllib.parse.unquote(parsed_px.password or "")
            b64 = base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii")
            extra_proxy_auth = f"Basic {b64}"
            host_hp = f"[{parsed_px.hostname}]:{parsed_px.port}" if (parsed_px.hostname and ":" in parsed_px.hostname) else f"{parsed_px.hostname}:{parsed_px.port or 8080}"
            clean_px = f"{parsed_px.scheme}://{host_hp}"
            handlers.append(urllib.request.ProxyHandler({"http": clean_px, "https": clean_px}))
        else:
            handlers.append(urllib.request.ProxyHandler({"http": eff_proxy, "https": eff_proxy}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    if extra_proxy_auth:
        opener.addheaders.append(("Proxy-Authorization", extra_proxy_auth))
    return opener

def fetch(opener, url, method="GET", headers=None, timeout=8):
    req = urllib.request.Request(url, method=method, headers=headers or {"User-Agent": "Holmes-Enum/4.0"})
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(65536)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            set_cookies = r.headers.get_all("Set-Cookie") or []
            return r.status, hdrs, set_cookies, body
    except urllib.error.HTTPError as e:
        body = e.read(65536) if e.fp else b""
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, hdrs, [], body
    except Exception as ex:
        return 0, {}, [], str(ex).encode("utf-8", "ignore")

def sig_of(status, hdrs, body):
    ct = hdrs.get("content-type", "").split(";")[0].strip().lower()
    bucket = len(body) // 64
    return f"{status}:{ct}:{bucket}"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("origin", help="Base origin e.g. https://target.example.com")
    ap.add_argument(
        "--proxy",
        default=os.environ.get("HTTPS_PROXY")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("HOLMES_UPSTREAM_PROXY", ""),
    )
    ap.add_argument("--extra", default="", help="Comma-separated extra paths to sweep")
    ap.add_argument("--paths-file", default="", help="Newline-separated paths file")
    ap.add_argument("--threads", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=8)
    args = ap.parse_args()

    origin = args.origin.rstrip("/")
    opener = build_opener(args.proxy.strip() or None, origin)
    rnd = uuid.uuid4().hex[:10]

    # 1. Root + Soft-404 canary calibration + Baseline security posture check
    root_st, root_hdrs, root_cookies, root_body = fetch(opener, origin + "/", timeout=args.timeout)
    c1_st, c1_hdrs, _, c1_body = fetch(opener, f"{origin}/__holmes_404_{rnd}", timeout=args.timeout)
    c2_st, c2_hdrs, _, c2_body = fetch(opener, f"{origin}/api/__holmes_404_{rnd}.json", timeout=args.timeout)
    noise_sigs = {sig_of(c1_st, c1_hdrs, c1_body), sig_of(c2_st, c2_hdrs, c2_body)}

    baseline_issues = []
    if root_st > 0:
        missing_hdrs = []
        if origin.startswith("https://") and "strict-transport-security" not in root_hdrs:
            missing_hdrs.append("Strict-Transport-Security")
        if "x-frame-options" not in root_hdrs and "content-security-policy" not in root_hdrs:
            missing_hdrs.append("X-Frame-Options/CSP(frame-ancestors)")
        if "x-content-type-options" not in root_hdrs:
            missing_hdrs.append("X-Content-Type-Options")
        if missing_hdrs:
            baseline_issues.append({"kind": "missing_security_headers", "severity": "low", "missing": missing_hdrs})
        for sc in root_cookies:
            sc_lc = sc.lower()
            if "httponly" not in sc_lc or (origin.startswith("https://") and "secure" not in sc_lc):
                baseline_issues.append({"kind": "insecure_cookie_flags", "severity": "low", "cookie": sc[:120]})

        evil_origin = "https://evil.holmes.invalid"
        _, cors_hdrs, _, _ = fetch(opener, origin + "/", headers={"User-Agent": "Holmes-Enum/4.0", "Origin": evil_origin}, timeout=args.timeout)
        acao = cors_hdrs.get("access-control-allow-origin", "")
        acac = cors_hdrs.get("access-control-allow-credentials", "").lower()
        if acao == evil_origin or (acao == "*" and acac == "true"):
            baseline_issues.append({
                "kind": "cors_origin_reflection",
                "severity": "high" if acac == "true" else "medium",
                "acao": acao,
                "acac": acac,
            })

    # 2. Concurrent deduplicated path sweep
    paths = list(DEFAULT_PATHS)
    if args.extra:
        paths.extend([p.strip() for p in args.extra.split(",") if p.strip()])
    if args.paths_file and os.path.exists(args.paths_file):
        paths.extend([l.strip() for l in open(args.paths_file, "r", encoding="utf-8", errors="ignore") if l.strip() and not l.startswith("#")])
    seen_paths = []
    for p in paths:
        np = p if p.startswith("/") else "/" + p
        if np not in seen_paths:
            seen_paths.append(np)

    anomalies = []
    seen_resp_sigs = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(24, args.threads))) as pool:
        futs = {pool.submit(fetch, opener, origin + p, "GET", None, args.timeout): p for p in seen_paths}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            st, hdrs, _, body = fut.result()
            if st in (0, 404):
                continue
            s = sig_of(st, hdrs, body)
            if s in noise_sigs:
                continue
            dedup_key = f"{s}:{hdrs.get('location','')[:60]}"
            if st in (401, 403) and dedup_key in seen_resp_sigs:
                continue
            seen_resp_sigs.add(dedup_key)
            anomalies.append({
                "path": p,
                "status": st,
                "content_type": hdrs.get("content-type", ""),
                "length": len(body),
                "location": hdrs.get("location"),
                "preview": body[:220].decode("utf-8", "replace"),
            })

    anomalies.sort(key=lambda x: (x["status"], x["path"]))
    print(json.dumps({
        "origin": origin,
        "root_status": root_st,
        "soft_404_signatures": sorted(noise_sigs),
        "probed_count": len(seen_paths),
        "baseline_issues": baseline_issues,
        "anomalous_endpoints": anomalies[:60],
    }, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
"##;

#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub command: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<Vec<u8>>,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub duration_ms: u64,
}

pub(crate) fn safe_join_relative(base: &Path, rel: &str) -> Result<PathBuf> {
    let candidate = Path::new(rel);
    if candidate.is_absolute() {
        return Err(RuntimeError::Denied(format!(
            "absolute path '{rel}' is not permitted inside workspace"
        )));
    }
    let mut out = base.to_path_buf();
    for comp in candidate.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RuntimeError::Denied(format!(
                    "path traversal '{rel}' escapes workspace boundary"
                )));
            }
        }
    }
    Ok(out)
}

/// Filesystem-enforced path jail: rejects `..` / absolute paths lexically AND walks every
/// existing component via `symlink_metadata` to forbid symlink escapes out of `base`
/// (allowing ONLY the intentional `workspace/workspace -> .` self-alias when
/// `allow_workspace_self_alias` is true), verifying the deepest existing ancestor
/// canonicalizes strictly within `canonicalize(base)`.
pub fn resolve_jailed_path(
    base: &Path,
    rel: &str,
    allow_workspace_self_alias: bool,
) -> Result<PathBuf> {
    let _ = safe_join_relative(base, rel)?;
    let canon_base = fs::canonicalize(base).map_err(|e| {
        RuntimeError::Denied(format!(
            "jail root '{}' cannot be canonicalized: {e}",
            base.display()
        ))
    })?;
    let mut cur = canon_base.clone();
    let mut normal_idx = 0usize;
    let mut missing_tail = false;

    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                if missing_tail {
                    cur.push(part);
                    normal_idx += 1;
                    continue;
                }
                let next = cur.join(part);
                match fs::symlink_metadata(&next) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            if allow_workspace_self_alias
                                && normal_idx == 0
                                && part == "workspace"
                                && fs::read_link(&next).ok().as_deref() == Some(Path::new("."))
                            {
                                // Stay at `canon_base` without advancing into a symlink.
                                normal_idx += 1;
                                continue;
                            }
                            return Err(RuntimeError::Denied(format!(
                                "symlink escape rejected at '{}' inside jailed path '{rel}'",
                                next.display()
                            )));
                        }
                        cur = next;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        missing_tail = true;
                        cur = next;
                    }
                    Err(e) => return Err(RuntimeError::Io(e)),
                }
                normal_idx += 1;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RuntimeError::Denied(format!(
                    "path traversal '{rel}' escapes workspace boundary"
                )));
            }
        }
    }

    let mut ancestor = cur.as_path();
    while !ancestor.exists() {
        let Some(parent) = ancestor.parent() else {
            break;
        };
        ancestor = parent;
    }
    let canon_anc = fs::canonicalize(ancestor)?;
    if !canon_anc.starts_with(&canon_base) {
        return Err(RuntimeError::Denied(format!(
            "resolved path '{}' escapes jail '{}'",
            canon_anc.display(),
            canon_base.display()
        )));
    }
    Ok(cur)
}

/// Resolve `rel` relative to `base` while ALSO verifying that `base` itself (and every
/// intermediate directory between `upper_bound` and `base`) is a real non-symlink directory
/// strictly inside `canonicalize(upper_bound)` (`#56`).
pub fn resolve_jailed_path_within(
    upper_bound: &Path,
    base: &Path,
    rel: &str,
    allow_workspace_self_alias: bool,
) -> Result<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(upper_bound)
        && meta.file_type().is_symlink()
    {
        return Err(RuntimeError::Denied(format!(
            "workspace root '{}' cannot be a symlink",
            upper_bound.display()
        )));
    }
    let canon_upper = fs::canonicalize(upper_bound).map_err(|e| {
        RuntimeError::Denied(format!(
            "workspace upper bound '{}' cannot be canonicalized: {e}",
            upper_bound.display()
        ))
    })?;
    if let Ok(rel_base) = base.strip_prefix(upper_bound) {
        let mut walk = canon_upper.clone();
        for comp in rel_base.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => {
                    walk.push(part);
                    match fs::symlink_metadata(&walk) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(RuntimeError::Denied(format!(
                                "symlink directory '{}' rejected inside workspace",
                                walk.display()
                            )));
                        }
                        Ok(_) => {}
                        Err(e) => return Err(RuntimeError::Io(e)),
                    }
                }
                _ => {
                    return Err(RuntimeError::Denied(format!(
                        "invalid sub-root '{}' under workspace",
                        base.display()
                    )));
                }
            }
        }
    }
    let canon_base = fs::canonicalize(base).map_err(|e| {
        RuntimeError::Denied(format!(
            "sub-jail '{}' cannot be canonicalized: {e}",
            base.display()
        ))
    })?;
    if !canon_base.starts_with(&canon_upper) {
        return Err(RuntimeError::Denied(format!(
            "sub-jail '{}' escapes workspace upper bound '{}'",
            canon_base.display(),
            canon_upper.display()
        )));
    }
    let resolved = resolve_jailed_path(base, rel, allow_workspace_self_alias)?;
    let mut anc = resolved.as_path();
    while !anc.exists() {
        let Some(p) = anc.parent() else {
            break;
        };
        anc = p;
    }
    let canon_anc = fs::canonicalize(anc)?;
    if !canon_anc.starts_with(&canon_upper) {
        return Err(RuntimeError::Denied(format!(
            "resolved path '{}' escapes workspace upper bound '{}'",
            canon_anc.display(),
            canon_upper.display()
        )));
    }
    Ok(resolved)
}

/// Create (if missing) and verify a real non-symlink directory `sub` strictly inside
/// `workspace_root`, setting mode `0o700` without ever following symlinks (`#56`).
pub fn ensure_real_dir_within_workspace(workspace_root: &Path, sub: &str) -> Result<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(workspace_root) {
        if meta.file_type().is_symlink() {
            return Err(RuntimeError::Denied(format!(
                "workspace root '{}' is a symlink",
                workspace_root.display()
            )));
        }
        if !meta.is_dir() {
            return Err(RuntimeError::Denied(format!(
                "workspace root '{}' is not a directory",
                workspace_root.display()
            )));
        }
    } else {
        fs::create_dir_all(workspace_root)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::symlink_metadata(workspace_root).is_ok_and(|m| !m.file_type().is_symlink()) {
            let _ = fs::set_permissions(workspace_root, fs::Permissions::from_mode(0o700));
        }
    }
    let canon_ws = fs::canonicalize(workspace_root)?;
    let mut cur = canon_ws.clone();
    for comp in Path::new(sub).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(RuntimeError::Denied(format!(
                                "refusing symlink directory '{}' inside workspace",
                                cur.display()
                            )));
                        }
                        if !meta.is_dir() {
                            return Err(RuntimeError::Denied(format!(
                                "expected directory at '{}' inside workspace",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&cur)?;
                    }
                    Err(e) => return Err(RuntimeError::Io(e)),
                }
                let post_meta = fs::symlink_metadata(&cur)?;
                if post_meta.file_type().is_symlink() || !post_meta.is_dir() {
                    return Err(RuntimeError::Denied(format!(
                        "directory verification failed at '{}'",
                        cur.display()
                    )));
                }
                let canon_cur = fs::canonicalize(&cur)?;
                if !canon_cur.starts_with(&canon_ws) {
                    return Err(RuntimeError::Denied(format!(
                        "directory '{}' escapes workspace '{}'",
                        canon_cur.display(),
                        canon_ws.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))?;
                }
            }
            _ => {
                return Err(RuntimeError::Denied(format!(
                    "invalid workspace subdirectory '{sub}'"
                )));
            }
        }
    }
    Ok(cur)
}

pub(crate) fn open_nofollow_read(path: &Path) -> Result<fs::File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(RuntimeError::Denied(format!(
            "refusing to read symlink '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(RuntimeError::Denied(format!(
            "refusing to read non-regular file '{}'",
            path.display()
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    let post_meta = f.metadata()?;
    if !post_meta.is_file() {
        return Err(RuntimeError::Denied(format!(
            "refusing non-regular file '{}' after open",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        unsafe {
            let flags = libc::fcntl(f.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(f.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
        }
    }
    Ok(f)
}

/// Race-free directory-fd pinned file writer (`#78.2`): walks intermediate directories from
/// `workspace_root` using `openat(..., O_DIRECTORY | O_NOFOLLOW)` + `fchmod(dir_fd, 0o700)` and
/// opens the final file via `openat(..., O_NOFOLLOW)` + `fchmod(file_fd, mode)`, eliminating
/// check-then-use symlink swap races between directory verification and file write/chmod.
pub fn write_jailed_file_at(
    workspace_root: &Path,
    rel_path: &str,
    content: &[u8],
    mode: u32,
    reject_hardlinks: bool,
) -> Result<PathBuf> {
    let trimmed = rel_path.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(RuntimeError::Denied("empty relative workspace path".into()));
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        if !workspace_root.exists() {
            fs::create_dir_all(workspace_root)?;
        }
        let ws_c = CString::new(workspace_root.as_os_str().as_bytes())
            .map_err(|_| RuntimeError::Denied("workspace path contains NUL".into()))?;
        let root_raw = unsafe {
            libc::open(
                ws_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                return Err(RuntimeError::Denied(format!(
                    "workspace root '{}' is a symlink or not a directory",
                    workspace_root.display()
                )));
            }
            return Err(RuntimeError::Io(err));
        }
        let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
        unsafe {
            let _ = libc::fchmod(cur_fd.as_raw_fd(), 0o700 as libc::mode_t);
        }

        let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(p) => parts.push(p),
                _ => {
                    return Err(RuntimeError::Denied(format!(
                        "invalid jailed relative path '{rel_path}'"
                    )));
                }
            }
        }
        let Some((leaf, dirs)) = parts.split_last() else {
            return Err(RuntimeError::Denied("empty jailed leaf name".into()));
        };

        let mut resolved = fs::canonicalize(workspace_root)?;
        for d in dirs {
            let d_c = CString::new(d.as_bytes())
                .map_err(|_| RuntimeError::Denied("directory name contains NUL".into()))?;
            let mk =
                unsafe { libc::mkdirat(cur_fd.as_raw_fd(), d_c.as_ptr(), 0o700 as libc::mode_t) };
            if mk < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(RuntimeError::Io(err));
                }
            }
            let next_raw = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    d_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                let err = std::io::Error::last_os_error();
                return Err(RuntimeError::Denied(format!(
                    "refusing symlink or non-directory '{}' inside workspace: {err}",
                    Path::new(d).display()
                )));
            }
            let next_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
            unsafe {
                if libc::fchmod(next_fd.as_raw_fd(), 0o700 as libc::mode_t) < 0 {
                    return Err(RuntimeError::Io(std::io::Error::last_os_error()));
                }
            }
            cur_fd = next_fd;
            resolved.push(d);
        }

        let leaf_c = CString::new(leaf.as_bytes())
            .map_err(|_| RuntimeError::Denied("file name contains NUL".into()))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                cur_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                return Err(RuntimeError::Denied(format!(
                    "refusing to overwrite symlink '{rel_path}'"
                )));
            }
            if ftype != libc::S_IFREG {
                return Err(RuntimeError::Denied(format!(
                    "refusing to overwrite non-regular entry '{rel_path}'"
                )));
            }
            if reject_hardlinks && st.st_nlink > 1 {
                return Err(RuntimeError::Denied(format!(
                    "refusing to overwrite hardlinked file '{rel_path}' (nlink={})",
                    st.st_nlink
                )));
            }
        }

        let open_flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut file_raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                open_flags,
                mode as libc::c_uint,
            )
        };
        if file_raw < 0 && !reject_hardlinks {
            let first_err = std::io::Error::last_os_error();
            if first_err.kind() == std::io::ErrorKind::PermissionDenied {
                // Recover from read-only/container-owned seed file inside our owned directory (`#78.4`).
                unsafe {
                    let _ = libc::unlinkat(cur_fd.as_raw_fd(), leaf_c.as_ptr(), 0);
                }
                file_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        leaf_c.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        mode as libc::c_uint,
                    )
                };
            }
        }
        if file_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(RuntimeError::Denied(format!(
                    "refusing to overwrite symlink '{rel_path}'"
                )));
            }
            return Err(RuntimeError::Io(err));
        }
        let mut file = unsafe { fs::File::from_raw_fd(file_raw) };
        unsafe {
            let _ = libc::fchmod(file.as_raw_fd(), mode as libc::mode_t);
        }
        std::io::Write::write_all(&mut file, content)?;
        resolved.push(leaf);
        Ok(resolved)
    }
    #[cfg(not(unix))]
    {
        let _ = (mode, reject_hardlinks);
        let dest = resolve_jailed_path_within(workspace_root, workspace_root, trimmed, false)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        write_nofollow_file(&dest, content)?;
        Ok(dest)
    }
}

pub(crate) fn write_nofollow_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(RuntimeError::Denied(format!(
            "refusing to overwrite symlink '{}'",
            path.display()
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    std::io::Write::write_all(&mut f, content)?;
    Ok(())
}

/// Rewrite explicit host `/tmp` and `/private/tmp` workspace-escape paths in sandbox command
/// strings and arguments into `<workspace>/tmp`, while strictly exempting internal Holmes runtime
/// paths (`/tmp/holmes-*`, `/private/tmp/holmes-*`) and paths already rooted inside `workspace_dir`.
pub fn rewrite_tmp_paths_for_workspace(raw: &str, workspace_dir: &Path) -> String {
    if !raw.contains("/tmp") {
        return raw.to_string();
    }
    let ws_tmp = workspace_dir.join("tmp");
    let ws_tmp_str = ws_tmp.to_string_lossy();
    let ws_norm = workspace_dir
        .to_string_lossy()
        .trim_end_matches('/')
        .to_string();
    let ws_canon = fs::canonicalize(workspace_dir)
        .ok()
        .map(|p| p.to_string_lossy().trim_end_matches('/').to_string());

    let is_token_delim = |c: char| -> bool {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | ';' | '|' | '&' | ')' | ']' | '}' | ',' | ':' | '>' | '<'
            )
    };

    let mut out = String::with_capacity(raw.len() + 32);
    let mut i = 0usize;
    while i < raw.len() {
        let rem = &raw[i..];
        let prefix_len = if rem.starts_with("/private/tmp") {
            Some(12usize)
        } else if rem.starts_with("/tmp") {
            Some(4usize)
        } else {
            None
        };

        if let Some(plen) = prefix_len {
            let before = &raw[..i];
            let prev_ok = if i == 0 || before.ends_with("file://") {
                true
            } else if let Some(prev_ch) = before.chars().next_back() {
                matches!(
                    prev_ch,
                    ' ' | '\t'
                        | '\n'
                        | '\r'
                        | '\''
                        | '"'
                        | '`'
                        | '='
                        | ';'
                        | ','
                        | '('
                        | '['
                        | '{'
                        | '<'
                        | '>'
                        | '|'
                        | '&'
                        | '!'
                ) || (prev_ch == ':'
                    && !before.ends_with("http:")
                    && !before.ends_with("https:")
                    && !before.ends_with("ws:")
                    && !before.ends_with("wss:"))
            } else {
                false
            };

            let after = i + plen;
            let next_ok = if after == raw.len() {
                true
            } else {
                raw[after..]
                    .chars()
                    .next()
                    .is_some_and(|nc| nc == '/' || is_token_delim(nc))
            };

            if prev_ok && next_ok {
                let mut tok_end = after;
                while tok_end < raw.len() {
                    let Some(ch) = raw[tok_end..].chars().next() else {
                        break;
                    };
                    if is_token_delim(ch) {
                        break;
                    }
                    tok_end += ch.len_utf8();
                }
                let full_token = &raw[i..tok_end];
                let rest_token = &raw[after..tok_end];
                let is_internal_holmes =
                    rest_token.starts_with("/holmes-") || rest_token.starts_with("/holmes_");
                let already_in_ws = (!ws_norm.is_empty()
                    && (full_token == ws_norm
                        || full_token
                            .strip_prefix(&ws_norm)
                            .is_some_and(|s| s.starts_with('/'))))
                    || ws_canon.as_ref().is_some_and(|wc| {
                        !wc.is_empty()
                            && (full_token == wc
                                || full_token
                                    .strip_prefix(wc)
                                    .is_some_and(|s| s.starts_with('/')))
                    });

                if is_internal_holmes || already_in_ws {
                    out.push_str(full_token);
                } else {
                    out.push_str(&ws_tmp_str);
                    out.push_str(rest_token);
                }
                i = tok_end;
                continue;
            }
        }

        let Some(ch) = rem.chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Clone, Debug)]
pub struct LocalWorkspaceSandbox {
    workspace_dir: PathBuf,
    force_upstream_tls_insecure: bool,
}

impl LocalWorkspaceSandbox {
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            force_upstream_tls_insecure: false,
        }
    }

    pub fn with_upstream_tls_insecure(mut self, insecure: bool) -> Self {
        self.force_upstream_tls_insecure = insecure;
        self
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    pub fn prepare(&self) -> Result<()> {
        for sub in ["", "scratch", "tools", "targets", "tmp", "intents"] {
            ensure_real_dir_within_workspace(&self.workspace_dir, sub)?;
        }
        let builtin_enum = resolve_jailed_path_within(
            &self.workspace_dir,
            &self.workspace_dir,
            "tools/holmes_auto_enum.py",
            false,
        )?;
        let needs_enum_seed = open_nofollow_read(&builtin_enum)
            .and_then(|mut f| {
                let mut existing = Vec::new();
                std::io::Read::read_to_end(&mut f, &mut existing)?;
                Ok(existing != BUILTIN_HOLMES_AUTO_ENUM_PY.as_bytes())
            })
            .unwrap_or(true);
        if needs_enum_seed {
            write_jailed_file_at(
                &self.workspace_dir,
                "tools/holmes_auto_enum.py",
                BUILTIN_HOLMES_AUTO_ENUM_PY.as_bytes(),
                0o700,
                false,
            )?;
        }
        let builtin_http = resolve_jailed_path_within(
            &self.workspace_dir,
            &self.workspace_dir,
            "tools/holmes_http.py",
            false,
        )?;
        let needs_http_seed = open_nofollow_read(&builtin_http)
            .and_then(|mut f| {
                let mut existing = Vec::new();
                std::io::Read::read_to_end(&mut f, &mut existing)?;
                Ok(existing != HOLMES_HTTP_PY.as_bytes())
            })
            .unwrap_or(true);
        if needs_http_seed {
            write_jailed_file_at(
                &self.workspace_dir,
                "tools/holmes_http.py",
                HOLMES_HTTP_PY.as_bytes(),
                0o700,
                false,
            )?;
        }
        crate::browser_bundle::seed_workspace_browser_tools(&self.workspace_dir)?;
        // Self-linking `workspace/workspace -> .` guard: prevents LLM shell/python scripts that
        // mistakenly run `cd workspace` or write `workspace/foo.html` (when cwd is ALREADY `workspace/`)
        // from creating a split-brain nested `workspace/workspace/` directory!
        #[cfg(unix)]
        {
            let nested_alias = self.workspace_dir.join("workspace");
            if fs::symlink_metadata(&nested_alias).is_err() {
                let _ = std::os::unix::fs::symlink(".", &nested_alias);
            }
        }
        Ok(())
    }

    pub async fn run(
        &self,
        spec: &CommandSpec,
        proxy_url: Option<&str>,
        upstream_proxy: Option<&str>,
    ) -> Result<CommandOutput> {
        self.prepare()?;
        let cwd = match spec.cwd.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(rel) => {
                let resolved = resolve_jailed_path(&self.workspace_dir, rel, true)?;
                fs::create_dir_all(&resolved)?;
                resolved
            }
            None => self.workspace_dir.clone(),
        };

        let effective_up = upstream_proxy
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("HOLMES_UPSTREAM_PROXY")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let ca_bundle = std::env::var("HOLMES_UPSTREAM_CA_BUNDLE")
            .ok()
            .or_else(|| std::env::var("SSL_CERT_FILE").ok())
            .or_else(|| std::env::var("REQUESTS_CA_BUNDLE").ok())
            .or_else(|| std::env::var("CURL_CA_BUNDLE").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                effective_up.as_ref()?;
                let ws_ca = self.workspace_dir.join("mitm-ca.pem");
                if fs::symlink_metadata(&ws_ca)
                    .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink() && m.len() <= 262_144)
                    && fs::read_to_string(&ws_ca)
                        .is_ok_and(|pem| pem.contains("-----BEGIN CERTIFICATE-----"))
                {
                    Some(ws_ca.to_string_lossy().into_owned())
                } else {
                    None
                }
            });
        let upstream_tls_insecure = self.force_upstream_tls_insecure
            || std::env::var("HOLMES_UPSTREAM_TLS_INSECURE")
                .ok()
                .is_some_and(|v| {
                    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                });

        // Prefer explicit MITM CA bundle injection over disabling TLS verification; only keep
        // `.curlrc` `insecure` while `HOLMES_UPSTREAM_TLS_INSECURE=1` is active, cleaning up
        // our managed `.curlrc` immediately once unset or superseded by a CA bundle.
        let curlrc = self.workspace_dir.join(".curlrc");
        if effective_up.is_some() && ca_bundle.is_none() && upstream_tls_insecure {
            if fs::symlink_metadata(&curlrc).is_err() {
                let _ = write_jailed_file_at(
                    &self.workspace_dir,
                    ".curlrc",
                    b"# holmes-managed-insecure\ninsecure\n",
                    0o600,
                    false,
                );
            }
        } else if let Ok(mut f) = open_nofollow_read(&curlrc) {
            let mut existing_rc = String::new();
            if std::io::Read::read_to_string(&mut f, &mut existing_rc).is_ok()
                && (existing_rc.starts_with("# holmes-managed-insecure")
                    || existing_rc.trim() == "insecure")
            {
                let _ = fs::remove_file(&curlrc);
            }
        }

        let browser_env = crate::browser_bundle::resolve_sandbox_browser_env(&self.workspace_dir);
        let base_path = std::env::var("PATH").unwrap_or_else(|_| SAFE_DEFAULT_PATH.to_string());
        let effective_path = match &browser_env.python_bin_dir {
            Some(py_dir) => format!("{}:{base_path}", py_dir.display()),
            None => base_path,
        };

        let ws_tmp_dir = self.workspace_dir.join("tmp");
        fs::create_dir_all(&ws_tmp_dir)?;
        let rewritten_command = rewrite_tmp_paths_for_workspace(&spec.command, &self.workspace_dir);
        let rewritten_args: Vec<String> = spec
            .args
            .iter()
            .map(|a| rewrite_tmp_paths_for_workspace(a, &self.workspace_dir))
            .collect();

        let mut cmd = Command::new(&rewritten_command);
        cmd.args(&rewritten_args)
            .current_dir(&cwd)
            .env_clear()
            .env("PATH", effective_path)
            .env("HOME", &self.workspace_dir)
            .env("TMPDIR", &ws_tmp_dir)
            .env("TMP", &ws_tmp_dir)
            .env("TEMP", &ws_tmp_dir)
            .env("HOLMES_WORKSPACE", &self.workspace_dir)
            // `import holmes_http` works from any script directory.
            .env("PYTHONPATH", self.workspace_dir.join("tools"))
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("LANG", "C.UTF-8")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if spec.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        if let Some(ref bin) = browser_env.browser_bin {
            cmd.env("HOLMES_BUNDLED_BROWSER_BIN", bin)
                .env("HOLMES_CHROME_BIN", bin);
        }
        if let Some(ref pw_path) = browser_env.playwright_browsers_path {
            cmd.env("PLAYWRIGHT_BROWSERS_PATH", pw_path);
        }

        let active_proxy = proxy_url.or(effective_up.as_deref());
        if let Some(proxy) = active_proxy {
            // When the Case `EgressProxy` is active (`proxy_url.is_some()`), keep `NO_PROXY`
            // empty so loopback HTTP targets inside `shell_exec` are also gated and recorded.
            let no_proxy_val = if proxy_url.is_some() {
                ""
            } else {
                "127.0.0.1,localhost,::1"
            };
            cmd.env("HTTP_PROXY", proxy)
                .env("HTTPS_PROXY", proxy)
                .env("ALL_PROXY", proxy)
                .env("http_proxy", proxy)
                .env("https_proxy", proxy)
                .env("all_proxy", proxy)
                .env("NODE_USE_ENV_PROXY", "1")
                .env("NO_PROXY", no_proxy_val)
                .env("no_proxy", no_proxy_val);
        } else {
            cmd.env("NO_PROXY", "127.0.0.1,localhost,::1")
                .env("no_proxy", "127.0.0.1,localhost,::1");
        }
        if let Some(ref up) = effective_up {
            cmd.env("HOLMES_UPSTREAM_PROXY", up);
            if ca_bundle.is_none() && upstream_tls_insecure {
                cmd.env("NODE_TLS_REJECT_UNAUTHORIZED", "0")
                    .env("PYTHONHTTPSVERIFY", "0")
                    .env("GIT_SSL_NO_VERIFY", "true");
            }
        }
        if let Some(ref ca) = ca_bundle {
            cmd.env("SSL_CERT_FILE", ca)
                .env("REQUESTS_CA_BUNDLE", ca)
                .env("CURL_CA_BUNDLE", ca)
                .env("NODE_EXTRA_CA_CERTS", ca)
                .env("GIT_SSL_CAINFO", ca);
        }
        for pass_key in [
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "FOFA_EMAIL",
            "FOFA_KEY",
            "SHODAN_API_KEY",
            "QUAKE_API_KEY",
            "HUNTER_API_KEY",
            "VT_API_KEY",
            "GITHUB_TOKEN",
            "CENSYS_API_ID",
            "CENSYS_API_SECRET",
        ] {
            if let Ok(val) = std::env::var(pass_key)
                && !val.is_empty()
            {
                cmd.env(pass_key, val);
            }
        }
        for (k, v) in &spec.env {
            if matches!(
                k.to_ascii_uppercase().as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY" | "TMPDIR" | "TMP" | "TEMP"
            ) {
                continue;
            }
            let safe_v = if k.starts_with("HOLMES_") || k == "PLAYWRIGHT_BROWSERS_PATH" {
                v.clone()
            } else {
                rewrite_tmp_paths_for_workspace(v, &self.workspace_dir)
            };
            cmd.env(k, safe_v);
        }

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }

        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|e| {
            RuntimeError::Sandbox(format!("failed to spawn '{}': {e}", spec.command))
        })?;
        let child_pid = child.id();

        let stdin_task = if let Some(input) = spec.stdin.clone()
            && let Some(mut stdin) = child.stdin.take()
        {
            Some(tokio::spawn(async move {
                let _ = stdin.write_all(&input).await;
                let _ = stdin.shutdown().await;
            }))
        } else {
            None
        };

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let out_task = {
            let shared = Arc::clone(&stdout_buf);
            tokio::spawn(async move {
                if let Some(mut pipe) = stdout_pipe {
                    let mut chunk = [0u8; 4096];
                    loop {
                        match pipe.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
                                let rem = MAX_STREAM_CAPTURE_BYTES.saturating_sub(g.len());
                                if rem > 0 {
                                    g.extend_from_slice(&chunk[..n.min(rem)]);
                                }
                                // Keep draining excess bytes until EOF so the child process
                                // is never killed by SIGPIPE (exit 141) on large output.
                            }
                        }
                    }
                }
            })
        };
        let err_task = {
            let shared = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                if let Some(mut pipe) = stderr_pipe {
                    let mut chunk = [0u8; 4096];
                    loop {
                        match pipe.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
                                let rem = MAX_STREAM_CAPTURE_BYTES.saturating_sub(g.len());
                                if rem > 0 {
                                    g.extend_from_slice(&chunk[..n.min(rem)]);
                                }
                                // Keep draining excess bytes until EOF to avoid SIGPIPE.
                            }
                        }
                    }
                }
            })
        };

        let timeout = Duration::from_secs(spec.timeout_secs.clamp(1, 600));
        let (exit_code, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => {
                if let Some(st) = stdin_task {
                    st.abort();
                }
                (status.code(), false)
            }
            Ok(Err(err)) => {
                if let Some(st) = stdin_task {
                    st.abort();
                }
                out_task.abort();
                err_task.abort();
                return Err(RuntimeError::Sandbox(format!(
                    "waiting on child process failed: {err}"
                )));
            }
            Err(_) => {
                if let Some(st) = stdin_task {
                    st.abort();
                }
                #[cfg(unix)]
                if let Some(pid) = child_pid {
                    unsafe {
                        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                    }
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                (None, true)
            }
        };

        // Drain pipes briefly after process exit; if a backgrounded child kept stdio FDs open,
        // abort the readers cleanly so `shell_exec` never deadlocks while preserving captured bytes.
        let drain_limit = Duration::from_secs(PIPE_DRAIN_AFTER_EXIT_SECS);
        let out_abort = out_task.abort_handle();
        if tokio::time::timeout(drain_limit, out_task).await.is_err() {
            out_abort.abort();
        }
        let err_abort = err_task.abort_handle();
        if tokio::time::timeout(drain_limit, err_task).await.is_err() {
            err_abort.abort();
        }

        let stdout = stdout_buf
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let stderr = stderr_buf
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        Ok(CommandOutput {
            exit_code,
            stdout,
            stderr,
            timed_out,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }
}

#[derive(Clone, Debug)]
pub struct DockerSandbox {
    docker_bin: String,
    image: String,
    network_enabled: bool,
    case_id: String,
    workspace_dir: PathBuf,
    force_upstream_tls_insecure: bool,
}

impl DockerSandbox {
    pub fn new(
        case_id: impl Into<String>,
        workspace_dir: impl Into<PathBuf>,
        image: impl Into<String>,
        network_enabled: bool,
    ) -> Self {
        let docker_bin =
            std::env::var("HOLMES_DOCKER_BIN").unwrap_or_else(|_| "docker".to_string());
        Self {
            docker_bin,
            image: image.into(),
            network_enabled,
            case_id: case_id.into(),
            workspace_dir: workspace_dir.into(),
            force_upstream_tls_insecure: false,
        }
    }

    pub fn with_upstream_tls_insecure(mut self, insecure: bool) -> Self {
        self.force_upstream_tls_insecure = insecure;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        &self,
        exec_id: &str,
        spec: &CommandSpec,
        targets: &[TargetSpec],
        proxy_port: Option<u16>,
        proxy_auth_token: Option<&str>,
        upstream_proxy: Option<&str>,
    ) -> Result<CommandOutput> {
        LocalWorkspaceSandbox::new(&self.workspace_dir).prepare()?;
        let container_name = format!(
            "holmes-{}-{}",
            sanitize_docker_token(&self.case_id),
            sanitize_docker_token(exec_id)
        );
        let workdir = match spec.cwd.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(rel) => {
                let _ = resolve_jailed_path(&self.workspace_dir, rel, true)?;
                format!("/workspace/{rel}")
            }
            None => "/workspace".to_string(),
        };

        let mut args: Vec<String> = vec!["run".into(), "--rm".into(), "--init".into()];
        if spec.stdin.is_some() {
            args.push("-i".into());
        }
        args.extend([
            "--name".into(),
            container_name.clone(),
            "--label".into(),
            "holmes.managed=1".into(),
            "--label".into(),
            format!("holmes.pid={}", std::process::id()),
            "--label".into(),
            format!("holmes.case={}", self.case_id),
            "--label".into(),
            format!("holmes.exec={exec_id}"),
            "--workdir".into(),
            workdir,
            "-v".into(),
            format!("{}:/workspace", self.workspace_dir.display()),
        ]);

        for target in targets {
            match target {
                TargetSpec::RepoPath { id, path, .. } | TargetSpec::BinaryFile { id, path, .. } => {
                    if Path::new(path).exists() {
                        args.push("-v".into());
                        args.push(format!("{path}:/targets/{id}:ro"));
                    }
                }
                _ => {}
            }
        }

        let effective_up = upstream_proxy
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("HOLMES_UPSTREAM_PROXY")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let upstream_tls_insecure = self.force_upstream_tls_insecure
            || std::env::var("HOLMES_UPSTREAM_TLS_INSECURE")
                .ok()
                .is_some_and(|v| {
                    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                });
        let host_ca = std::env::var("HOLMES_UPSTREAM_CA_BUNDLE")
            .ok()
            .or_else(|| std::env::var("SSL_CERT_FILE").ok())
            .or_else(|| std::env::var("REQUESTS_CA_BUNDLE").ok())
            .or_else(|| std::env::var("CURL_CA_BUNDLE").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && Path::new(s).is_file())
            .or_else(|| {
                effective_up.as_ref()?;
                let ws_ca = self.workspace_dir.join("mitm-ca.pem");
                if fs::symlink_metadata(&ws_ca)
                    .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink() && m.len() <= 262_144)
                    && fs::read_to_string(&ws_ca)
                        .is_ok_and(|pem| pem.contains("-----BEGIN CERTIFICATE-----"))
                {
                    Some(ws_ca.to_string_lossy().into_owned())
                } else {
                    None
                }
            });
        let container_ca = if let Some(ref ca_src) = host_ca {
            let staged = self.workspace_dir.join(".holmes-ca-bundle.pem");
            if Path::new(ca_src) != staged
                && let Ok(ca_bytes) = fs::read(ca_src)
            {
                let _ = write_jailed_file_at(
                    &self.workspace_dir,
                    ".holmes-ca-bundle.pem",
                    &ca_bytes,
                    0o600,
                    false,
                );
            }
            fs::symlink_metadata(&staged)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                .then(|| "/workspace/.holmes-ca-bundle.pem".to_string())
        } else {
            None
        };
        let curlrc = self.workspace_dir.join(".curlrc");
        if effective_up.is_some() && container_ca.is_none() && upstream_tls_insecure {
            if fs::symlink_metadata(&curlrc).is_err() {
                let _ = write_jailed_file_at(
                    &self.workspace_dir,
                    ".curlrc",
                    b"# holmes-managed-insecure\ninsecure\n",
                    0o600,
                    false,
                );
            }
        } else if let Ok(mut f) = open_nofollow_read(&curlrc) {
            let mut existing_rc = String::new();
            if std::io::Read::read_to_string(&mut f, &mut existing_rc).is_ok()
                && (existing_rc.starts_with("# holmes-managed-insecure")
                    || existing_rc.trim() == "insecure")
            {
                let _ = fs::remove_file(&curlrc);
            }
        }

        for kv in [
            "HOME=/workspace",
            "HOLMES_WORKSPACE=/workspace",
            "TMPDIR=/workspace/tmp",
            "LANG=C.UTF-8",
            "PYTHONPATH=/workspace/tools",
            "PYTHONDONTWRITEBYTECODE=1",
        ] {
            args.push("-e".into());
            args.push(kv.into());
        }

        if !self.network_enabled {
            args.push("--network=none".into());
        } else if let Some(port) = proxy_port {
            args.push("--add-host=host.docker.internal:host-gateway".into());
            let proxy = match proxy_auth_token.filter(|t| !t.is_empty()) {
                Some(tok) => format!("http://holmes:{tok}@host.docker.internal:{port}"),
                None => format!("http://host.docker.internal:{port}"),
            };
            for kv in [
                format!("HTTP_PROXY={proxy}"),
                format!("HTTPS_PROXY={proxy}"),
                format!("ALL_PROXY={proxy}"),
                format!("http_proxy={proxy}"),
                format!("https_proxy={proxy}"),
                format!("all_proxy={proxy}"),
                "NODE_USE_ENV_PROXY=1".into(),
                "NO_PROXY=".into(),
                "no_proxy=".into(),
            ] {
                args.push("-e".into());
                args.push(kv);
            }
        }
        if let Some(ref up) = effective_up {
            args.push("-e".into());
            args.push(format!("HOLMES_UPSTREAM_PROXY={up}"));
            if container_ca.is_none() && upstream_tls_insecure {
                for kv in [
                    "NODE_TLS_REJECT_UNAUTHORIZED=0",
                    "PYTHONHTTPSVERIFY=0",
                    "GIT_SSL_NO_VERIFY=true",
                ] {
                    args.push("-e".into());
                    args.push(kv.into());
                }
            }
        }
        if let Some(ref ca) = container_ca {
            for k in [
                "SSL_CERT_FILE",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
                "NODE_EXTRA_CA_CERTS",
                "GIT_SSL_CAINFO",
            ] {
                args.push("-e".into());
                args.push(format!("{k}={ca}"));
            }
        }

        for (k, v) in &spec.env {
            if matches!(
                k.to_ascii_uppercase().as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
            ) {
                continue;
            }
            args.push("-e".into());
            args.push(format!("{k}={v}"));
        }

        args.push(self.image.clone());
        args.push(spec.command.clone());
        args.extend(spec.args.iter().cloned());

        let mut cmd = Command::new(&self.docker_bin);
        cmd.args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if spec.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });

        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|e| {
            RuntimeError::Sandbox(format!("failed to invoke '{}': {e}", self.docker_bin))
        })?;

        let stdin_task = if let Some(input) = spec.stdin.clone()
            && let Some(mut stdin) = child.stdin.take()
        {
            Some(tokio::spawn(async move {
                let _ = stdin.write_all(&input).await;
                let _ = stdin.shutdown().await;
            }))
        } else {
            None
        };

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let out_task = {
            let shared = Arc::clone(&stdout_buf);
            tokio::spawn(async move {
                if let Some(mut pipe) = stdout_pipe {
                    let mut chunk = [0u8; 4096];
                    loop {
                        match pipe.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
                                let rem = MAX_STREAM_CAPTURE_BYTES.saturating_sub(g.len());
                                if rem > 0 {
                                    g.extend_from_slice(&chunk[..n.min(rem)]);
                                }
                            }
                        }
                    }
                }
            })
        };
        let err_task = {
            let shared = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                if let Some(mut pipe) = stderr_pipe {
                    let mut chunk = [0u8; 4096];
                    loop {
                        match pipe.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
                                let rem = MAX_STREAM_CAPTURE_BYTES.saturating_sub(g.len());
                                if rem > 0 {
                                    g.extend_from_slice(&chunk[..n.min(rem)]);
                                }
                            }
                        }
                    }
                }
            })
        };

        let timeout = Duration::from_secs(spec.timeout_secs.clamp(1, 600));
        let (exit_code, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => {
                if let Some(st) = stdin_task {
                    st.abort();
                }
                (status.code(), false)
            }
            Ok(Err(err)) => {
                if let Some(st) = stdin_task {
                    st.abort();
                }
                out_task.abort();
                err_task.abort();
                return Err(RuntimeError::Sandbox(format!(
                    "waiting on docker container failed: {err}"
                )));
            }
            Err(_) => {
                if let Some(st) = stdin_task {
                    st.abort();
                }
                let _ = Command::new(&self.docker_bin)
                    .args(["rm", "-f", &container_name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
                let _ = child.kill().await;
                let _ = child.wait().await;
                (None, true)
            }
        };

        let drain_limit = Duration::from_secs(PIPE_DRAIN_AFTER_EXIT_SECS);
        let out_abort = out_task.abort_handle();
        if tokio::time::timeout(drain_limit, out_task).await.is_err() {
            out_abort.abort();
        }
        let err_abort = err_task.abort_handle();
        if tokio::time::timeout(drain_limit, err_task).await.is_err() {
            err_abort.abort();
        }

        let stdout = stdout_buf
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let stderr = stderr_buf
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        Ok(CommandOutput {
            exit_code,
            stdout,
            stderr,
            timed_out,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    pub async fn cleanup_case_containers(case_id: &str) -> Result<usize> {
        let docker_bin =
            std::env::var("HOLMES_DOCKER_BIN").unwrap_or_else(|_| "docker".to_string());
        let list = Command::new(&docker_bin)
            .args([
                "ps",
                "-aq",
                "--filter",
                &format!("label=holmes.case={case_id}"),
            ])
            .output()
            .await?;
        let ids: Vec<String> = String::from_utf8_lossy(&list.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if ids.is_empty() {
            return Ok(0);
        }
        let mut rm_args = vec!["rm".to_string(), "-f".to_string()];
        rm_args.extend(ids.iter().cloned());
        let _ = Command::new(&docker_bin).args(&rm_args).status().await;
        Ok(ids.len())
    }

    /// Best-effort startup sweep removing leftover managed Docker sandbox containers whose owning
    /// `holmes` PID is no longer alive (`#53.16`, `#70.4`, `#78.3`), without ever terminating
    /// containers belonging to another live `holmes` instance on the same machine.
    pub async fn cleanup_all_orphan_containers() -> usize {
        let docker_bin =
            std::env::var("HOLMES_DOCKER_BIN").unwrap_or_else(|_| "docker".to_string());
        let Ok(Ok(list)) = tokio::time::timeout(
            Duration::from_secs(4),
            Command::new(&docker_bin)
                .args([
                    "ps",
                    "-a",
                    "--filter",
                    "label=holmes.managed=1",
                    "--format",
                    "{{.ID}}\t{{.Label \"holmes.pid\"}}",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output(),
        )
        .await
        else {
            return 0;
        };
        let self_pid = std::process::id();
        let ids: Vec<String> = String::from_utf8_lossy(&list.stdout)
            .lines()
            .filter_map(|line| {
                let mut parts = line.split('\t');
                let cid = parts.next()?.trim();
                if cid.is_empty() {
                    return None;
                }
                let pid_str = parts.next().unwrap_or("").trim();
                let is_orphan = match pid_str.parse::<u32>() {
                    Err(_) => true,
                    Ok(owner_pid) if owner_pid == self_pid => true,
                    Ok(owner_pid) => {
                        #[cfg(unix)]
                        {
                            let rc = unsafe { libc::kill(owner_pid as libc::pid_t, 0) };
                            rc < 0
                                && std::io::Error::last_os_error().raw_os_error()
                                    == Some(libc::ESRCH)
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = owner_pid;
                            false
                        }
                    }
                };
                is_orphan.then(|| cid.to_string())
            })
            .collect();
        if ids.is_empty() {
            return 0;
        }
        let mut rm_args = vec!["rm".to_string(), "-f".to_string()];
        rm_args.extend(ids.iter().cloned());
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            Command::new(&docker_bin)
                .args(&rm_args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await;
        ids.len()
    }
}

fn sanitize_docker_token(s: &str) -> String {
    let clean: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(24)
        .collect();
    if clean.is_empty() {
        "x".to_string()
    } else {
        clean
    }
}
