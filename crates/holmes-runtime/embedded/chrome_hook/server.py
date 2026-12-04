#!/usr/bin/env python3
"""
chrome-hook-mcp — Multi-slot Chromium browser MCP for Grok CLI.

Supports parallel browsers (slot a / b / …) so dual-account testing does NOT
require logging out (server-side token revoke risk avoided).

Full-capture (default): HTTP(S) + WebSocket, jsonl, bodies, HAR.

Persistent dual-account sessions (PROJECT-SCOPED — required to avoid cross-site cookie pollution):
  - profiles/<project>/<slot>/     Chromium user-data
  - auth/<project>/<slot>.json     storage_state auto save/restore
  - auto_restore on launch, auto_save on close
  - project defaults: arg > CHROME_HOOK_PROJECT env > registry active_project > "default"

  [mcp_servers.chrome-hook]
  command = "python3"
  args = ["~/.grok/tools/chrome-hook-mcp/server.py"]  # or absolute path
  enabled = true
  startup_timeout_sec = 45
"""
from __future__ import annotations

import base64
import concurrent.futures
import functools
import hashlib
import json
import os
import platform
import plistlib
import queue
import re
import shutil
import subprocess
import threading
import time
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from mcp.server.fastmcp import FastMCP

# Prefer patchright: a drop-in Playwright with CDP-layer patches (Runtime.enable /
# console leak, command flags) that reduce bot-detection false positives which
# plain JS stealth cannot. Falls back to stock playwright if unavailable.
DRIVER = "patchright"
try:
    from patchright.sync_api import sync_playwright, Browser, BrowserContext, Page
except ImportError:
    DRIVER = "playwright"
    try:
        from playwright.sync_api import sync_playwright, Browser, BrowserContext, Page
    except ImportError as e:
        raise SystemExit(
            "playwright or patchright required: pip install patchright"
        ) from e

mcp = FastMCP("chrome-hook")

# Bump on every behavioral change: agent checks this via browser_status to
# detect a stale runtime (~/.grok/tools/chrome-hook-mcp) vs this repo tree.
SERVER_VERSION = "0.4.3-jev1"


# ---------------------------------------------------------------------------
# Playwright runs on one dedicated thread (Sync API + FastMCP asyncio)
# ---------------------------------------------------------------------------


class _PlaywrightThread:
    def __init__(self) -> None:
        self._q: queue.Queue = queue.Queue()
        self._t = threading.Thread(target=self._loop, name="chrome-hook-pw", daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            fn, args, kwargs, fut = item
            try:
                fut.set_result(fn(*args, **kwargs))
            except BaseException as exc:  # noqa: BLE001
                fut.set_exception(exc)

    def submit(self, fn, *args, **kwargs):
        if threading.current_thread() is self._t:
            return fn(*args, **kwargs)
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._q.put((fn, args, kwargs, fut))
        return fut.result(timeout=300)


_PW = _PlaywrightThread()


def pw_thread(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return _PW.submit(fn, *args, **kwargs)

    return wrapper


IS_WINDOWS = os.name == "nt"
IS_MACOS = platform.system() == "Darwin"


def _browser_candidates(kind: str = "chrome") -> list[str]:
    bundled = (os.environ.get("HOLMES_BUNDLED_BROWSER_BIN") or "").strip()
    """Ordered candidate executable paths for a browser kind, per-OS. Covers
    macOS / Windows / Linux install locations plus PATH lookups. Brave is
    Chromium-based so CDP/Playwright work identically."""
    kind = (kind or "chrome").lower().strip()
    system = platform.system()  # 'Darwin' | 'Windows' | 'Linux'
    out: list[str] = [bundled] if (bundled and kind == "chrome") else []

    if system == "Darwin":
        if kind == "brave":
            out += [
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/Applications/Brave Browser Beta.app/Contents/MacOS/Brave Browser Beta",
            ]
        else:
            out += [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
            ]
    elif system == "Windows":
        bases = [
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        if kind == "brave":
            rel = ("BraveSoftware", "Brave-Browser", "Application", "brave.exe")
        else:
            rel = ("Google", "Chrome", "Application", "chrome.exe")
        for base in bases:
            if base:
                out.append(os.path.join(base, *rel))
    else:  # Linux / other unix
        if kind == "brave":
            out += [
                "/usr/bin/brave-browser",
                "/usr/bin/brave",
                "/opt/brave.com/brave/brave-browser",
                "/snap/bin/brave",
            ]
        else:
            out += [
                "/usr/bin/google-chrome",
                "/usr/bin/google-chrome-stable",
                "/usr/bin/chromium",
                "/usr/bin/chromium-browser",
                "/snap/bin/chromium",
            ]

    # PATH lookups (names differ per OS; shutil.which resolves .exe on Windows)
    if kind == "brave":
        names = ["brave-browser", "brave", "brave.exe"]
    else:
        names = [
            "google-chrome",
            "google-chrome-stable",
            "chrome",
            "chromium",
            "chromium-browser",
            "chrome.exe",
        ]
    for n in names:
        found = shutil.which(n)
        if found:
            out.append(found)
    return out


def _find_browser(kind: str = "chrome") -> Optional[str]:
    """Auto-locate the real browser binary for a kind ('chrome' | 'brave'),
    cross-platform. Returns the first existing candidate, or None."""
    for p in _browser_candidates(kind):
        try:
            if p and Path(p).exists():
                return p
        except Exception:
            continue
    return None


def _detect_chrome_major() -> str:
    """Best-effort installed Chrome/Chromium major version so the UA matches the
    real TLS/engine fingerprint (Cloudflare compares UA-claimed version against
    JA3/HTTP2; a stale UA is an instant bot flag). Cross-platform: reads the
    version-numbered dir next to the Windows binary, else runs `--version`
    (macOS/Linux). Falls back to a current version on any failure."""
    fallback = "150"
    binp = _find_browser("chrome") or _find_browser("brave")

    # Windows layout: ...\Application\<version>\ sits beside the .exe
    if binp:
        try:
            appdir = Path(binp).parent
            vers = [
                d.name
                for d in appdir.iterdir()
                if d.is_dir() and re.match(r"^\d+\.\d+\.\d+", d.name)
            ]
            if vers:
                vers.sort(key=lambda s: [int(x) for x in re.findall(r"\d+", s)[:4]])
                return vers[-1].split(".")[0]
        except Exception:
            pass

    for exe in ([binp] if binp else []) + ["google-chrome", "chromium"]:
        if not exe:
            continue
        try:
            out = subprocess.run(
                [exe, "--version"], capture_output=True, text=True, timeout=5
            ).stdout
            m = re.search(r"(\d+)\.\d+\.\d+", out)
            if m:
                return m.group(1)
        except Exception:
            continue
    return fallback


def _chrome_binary() -> Optional[str]:
    """Absolute path to the real Google Chrome/Chromium binary, or None."""
    return _find_browser("chrome")


def _browser_binary(kind: str = "chrome") -> Optional[str]:
    """Absolute path to the real browser binary for Plan A ('chrome' | 'brave')."""
    return _find_browser(kind)


# ---------------------------------------------------------------------------
# macOS app-bundle isolation — keep automation OUT of the user's Chrome app
# ---------------------------------------------------------------------------
# macOS identifies a running application by its .app bundle, NOT by its
# user-data-dir. Launching automation from /Applications/Google Chrome.app
# (channel="chrome" or browser_open_real) makes the automation browser and the
# user's everyday Chrome THE SAME app to LaunchServices: one Dock icon, one
# Cmd-Tab entry, windows interleave, quitting "Chrome" kills both, and while
# an automation instance is registered, clicking the daily-Chrome Dock icon
# activates the automation instance (empty profile) instead of the user's
# browser. Cloning the bundle under a PRIVATE bundle id gives automation its
# own app identity ("Chrome Hook" / "Brave Hook"); APFS clonefile keeps the
# copy instantaneous and bit-identical, so the browser fingerprint does not
# change. Falls back to the original binary (with a loud warning) on failure.
_HOLMES_DATA_ROOT = Path(os.environ.get("HOLMES_CHROME_HOOK_ROOT") or (Path.home() / ".grok" / "tools" / "chrome-hook-mcp"))
APPS_ROOT = _HOLMES_DATA_ROOT / "apps"
_APP_BUNDLE_RE = re.compile(r"^(?P<app>.+\.app)/Contents/MacOS/[^/]+$")
_APP_CLONE_CACHE: dict[str, Optional[str]] = {}
_APP_CLONE_FAIL: dict[str, str] = {}


def _app_bundle_of(binp: str) -> Optional[Path]:
    m = _APP_BUNDLE_RE.match(binp or "")
    if not m:
        return None
    p = Path(m.group("app"))
    return p if p.is_dir() else None


def _app_stamp(bundle: Path, exe: str) -> str:
    """Version stamp so a Chrome update triggers a re-clone."""
    try:
        out = subprocess.run(
            [str(bundle / "Contents" / "MacOS" / exe), "--version"],
            capture_output=True,
            text=True,
            timeout=15,
        ).stdout
        m = re.search(r"\d+(?:\.\d+)*", out)
        if m:
            return m.group(0)
    except Exception:
        pass
    try:
        return str(int((bundle / "Contents" / "Info.plist").stat().st_mtime))
    except Exception:
        return "0"


def _prune_old_clones(kind: str, keep: Path) -> None:
    """Drop superseded clones of this kind, but never one still in use."""
    try:
        for d in APPS_ROOT.glob(f"{kind}-*"):
            if d.resolve() == keep.resolve():
                continue
            try:
                busy = subprocess.run(
                    ["pgrep", "-f", str(d)], capture_output=True, timeout=10
                ).returncode == 0
            except Exception:
                busy = True
            if not busy:
                shutil.rmtree(d, ignore_errors=True)
    except Exception:
        pass


_APP_CLONE_LOCK = threading.Lock()
_REAL_BROWSER_PIDS: dict[str, tuple[int, int, str]] = {}


def _ensure_isolated_app(kind: str = "chrome") -> Optional[str]:
    """Return the executable path of an isolated clone of the real browser
    .app (macOS only), creating/refreshing it on first use or after a browser
    update. Returns None (and caches the failure reason) when isolation is
    unavailable — callers then fall back to the original binary and must say
    so in their result."""
    if platform.system() != "Darwin":
        return None
    with _APP_CLONE_LOCK:
        if kind in _APP_CLONE_CACHE:
            return _APP_CLONE_CACHE[kind]
        exe_path: Optional[str] = None
        try:
            src_bin = _browser_binary(kind)
            if not src_bin:
                raise RuntimeError(f"{kind} binary not found")
            bundle = _app_bundle_of(src_bin)
            if not bundle:
                raise RuntimeError("binary is not inside a .app bundle")
            info = plistlib.loads((bundle / "Contents" / "Info.plist").read_bytes())
            exe_name = str(info.get("CFBundleExecutable") or Path(src_bin).name)
            stamp = _app_stamp(bundle, exe_name)
            dest_root = APPS_ROOT / f"{kind}-{stamp}"
            dest = dest_root / bundle.name
            exe_rel = dest / "Contents" / "MacOS" / exe_name
            marker = dest_root / f".ok-{stamp}"
            if marker.exists() and exe_rel.exists():
                _prune_old_clones(kind, dest_root)
                _APP_CLONE_CACHE[kind] = str(exe_rel)
                return str(exe_rel)
            shutil.rmtree(dest_root, ignore_errors=True)
            dest_root.mkdir(parents=True, exist_ok=True)
            r = subprocess.run(
                ["cp", "-cR", str(bundle), str(dest)], capture_output=True, text=True, timeout=600
            )
            if r.returncode != 0:
                r = subprocess.run(
                    ["cp", "-R", str(bundle), str(dest)], capture_output=True, text=True, timeout=3600
                )
            if r.returncode != 0 or not (dest / "Contents" / "Info.plist").exists():
                raise RuntimeError(f"clone copy failed: {r.stderr.strip()[:200]}")
            label = "Chrome Hook" if kind == "chrome" else f"{kind.capitalize()} Hook"
            info["CFBundleIdentifier"] = f"local.chromehook.{kind}.{re.sub(r'[^0-9]', '', stamp)}"
            info["CFBundleName"] = label
            info["CFBundleDisplayName"] = label
            info["CFBundleGetInfoString"] = f"{label} — chrome-hook-mcp automation"
            info["CFBundleDocumentTypes"] = []
            info["CFBundleURLTypes"] = []
            (dest / "Contents" / "Info.plist").write_bytes(plistlib.dumps(info))
            subprocess.run(
                ["xattr", "-cr", str(dest)],
                capture_output=True,
                timeout=600,
            )
            r = subprocess.run(
                ["codesign", "--force", "--sign", "-", str(dest)],
                capture_output=True,
                text=True,
                timeout=300,
            )
            if r.returncode != 0:
                shutil.rmtree(dest_root, ignore_errors=True)
                raise RuntimeError(f"codesign failed: {r.stderr.strip()[:200]}")
            marker.write_text(stamp, encoding="utf-8")
            _prune_old_clones(kind, dest_root)
            exe_path = str(exe_rel)
        except Exception as e:
            _APP_CLONE_FAIL[kind] = str(e)
            exe_path = None
        _APP_CLONE_CACHE[kind] = exe_path
        return exe_path


def _isolated_app_note(kind: str = "chrome") -> dict[str, Any]:
    """Result-JSON fields describing the isolation state for this kind."""
    if platform.system() != "Darwin":
        return {"app_isolated": False, "app_isolation": "not-applicable-non-macos"}
    if _APP_CLONE_CACHE.get(kind):
        return {"app_isolated": True, "app_isolation": "cloned-bundle"}
    reason = _APP_CLONE_FAIL.get(kind) or "not-initialized"
    return {
        "app_isolated": False,
        "app_isolation": "fallback-original-bundle",
        "app_isolation_warning": (
            f"macOS app isolation unavailable ({reason}); automation shares the "
            "Chrome app identity with your everyday browser (same Dock icon / "
            "Cmd-Tab). Treat any open 'Google Chrome' as automation-owned."
        ),
    }


def _cdp_alive(port: int, host: str = "127.0.0.1", timeout: float = 2.0) -> bool:
    """True when a CDP endpoint answers on host:port."""
    try:
        with urllib.request.urlopen(
            f"http://{host}:{int(port)}/json/version", timeout=timeout
        ) as r:
            return r.status == 200
    except Exception:
        return False


def _profile_in_use(prof: str) -> bool:
    """True when any running process still holds this user-data-dir (macOS/Linux
    pgrep; Windows tasklist findstr). Used to refuse fresh=True wipes under a
    live browser."""
    p = (prof or "").strip()
    if not p:
        return False
    try:
        if IS_WINDOWS:
            r = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq chrome.exe", "/FO", "CSV"],
                capture_output=True, text=True, timeout=15,
            )
            # window titles carry the profile path only sometimes; fall back to
            # wmic-style cmdline scan is heavy — treat any chrome.exe as maybe.
            return "chrome.exe" in (r.stdout or "").lower()
        r = subprocess.run(["pgrep", "-f", p], capture_output=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def _ua_platform() -> str:
    """OS-appropriate UA platform token so the fallback UA matches the host."""
    system = platform.system()
    if system == "Windows":
        return "Windows NT 10.0; Win64; x64"
    if system == "Linux":
        return "X11; Linux x86_64"
    return "Macintosh; Intel Mac OS X 10_15_7"


CHROME_MAJOR = _detect_chrome_major()
UA = (
    f"Mozilla/5.0 ({_ua_platform()}) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    f"Chrome/{CHROME_MAJOR}.0.0.0 Safari/537.36"
)

# Optional outbound proxy for launched browsers (launch + open_real).
# No default — direct connection unless you opt in via:
#   - env CHROME_HOOK_PROXY=http://127.0.0.1:8080  (e.g. Burp)
#   - per-call proxy= on browser_launch / browser_open_real
# Pass proxy="none" (or CHROME_HOOK_PROXY=none) to force direct even if env is set.
DEFAULT_PROXY = (os.environ.get("CHROME_HOOK_PROXY") or "").strip()


def _resolve_proxy(proxy: str = "") -> Optional[str]:
    """Normalize proxy URL. Empty arg → env DEFAULT_PROXY (may also be empty = direct).
    'none'/'off'/'false' → no proxy."""
    raw = (proxy if proxy is not None else "").strip()
    if not raw:
        raw = DEFAULT_PROXY
    low = raw.lower()
    if low in ("", "none", "off", "false", "0", "direct", "no", "disabled"):
        return None
    if "://" not in raw:
        raw = f"http://{raw}"
    return raw


def _proxy_playwright_kw(proxy: str = "") -> dict[str, Any]:
    """Playwright launch/context proxy kw (or empty dict)."""
    server = _resolve_proxy(proxy)
    if not server:
        return {}
    return {"proxy": {"server": server}}

# Injected into every context before any page script runs. Removes the most
# common automation tells Cloudflare's challenge JS reads. Dependency-free
# equivalent of the essential bits of playwright-stealth / patchright.
STEALTH_JS = r"""
(() => {
  try {
    if (!window.__holmesOrigSetTimeout && typeof window.setTimeout === 'function') {
      Object.defineProperty(window, '__holmesOrigSetTimeout', {
        value: window.setTimeout.bind(window),
        configurable: false,
        enumerable: false,
        writable: false,
      });
    }
  } catch (e) {}
  try {
    // navigator.webdriver -> undefined (top signal)
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
  } catch (e) {}
  try {
    // window.chrome present in real Chrome, absent under plain automation
    if (!window.chrome) window.chrome = {};
    if (!window.chrome.runtime) window.chrome.runtime = {};
  } catch (e) {}
  try {
    // Headless Chromium reports 0 plugins / mimeTypes
    Object.defineProperty(navigator, 'plugins', {
      get: () => [1, 2, 3, 4, 5],
    });
    Object.defineProperty(navigator, 'mimeTypes', {
      get: () => [1, 2, 3, 4],
    });
  } catch (e) {}
  try {
    Object.defineProperty(navigator, 'languages', {
      get: () => ['en-US', 'en'],
    });
  } catch (e) {}
  try {
    // Notification permission mismatch is a known headless tell
    const orig = navigator.permissions && navigator.permissions.query;
    if (orig) {
      navigator.permissions.query = (p) =>
        p && p.name === 'notifications'
          ? Promise.resolve({ state: Notification.permission })
          : orig(p);
    }
  } catch (e) {}
})();
"""
API_FILTER = re.compile(
    r"restapi|graphql|api/|auth|sso|login|token|order|pay|account|user|cookie|oauth|session",
    re.I,
)
ALL_FILTER = re.compile(r".*")
OUT_ROOT = _HOLMES_DATA_ROOT / "sessions"
REAL_CHROME_ROOT = _HOLMES_DATA_ROOT / "real-chrome"
PROFILE_ROOT = _HOLMES_DATA_ROOT / "profiles"
AUTH_ROOT = _HOLMES_DATA_ROOT / "auth"
APPS_ROOT.mkdir(parents=True, exist_ok=True)
OUT_ROOT.mkdir(parents=True, exist_ok=True)
PROFILE_ROOT.mkdir(parents=True, exist_ok=True)
AUTH_ROOT.mkdir(parents=True, exist_ok=True)
TEXT_CT = ("json", "text", "javascript", "xml", "html", "x-www-form-urlencoded", "graphql")


def _check_allowed_workspace(target_path: Path) -> Optional[str]:
    allowed_ws = (os.environ.get("HOLMES_ALLOWED_WORKSPACE") or "").strip()
    if not allowed_ws:
        return None
    try:
        resolved = target_path.expanduser().resolve()
        ws_root = Path(allowed_ws).expanduser().resolve()
        data_root = _HOLMES_DATA_ROOT.resolve()
        if resolved.is_relative_to(ws_root) or resolved.is_relative_to(data_root):
            return None
        return f"path '{target_path}' escapes HOLMES_ALLOWED_WORKSPACE ('{ws_root}')"
    except Exception as e:
        return f"workspace path validation failed: {e}"

# Window offsets so dual browsers don't fully stack
_SLOT_OFFSETS = {
    "a": (40, 40),
    "b": (520, 80),
    "c": (280, 160),
    "d": (80, 240),
}


@dataclass
class Session:
    slot: str = "a"
    project: str = "default"
    label: str = ""
    playwright: Any = None  # shared ref; owned by Registry
    browser: Optional[Browser] = None
    context: Optional[BrowserContext] = None
    page: Optional[Page] = None
    pages: list = field(default_factory=list)
    network: list[dict] = field(default_factory=list)
    har_entries: list[dict] = field(default_factory=list)
    pending_req: dict = field(default_factory=dict)
    network_filter: re.Pattern = field(default_factory=lambda: ALL_FILTER)
    capture_mode: str = "all"
    save_bodies: bool = True
    max_body_bytes: int = 512_000
    max_memory_events: int = 5000
    max_ws_payload: int = 64_000
    headless: bool = True
    user_data_dir: Optional[str] = None
    attached: bool = False  # connected over CDP to a real browser; never close it
    started_at: str = ""
    session_id: str = ""
    session_dir: Optional[Path] = None
    jsonl_path: Optional[Path] = None
    bodies_dir: Optional[Path] = None
    auto_save: bool = True
    auto_restore: bool = True
    auth_state_path: Optional[Path] = None
    last_persist_at: str = ""
    last_restore_from: str = ""
    _lock: Any = field(default_factory=threading.Lock)
    _hooked_pages: set = field(default_factory=set)
    # jev action-index state: last browser_snapshot_actions observation and
    # the post-input wait hint consumed by the next observe
    _jev_obs: Optional[dict] = None
    _jev_after_input: Optional[dict] = None


class Registry:
    """Project-scoped browser slots (project/slot) + shared Playwright driver."""

    def __init__(self) -> None:
        self.sessions: dict[str, Session] = {}
        # active key is always "project::slot"
        env_proj = (os.environ.get("CHROME_HOOK_PROJECT") or "default").strip()
        self.active_project: str = self.normalize_project(env_proj)
        self.active_slot: str = "a"
        self.playwright: Any = None
        self._lock = threading.Lock()

    @property
    def active(self) -> str:
        return self.session_key(self.active_project, self.active_slot)

    @active.setter
    def active(self, value: str) -> None:
        """Accept 'a', 'b', or 'project::slot'."""
        v = (value or "").strip()
        if "::" in v:
            proj, slot = v.split("::", 1)
            self.active_project = self.normalize_project(proj)
            self.active_slot = self.normalize_slot(slot, fallback="a")
        else:
            self.active_slot = self.normalize_slot(v, fallback="a")

    def normalize_project(self, project: Optional[str] = None) -> str:
        p = (project or "").strip().lower()
        if not p:
            p = (os.environ.get("CHROME_HOOK_PROJECT") or self.active_project or "default").strip().lower()
        p = re.sub(r"[^a-z0-9_-]", "", p) or "default"
        return p[:64]

    def normalize_slot(self, slot: Optional[str] = None, fallback: Optional[str] = None) -> str:
        s = (slot or "").strip().lower()
        if not s:
            s = fallback if fallback is not None else (self.active_slot or "a")
        s = re.sub(r"[^a-z0-9_-]", "", s) or "a"
        return s[:32]

    def session_key(self, project: Optional[str] = None, slot: Optional[str] = None) -> str:
        return f"{self.normalize_project(project)}::{self.normalize_slot(slot)}"

    def get(
        self,
        slot: Optional[str] = None,
        create: bool = True,
        project: Optional[str] = None,
    ) -> Session:
        proj = self.normalize_project(project if project is not None else self.active_project)
        name = self.normalize_slot(slot)
        key = self.session_key(proj, name)
        if key not in self.sessions:
            if not create:
                raise KeyError(key)
            self.sessions[key] = Session(slot=name, project=proj, label=name)
        return self.sessions[key]

    def ensure_playwright(self):
        if self.playwright is None:
            self.playwright = sync_playwright().start()
        return self.playwright

    def stop_playwright_if_idle(self) -> None:
        live = any(s.page is not None or s.context is not None for s in self.sessions.values())
        if live:
            return
        if self.playwright is not None:
            try:
                self.playwright.stop()
            except Exception:
                pass
            self.playwright = None


REG = Registry()


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _utc_har() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _slot_meta(sess: Session) -> dict:
    return {
        "project": sess.project or REG.active_project,
        "slot": sess.slot,
        "label": sess.label or sess.slot,
        "session_key": REG.session_key(sess.project, sess.slot),
    }


def _default_auth_path(slot: str, project: Optional[str] = None) -> Path:
    proj = REG.normalize_project(project if project is not None else REG.active_project)
    name = REG.normalize_slot(slot)
    d = AUTH_ROOT / proj
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{name}.json"


def _profile_dir(slot: str, project: Optional[str] = None) -> Path:
    proj = REG.normalize_project(project if project is not None else REG.active_project)
    name = REG.normalize_slot(slot)
    d = PROFILE_ROOT / proj / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def _profile_auth_path(slot: str, project: Optional[str] = None) -> Path:
    return _profile_dir(slot, project) / "storage_state.json"


def _auth_candidates(slot: str, explicit: str = "", project: Optional[str] = None) -> list[Path]:
    """Ordered restore candidates for this project only (no cross-project leakage)."""
    proj = REG.normalize_project(project if project is not None else REG.active_project)
    name = REG.normalize_slot(slot)
    paths: list[Path] = []
    if explicit and explicit.strip():
        paths.append(Path(explicit.strip()).expanduser())
    paths.append(_default_auth_path(name, proj))
    paths.append(_profile_auth_path(name, proj))
    # de-dupe preserving order
    seen = set()
    out = []
    for p in paths:
        try:
            key = str(p.resolve()) if p.exists() else str(p)
        except Exception:
            key = str(p)
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def _pick_restore_path(slot: str, explicit: str = "", project: Optional[str] = None) -> Optional[Path]:
    if explicit and explicit.strip():
        exp_path = Path(explicit.strip()).expanduser()
        if exp_path.exists() and exp_path.stat().st_size > 10:
            return exp_path
    existing = [
        p
        for p in _auth_candidates(slot, "", project=project)
        if p.exists() and p.stat().st_size > 10
    ]
    if not existing:
        return None
    existing.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return existing[0]


def _sanitize_cookies(cookies: list) -> list[dict]:
    out = []
    for c in cookies or []:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        cc = {
            "name": c["name"],
            "value": c.get("value", ""),
            "domain": c.get("domain") or "",
            "path": c.get("path") or "/",
        }
        if c.get("expires") is not None:
            try:
                exp = float(c["expires"])
                if exp > 0:
                    cc["expires"] = exp
            except Exception:
                pass
        if "httpOnly" in c:
            cc["httpOnly"] = bool(c["httpOnly"])
        if "secure" in c:
            cc["secure"] = bool(c["secure"])
        ss = c.get("sameSite")
        if ss in ("Strict", "Lax", "None"):
            cc["sameSite"] = ss
        if cc["domain"] or c.get("url"):
            if not cc["domain"] and c.get("url"):
                cc["url"] = c["url"]
            out.append(cc)
    return out


def _persist_session(sess: Session, path: str = "") -> dict:
    """Save Playwright storage_state (cookies + localStorage) for a project/slot."""
    if sess.context is None or sess.page is None:
        return {"ok": False, "error": "not launched", "slot": sess.slot, "project": sess.project}
    targets: list[Path] = []
    if path and path.strip():
        targets.append(Path(path.strip()).expanduser())
    primary = _default_auth_path(sess.slot, sess.project)
    targets.append(primary)
    targets.append(_profile_auth_path(sess.slot, sess.project))
    if sess.session_dir:
        targets.append(sess.session_dir / "storage_state.json")
    # de-dupe
    seen = set()
    uniq: list[Path] = []
    for t in targets:
        k = str(t)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(t)
    written = []
    err = None
    try:
        # write primary via playwright then copy
        primary.parent.mkdir(parents=True, exist_ok=True)
        sess.context.storage_state(path=str(primary))
        written.append(str(primary))
        raw = primary.read_bytes()
        for t in uniq:
            if t.resolve() == primary.resolve():
                continue
            try:
                t.parent.mkdir(parents=True, exist_ok=True)
                t.write_bytes(raw)
                written.append(str(t))
            except Exception as e:
                err = str(e)
        sess.auth_state_path = primary
        sess.last_persist_at = _utc()
        _append_jsonl(
            sess,
            {
                "ts": _utc(),
                "dir": "meta",
                "event": "persist",
                "paths": written,
            },
        )
        return {
            "ok": True,
            "project": sess.project,
            "slot": sess.slot,
            "paths": written,
            "primary": str(primary),
            "persisted_at": sess.last_persist_at,
            "error": err,
        }
    except Exception as e:
        return {"ok": False, "project": sess.project, "slot": sess.slot, "error": str(e)}


def _apply_storage_state(sess: Session, state: dict, apply_local_storage: bool = True) -> dict:
    """Inject cookies (+ optional localStorage) into a live context."""
    if sess.context is None or sess.page is None:
        return {"ok": False, "error": "not launched"}
    cookies = _sanitize_cookies(state.get("cookies") or [])
    applied_cookies = 0
    if cookies:
        try:
            sess.context.add_cookies(cookies)
            applied_cookies = len(cookies)
        except Exception as e:
            return {"ok": False, "error": f"add_cookies: {e}", "cookies": 0}

    ls_origins = 0
    ls_keys = 0
    if apply_local_storage:
        for origin in state.get("origins") or []:
            origin_url = (origin or {}).get("origin") or ""
            items = (origin or {}).get("localStorage") or []
            if not origin_url or not items:
                continue
            try:
                sess.page.goto(origin_url, wait_until="domcontentloaded", timeout=25000)
                for it in items:
                    name = (it or {}).get("name")
                    value = (it or {}).get("value")
                    if name is None:
                        continue
                    sess.page.evaluate(
                        """([k, v]) => { try { localStorage.setItem(k, v); } catch (e) {} }""",
                        [name, value if value is not None else ""],
                    )
                    ls_keys += 1
                ls_origins += 1
            except Exception:
                continue
    return {
        "ok": True,
        "cookies": applied_cookies,
        "localStorage_origins": ls_origins,
        "localStorage_keys": ls_keys,
    }


def _restore_session(
    sess: Session, explicit: str = "", apply_local_storage: bool = True
) -> dict:
    path = _pick_restore_path(sess.slot, explicit, project=sess.project)
    if path is None:
        return {
            "ok": False,
            "restored": False,
            "reason": "no_storage_state_found",
            "project": sess.project,
            "slot": sess.slot,
            "looked_in": [str(p) for p in _auth_candidates(sess.slot, explicit, project=sess.project)],
        }
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        return {
            "ok": False,
            "restored": False,
            "error": f"read {path}: {e}",
            "project": sess.project,
            "slot": sess.slot,
        }
    result = _apply_storage_state(sess, state, apply_local_storage=apply_local_storage)
    result["restored"] = bool(result.get("ok"))
    result["from"] = str(path)
    result["project"] = sess.project
    result["slot"] = sess.slot
    if result.get("ok"):
        sess.last_restore_from = str(path)
        sess.auth_state_path = path
        _append_jsonl(
            sess,
            {
                "ts": _utc(),
                "dir": "meta",
                "event": "restore",
                "project": sess.project,
                "from": str(path),
                "cookies": result.get("cookies"),
            },
        )
    return result


def _ensure_page(sess: Session) -> Page:
    if sess.page is None:
        raise RuntimeError(
            f"Browser project='{sess.project}' slot='{sess.slot}' not launched. "
            f"Call browser_launch(project='{sess.project}', slot='{sess.slot}') first."
        )
    return sess.page


def _should_capture(sess: Session, url: str) -> bool:
    if sess.capture_mode == "all":
        return True
    return bool(sess.network_filter.search(url or ""))


def _append_jsonl(sess: Session, event: dict) -> None:
    if not sess.jsonl_path:
        return
    try:
        ev = dict(event)
        ev.setdefault("slot", sess.slot)
        with sess._lock:
            with open(sess.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass


def _push_memory(sess: Session, event: dict) -> None:
    with sess._lock:
        sess.network.append(event)
        if len(sess.network) > sess.max_memory_events:
            sess.network = sess.network[-sess.max_memory_events // 2 :]


def _safe_headers(headers: dict | None) -> list[dict]:
    out = []
    for k, v in (headers or {}).items():
        out.append({"name": k, "value": str(v)[:4000]})
    return out


def _read_body_preview(
    sess: Session, resp, save_prefix: str = ""
) -> tuple[str, str, Optional[str]]:
    preview = ""
    note = ""
    body_path = None
    try:
        headers = resp.headers or {}
        ct = headers.get("content-type", "")
        cl_raw = headers.get("content-length") or headers.get("Content-Length") or ""
        try:
            declared_len = int(str(cl_raw).strip()) if str(cl_raw).strip() else 0
        except Exception:
            declared_len = 0
        hard_skip_cap = max(sess.max_body_bytes * 4, 4_194_304)
        if declared_len > hard_skip_cap:
            return (
                f"[oversized response {declared_len} bytes skipped; {ct or 'unknown'}]",
                f"skipped_oversized_{declared_len}",
                None,
            )
        ct_low = ct.lower()
        if any(s in ct_low for s in ("text/event-stream", "video/", "audio/", "application/x-mpegurl")):
            return (
                f"[streaming response skipped; {ct or 'stream'}]",
                "skipped_streaming",
                None,
            )
        if declared_len == 0 and not sess.save_bodies and any(
            s in ct_low for s in ("application/octet-stream", "application/zip", "application/wasm")
        ):
            return (
                f"[chunked binary response skipped; {ct}]",
                "skipped_chunked_binary",
                None,
            )
        raw = resp.body()
        n = len(raw)
        if n > hard_skip_cap:
            raw = b""
            return (
                f"[oversized chunked response {n} bytes skipped; {ct or 'unknown'}]",
                f"skipped_oversized_{n}",
                None,
            )
        if n > sess.max_body_bytes:
            raw = raw[: sess.max_body_bytes]
            note = f"truncated_to_{sess.max_body_bytes}_of_{n}"
        is_text = any(x in ct.lower() for x in TEXT_CT) or n < 4
        if is_text:
            try:
                text = raw.decode("utf-8", "replace")
            except Exception:
                text = raw.decode("latin-1", "replace")
            preview = text[:2000] if not sess.save_bodies else text[:500]
            if sess.save_bodies and sess.bodies_dir and n > 0:
                body_path = str(sess.bodies_dir / f"{save_prefix}.txt")
                Path(body_path).write_bytes(
                    raw if isinstance(raw, (bytes, bytearray)) else text.encode()
                )
                if sess.capture_mode == "all" or len(text) <= 8000:
                    preview = text[:8000]
        else:
            note = note or f"binary:{ct or 'unknown'}:{n}b"
            if sess.save_bodies and sess.bodies_dir and n > 0:
                body_path = str(sess.bodies_dir / f"{save_prefix}.bin")
                Path(body_path).write_bytes(raw)
            preview = f"[binary {n} bytes; {ct}]"
    except Exception as e:
        note = f"body_error:{e}"
    return preview, note, body_path


def _apply_stealth(sess: Session) -> None:
    """Inject anti-detection init script into the context. Must run before any
    page navigation so it patches the environment the challenge JS inspects.

    Skipped under patchright: it neutralizes these tells at the CDP layer more
    robustly, and a redundant init script would itself become a detectable tell."""
    if DRIVER == "patchright":
        return
    try:
        if sess.context is not None:
            sess.context.add_init_script(STEALTH_JS)
    except Exception:
        pass


def _attach_hooks(sess: Session, page: Page) -> None:
    pid = id(page)
    if pid in sess._hooked_pages:
        return
    sess._hooked_pages.add(pid)

    def on_request(req):
        try:
            if not _should_capture(sess, req.url):
                return
            rid = str(uuid.uuid4())
            post = ""
            try:
                post = req.post_data or ""
            except Exception:
                post = ""
            if post and len(post) > sess.max_body_bytes:
                post = post[: sess.max_body_bytes] + f"...[trunc]"
            post_file = None
            if sess.save_bodies and post and sess.bodies_dir:
                post_file = str(sess.bodies_dir / f"req_{rid[:8]}.txt")
                Path(post_file).write_text(post, encoding="utf-8", errors="replace")

            event = {
                "id": rid,
                "t": time.time(),
                "ts": _utc(),
                "dir": "req",
                "method": req.method,
                "url": req.url,
                "resource": req.resource_type,
                "headers": dict(req.headers),
                "postData": post[:8000]
                if not sess.save_bodies
                else (post[:2000] if post_file else post[:8000]),
                "postDataFile": post_file,
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            try:
                sess.pending_req[id(req)] = {
                    "id": rid,
                    "started": time.time(),
                    "method": req.method,
                    "url": req.url,
                    "headers": dict(req.headers),
                    "postData": post,
                    "resource": req.resource_type,
                }
            except Exception:
                pass
            _push_memory(sess, event)
            _append_jsonl(sess, event)
        except Exception:
            pass

    def on_response(resp):
        try:
            if not _should_capture(sess, resp.url):
                return
            rid = str(uuid.uuid4())
            req_meta = sess.pending_req.pop(id(resp.request), None) if resp.request else None
            req_id = (req_meta or {}).get("id")
            started = (req_meta or {}).get("started") or time.time()
            elapsed_ms = int((time.time() - started) * 1000)

            preview, note, body_file = _read_body_preview(
                sess, resp, save_prefix=f"resp_{rid[:8]}"
            )
            try:
                req_headers = dict(resp.request.headers) if resp.request else {}
            except Exception:
                req_headers = (req_meta or {}).get("headers") or {}
            try:
                post_data = (req_meta or {}).get("postData") or ""
                if not post_data and resp.request:
                    post_data = resp.request.post_data or ""
            except Exception:
                post_data = (req_meta or {}).get("postData") or ""

            event = {
                "id": rid,
                "reqId": req_id,
                "t": time.time(),
                "ts": _utc(),
                "dir": "resp",
                "status": resp.status,
                "url": resp.url,
                "method": (req_meta or {}).get("method")
                or (resp.request.method if resp.request else ""),
                "resource": (req_meta or {}).get("resource") or "",
                "headers": dict(resp.headers),
                "requestHeaders": req_headers,
                "postData": (post_data or "")[:8000],
                "preview": preview,
                "bodyNote": note,
                "bodyFile": body_file,
                "timeMs": elapsed_ms,
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            _push_memory(sess, event)
            _append_jsonl(sess, event)

            try:
                har_entry = {
                    "startedDateTime": _utc_har(),
                    "time": elapsed_ms,
                    "request": {
                        "method": event["method"] or "GET",
                        "url": resp.url,
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": _safe_headers(req_headers),
                        "queryString": [],
                        "headersSize": -1,
                        "bodySize": len((post_data or "").encode("utf-8", "replace")),
                        "postData": (
                            {
                                "mimeType": req_headers.get(
                                    "content-type", "application/json"
                                ),
                                "text": (post_data or "")[: sess.max_body_bytes],
                            }
                            if post_data
                            else None
                        ),
                    },
                    "response": {
                        "status": resp.status,
                        "statusText": "",
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": _safe_headers(dict(resp.headers)),
                        "content": {
                            "size": len(preview.encode("utf-8", "replace"))
                            if preview
                            else 0,
                            "mimeType": (resp.headers or {}).get("content-type", ""),
                            "text": preview
                            if preview and not preview.startswith("[binary")
                            else "",
                            "encoding": "",
                        },
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": -1,
                    },
                    "cache": {},
                    "timings": {"send": 0, "wait": elapsed_ms, "receive": 0},
                    "_id": rid,
                    "_reqId": req_id,
                    "_slot": sess.slot,
                }
                if har_entry["request"]["postData"] is None:
                    del har_entry["request"]["postData"]
                if body_file and body_file.endswith(".bin") and sess.save_bodies:
                    try:
                        raw = Path(body_file).read_bytes()[
                            : min(sess.max_body_bytes, 100_000)
                        ]
                        har_entry["response"]["content"]["text"] = base64.b64encode(
                            raw
                        ).decode("ascii")
                        har_entry["response"]["content"]["encoding"] = "base64"
                        har_entry["response"]["content"]["size"] = len(raw)
                    except Exception:
                        pass
                with sess._lock:
                    sess.har_entries.append(har_entry)
                    if len(sess.har_entries) > sess.max_memory_events:
                        sess.har_entries = sess.har_entries[
                            -sess.max_memory_events // 2 :
                        ]
            except Exception:
                pass
        except Exception:
            pass

    def on_requestfailed(req):
        try:
            if not _should_capture(sess, req.url):
                return
            event = {
                "id": str(uuid.uuid4()),
                "t": time.time(),
                "ts": _utc(),
                "dir": "fail",
                "method": req.method,
                "url": req.url,
                "failure": (req.failure or ""),
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            sess.pending_req.pop(id(req), None)
            _push_memory(sess, event)
            _append_jsonl(sess, event)
        except Exception:
            pass

    def on_websocket(ws):
        try:
            ws_url = getattr(ws, "url", "") or ""
            if not _should_capture(sess, ws_url):
                return
            ws_id = str(uuid.uuid4())
            open_ev = {
                "id": ws_id,
                "t": time.time(),
                "ts": _utc(),
                "dir": "ws_open",
                "url": ws_url,
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            _push_memory(sess, open_ev)
            _append_jsonl(sess, open_ev)

            def _frame_payload(payload) -> tuple[str, str, Optional[str]]:
                body_file = None
                if isinstance(payload, (bytes, bytearray)):
                    raw = bytes(payload)
                    n = len(raw)
                    if n > sess.max_ws_payload:
                        raw = raw[: sess.max_ws_payload]
                    try:
                        text = raw.decode("utf-8")
                        kind = "text"
                        preview = text[:8000]
                    except Exception:
                        kind = "binary"
                        preview = f"[binary {n}b]"
                        if sess.save_bodies and sess.bodies_dir:
                            body_file = str(
                                sess.bodies_dir
                                / f"ws_{ws_id[:8]}_{int(time.time()*1000)}.bin"
                            )
                            Path(body_file).write_bytes(raw)
                    else:
                        if sess.save_bodies and sess.bodies_dir and len(text) > 500:
                            body_file = str(
                                sess.bodies_dir
                                / f"ws_{ws_id[:8]}_{int(time.time()*1000)}.txt"
                            )
                            Path(body_file).write_text(
                                text, encoding="utf-8", errors="replace"
                            )
                    return preview, kind, body_file
                text = str(payload or "")
                if len(text) > sess.max_ws_payload:
                    text = text[: sess.max_ws_payload] + "...[trunc]"
                if sess.save_bodies and sess.bodies_dir and len(text) > 500:
                    body_file = str(
                        sess.bodies_dir / f"ws_{ws_id[:8]}_{int(time.time()*1000)}.txt"
                    )
                    Path(body_file).write_text(
                        text, encoding="utf-8", errors="replace"
                    )
                return text[:8000], "text", body_file

            def on_framesent(payload):
                try:
                    preview, kind, body_file = _frame_payload(payload)
                    ev = {
                        "id": str(uuid.uuid4()),
                        "wsId": ws_id,
                        "t": time.time(),
                        "ts": _utc(),
                        "dir": "ws_out",
                        "url": ws_url,
                        "kind": kind,
                        "preview": preview,
                        "bodyFile": body_file,
                        "pageUrl": page.url,
                        "slot": sess.slot,
                    }
                    _push_memory(sess, ev)
                    _append_jsonl(sess, ev)
                except Exception:
                    pass

            def on_framereceived(payload):
                try:
                    preview, kind, body_file = _frame_payload(payload)
                    ev = {
                        "id": str(uuid.uuid4()),
                        "wsId": ws_id,
                        "t": time.time(),
                        "ts": _utc(),
                        "dir": "ws_in",
                        "url": ws_url,
                        "kind": kind,
                        "preview": preview,
                        "bodyFile": body_file,
                        "pageUrl": page.url,
                        "slot": sess.slot,
                    }
                    _push_memory(sess, ev)
                    _append_jsonl(sess, ev)
                except Exception:
                    pass

            def on_close(_ws=None):
                try:
                    ev = {
                        "id": str(uuid.uuid4()),
                        "wsId": ws_id,
                        "t": time.time(),
                        "ts": _utc(),
                        "dir": "ws_close",
                        "url": ws_url,
                        "pageUrl": page.url,
                        "slot": sess.slot,
                    }
                    _push_memory(sess, ev)
                    _append_jsonl(sess, ev)
                except Exception:
                    pass

            ws.on("framesent", on_framesent)
            ws.on("framereceived", on_framereceived)
            ws.on("close", on_close)
        except Exception:
            pass

    page.on("request", on_request)
    page.on("response", on_response)
    page.on("requestfailed", on_requestfailed)
    page.on("websocket", on_websocket)


def _make_on_new_page(sess: Session):
    def _on_new_page(page: Page) -> None:
        try:
            page.set_default_timeout(30000)
            _attach_hooks(sess, page)
            sess.pages.append(page)
            sess.page = page
            _append_jsonl(
                sess, {"ts": _utc(), "dir": "meta", "event": "new_page", "url": page.url}
            )
        except Exception:
            pass

    return _on_new_page


MAX_ARCHIVED_SESSIONS_PER_SLOT = 5


def _dir_matches_project_slot(d: Path, project: str, slot: str) -> bool:
    meta_file = d / "session.json"
    if meta_file.is_file():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            return meta.get("project") == project and meta.get("slot") == slot
        except Exception:
            return False
    prefix = f"{project}_{slot}_"
    if not d.name.startswith(prefix):
        return False
    tail = d.name[len(prefix):]
    parts = tail.split("_")
    return len(parts) == 2 and len(parts[0]) == 16 and parts[0].endswith("Z")


def _prune_old_session_dirs(project: str, slot: str, keep: int = MAX_ARCHIVED_SESSIONS_PER_SLOT) -> None:
    try:
        dirs = sorted(
            d for d in OUT_ROOT.glob(f"{project}_{slot}_*")
            if d.is_dir() and _dir_matches_project_slot(d, project, slot)
        )
        if len(dirs) > keep:
            for old_dir in dirs[: len(dirs) - keep]:
                shutil.rmtree(old_dir, ignore_errors=True)
    except Exception:
        pass


def _init_session_dir(sess: Session) -> Path:
    _prune_old_session_dirs(sess.project, sess.slot, keep=MAX_ARCHIVED_SESSIONS_PER_SLOT - 1)
    sid = (
        f"{sess.project}_{sess.slot}_"
        + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "_"
        + uuid.uuid4().hex[:8]
    )
    d = OUT_ROOT / sid
    d.mkdir(parents=True, exist_ok=True)
    (d / "bodies").mkdir(exist_ok=True)
    sess.session_id = sid
    sess.session_dir = d
    sess.jsonl_path = d / "network.jsonl"
    sess.bodies_dir = d / "bodies"
    (d / "session.json").write_text(
        json.dumps(
            {
                "project": sess.project,
                "slot": sess.slot,
                "label": sess.label,
                "session_id": sid,
                "started_at": _utc(),
                "capture_mode": sess.capture_mode,
                "save_bodies": sess.save_bodies,
                "max_body_bytes": sess.max_body_bytes,
            },
            indent=2,
        )
    )
    _append_jsonl(
        sess,
        {
            "ts": _utc(),
            "dir": "meta",
            "event": "session_start",
            "session_id": sid,
            "project": sess.project,
            "slot": sess.slot,
        },
    )
    return d


def _cleanup_slot(sess: Session, stop_pw_if_idle: bool = True) -> None:
    if sess.attached:
        # Close ONLY the capture tab created by our attach session before disconnecting CDP
        # so repeated Worker attaches never accumulate leaked tabs (#12.3).
        try:
            if sess.page is not None:
                sess.page.close()
        except Exception:
            pass
        try:
            if sess.browser:
                sess.browser.close()  # CDP disconnect; leaves the real browser running
        except Exception:
            pass
        sess.browser = None
        sess.context = None
        sess.page = None
        sess.pages.clear()
        sess._hooked_pages.clear()
        sess.pending_req.clear()
        sess.attached = False
        sess.playwright = None
        if stop_pw_if_idle:
            REG.stop_playwright_if_idle()
        return
    try:
        if sess.context:
            sess.context.close()
    except Exception:
        pass
    try:
        if sess.browser:
            sess.browser.close()
    except Exception:
        pass
    sess.browser = None
    sess.context = None
    sess.page = None
    sess.pages.clear()
    sess._hooked_pages.clear()
    sess.pending_req.clear()
    sess.playwright = None
    if stop_pw_if_idle:
        REG.stop_playwright_if_idle()


def _write_har(sess: Session, path: Path, annotations: Optional[list[dict]] = None) -> Path:
    ann_by_id: dict[str, str] = {}
    for a in annotations or []:
        eid = str((a or {}).get("event_id") or "")
        if not eid:
            continue
        tag = "[FINDING] " if a.get("finding") else ""
        txt = f"{tag}{a.get('note') or ''}".strip()
        if eid in ann_by_id:
            ann_by_id[eid] += " | " + txt
        else:
            ann_by_id[eid] = txt
    entries = []
    for e in sess.har_entries:
        c = ann_by_id.get(str(e.get("_id") or ""))
        if c:
            e = dict(e)
            e["comment"] = c
        entries.append(e)
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "chrome-hook-mcp", "version": SERVER_VERSION},
            "pages": [],
            "entries": entries,
        }
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(har, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _status_dict(sess: Session) -> dict:
    jsonl_lines = 0
    if sess.jsonl_path and sess.jsonl_path.exists():
        try:
            with open(sess.jsonl_path, "rb") as f:
                jsonl_lines = sum(1 for _ in f)
        except Exception:
            pass
    auth_p = sess.auth_state_path or _default_auth_path(sess.slot, sess.project)
    return {
        "version": SERVER_VERSION,
        "project": sess.project,
        "slot": sess.slot,
        "session_key": REG.session_key(sess.project, sess.slot),
        "label": sess.label or sess.slot,
        "launched": sess.page is not None,
        "url": sess.page.url if sess.page else None,
        "title": sess.page.title() if sess.page else None,
        "headless": sess.headless,
        "user_data_dir": sess.user_data_dir,
        "auto_save": sess.auto_save,
        "auto_restore": sess.auto_restore,
        "auth_state_path": str(auth_p),
        "auth_state_exists": Path(auth_p).exists(),
        "last_persist_at": sess.last_persist_at,
        "last_restore_from": sess.last_restore_from,
        "capture_mode": sess.capture_mode,
        "save_bodies": sess.save_bodies,
        "max_body_bytes": sess.max_body_bytes,
        "network_memory": len(sess.network),
        "har_entries": len(sess.har_entries),
        "jsonl_lines": jsonl_lines,
        "session_id": sess.session_id,
        "session_dir": str(sess.session_dir) if sess.session_dir else None,
        "network_jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
        "started_at": sess.started_at,
        "pages_hooked": len(sess._hooked_pages),
        "active": REG.active == REG.session_key(sess.project, sess.slot),
    }


# ---------------------------------------------------------------------------
# Fusion helpers — HuntProxy-inspired capabilities built on the slot cookie
# jar: structured history search, sitemap, findings/annotations, session-
# authenticated replay and single-param fuzzing. Mutation stays opt-in; the
# browser remains the observation surface.
# ---------------------------------------------------------------------------

REDACT_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}
RE_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}")
RE_BEARER = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]+=*")
RE_SECRET_KV = re.compile(
    r"(?i)(token|access[_-]?token|refresh[_-]?token|secret|password|passwd|session[_-]?id|api[_-]?key|sig(?:n(?:ature)?)?)"
    r"(\s*[\"']?\s*[:=]\s*[\"']?)([^\"'&,\s}]{4,})"
)
# Headers dropped on replay: cookies come from the live slot jar, the rest are
# auto-set by the transport.
REPLAY_STRIP_HEADERS = {"cookie", "host", "content-length"}


def _redact_str(s: Any) -> str:
    s = str(s or "")
    if not s:
        return s
    s = RE_JWT.sub("eyJ***REDACTED***", s)
    s = RE_BEARER.sub(r"\1 ***REDACTED***", s)
    s = RE_SECRET_KV.sub(r"\1\2***REDACTED***", s)
    return s


def _redact_headers(headers: dict) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in REDACT_HEADER_NAMES or "token" in lk or "secret" in lk or "auth" in lk:
            out[k] = "***REDACTED***"
        else:
            out[k] = _redact_str(v)
    return out


def _load_jsonl_events(sess: Session, limit: int = 0) -> list[dict]:
    """Read captured events from disk with bounded history (latest 5 session dirs, tail 2 MB each)."""
    paths: list[Path] = []
    try:
        glob_pat = f"{sess.project}_{sess.slot}_*"
        matching_dirs = sorted(
            d for d in OUT_ROOT.glob(glob_pat)
            if d.is_dir() and _dir_matches_project_slot(d, sess.project, sess.slot)
        )
        recent_dirs = matching_dirs[-MAX_ARCHIVED_SESSIONS_PER_SLOT:]
        for d in recent_dirs:
            j = d / "network.jsonl"
            if j.exists() and (not sess.jsonl_path or j.resolve() != Path(sess.jsonl_path).resolve()):
                paths.append(j)
    except Exception:
        pass
    if sess.jsonl_path and Path(sess.jsonl_path).exists():
        paths.append(Path(sess.jsonl_path))
    out: list[dict] = []
    max_tail_bytes = 2 * 1024 * 1024
    for p in paths:
        try:
            sz = p.stat().st_size
            with open(p, "rb") as f:
                if sz > max_tail_bytes:
                    f.seek(sz - max_tail_bytes)
                    _ = f.readline()  # discard partial first line
                # Split strictly on '\n' so U+2028 / U+2029 / U+0085 inside JSON strings never split events (#62.5).
                raw_lines = f.read().decode("utf-8", "replace").split("\n")
            for line in raw_lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue
        except Exception:
            continue
    if limit and len(out) > limit:
        out = out[-limit:]
    return out


def _find_event(sess: Session, event_id: str) -> Optional[dict]:
    """Find a captured event by id/reqId prefix (check memory ring FIRST without touching disk,
    falling back to bounded jsonl history only on a cache miss). Prefers `resp` over `req`."""
    pref = (event_id or "").strip()
    if not pref:
        return None

    def _scan(pool: list[dict]) -> Optional[dict]:
        best_resp = None
        first_any = None
        for ev in reversed(pool):
            if not isinstance(ev, dict):
                continue
            ids = {str(ev.get("id") or ""), str(ev.get("reqId") or "")}
            if not any(i.startswith(pref) for i in ids if i):
                continue
            if first_any is None:
                first_any = ev
            if ev.get("dir") == "resp":
                best_resp = ev
                break
        return best_resp or first_any

    hit = _scan(sess.network)
    if hit is not None:
        return hit
    return _scan(_load_jsonl_events(sess, limit=2000))


def _event_resp_body(ev: dict) -> str:
    """Best-effort response body of a captured resp event (bodyFile else preview)."""
    bf = ev.get("bodyFile")
    if bf and str(bf).endswith(".txt"):
        try:
            return Path(bf).read_text(encoding="utf-8", errors="replace")
        except Exception:
            pass
    pv = ev.get("preview") or ""
    return "" if pv.startswith("[binary") else pv


def _body_sig(text: str) -> dict:
    b = (text or "").encode("utf-8", "replace")
    return {"body_len": len(b), "body_hash": hashlib.md5(b).hexdigest()[:12]}


def _first_diff_index(a: str, b: str) -> Optional[int]:
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    if len(a) != len(b):
        return n
    return None


def _diff_describe(base_body: str, new_body: str, base_status: Any, new_status: Any) -> dict:
    ba, bn = _body_sig(base_body), _body_sig(new_body)
    d: dict = {
        "status": {"baseline": base_status, "new": new_status, "same": base_status == new_status},
        "body": {"baseline": ba, "new": bn, "same": ba == bn},
    }
    idx = _first_diff_index(base_body, new_body)
    if idx is not None:
        d["body"]["first_diff_index"] = idx
        d["body"]["baseline_excerpt"] = base_body[max(0, idx - 20): idx + 80]
        d["body"]["new_excerpt"] = new_body[max(0, idx - 20): idx + 80]
    return d


def _annotations_path(sess: Session) -> Optional[Path]:
    if not sess.session_dir:
        return None
    return Path(sess.session_dir) / "annotations.jsonl"


def _load_annotations(sess: Session) -> list[dict]:
    p = _annotations_path(sess)
    out: list[dict] = []
    if p and p.exists():
        try:
            for line in p.read_text(encoding="utf-8").split("\n"):
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except Exception:
                        pass
        except Exception:
            pass
    return out


def _annotated_ids(sess: Session) -> set:
    return {str(a.get("event_id") or "") for a in _load_annotations(sess)}


def _log_tool_event(sess: Session, kind: str, payload: dict) -> None:
    """Persist replay/fuzz/dual summaries as jsonl events (evidence trail)."""
    ev = {
        "id": str(uuid.uuid4()),
        "t": time.time(),
        "ts": _utc(),
        "dir": kind,
        "slot": sess.slot,
        **payload,
    }
    _append_jsonl(sess, ev)
    _push_memory(sess, ev)


def _strip_replay_headers(headers: dict) -> dict:
    return {
        str(k): str(v)
        for k, v in (headers or {}).items()
        if str(k).lower() not in REPLAY_STRIP_HEADERS
    }


def _extract_param_value(url: str, body: str, param: str) -> Optional[str]:
    sp = urlsplit(url)
    for k, v in parse_qsl(sp.query, keep_blank_values=True):
        if k == param:
            return v
    try:
        obj = json.loads(body) if body else None
    except Exception:
        obj = None
    found: list = []

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == param and not isinstance(v, (dict, list)):
                    found.append(v)
                else:
                    walk(v)
        elif isinstance(o, list):
            for it in o:
                walk(it)

    walk(obj)
    if found:
        return str(found[0])
    m = re.search(r"\b" + re.escape(param) + r"=([^&\s\"']*)", body or "")
    if m:
        return m.group(1)
    return None


def _substitute_param(url: str, body: str, param: str, value: str) -> tuple[str, str, bool]:
    """Replace `param`'s value in the URL query, JSON body keys, and form body.
    Returns (url, body, replaced_any)."""
    hit = False
    sp = urlsplit(url)
    q = parse_qsl(sp.query, keep_blank_values=True)
    if any(k == param for k, _v in q):
        hit = True
        nq = [(k, value if k == param else v) for k, v in q]
        url = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(nq), sp.fragment))
    try:
        obj = json.loads(body) if body else None
    except Exception:
        obj = None
    if isinstance(obj, (dict, list)):
        found = {"v": False}

        def walk(o):
            if isinstance(o, dict):
                for k in list(o):
                    if k == param and not isinstance(o[k], (dict, list)):
                        o[k] = value
                        found["v"] = True
                    else:
                        walk(o[k])
            elif isinstance(o, list):
                for it in o:
                    walk(it)

        walk(obj)
        if found["v"]:
            hit = True
            body = json.dumps(obj, ensure_ascii=False)
    else:
        pat = re.compile(r"(\b" + re.escape(param) + r"=)([^&\s\"']*)")
        new_body, n = pat.subn(lambda m: m.group(1) + quote(value, safe=""), body or "")
        if n:
            hit = True
            body = new_body
    return url, body, hit


# ---------------------------------------------------------------------------
# Indexed action space — port of browser-use/jev-ultrafast (MIT) observation
# + act layer. One atomic snapshot (tools/jev/snapshot.js) exposes visible
# actions as short ids (e1..eN); browser_action resolves an id to the live DOM
# node with freshness + visibility + hit-test re-checks right before input.
# The LLM only ever picks an observed id — never a selector, coordinate, or JS
# string. The decision loop stays with the host agent; no model vendor deps.
# ---------------------------------------------------------------------------

_JEV_TOOLS_DIR = Path(__file__).resolve().parent / "tools" / "jev"
_SNAPSHOT_JS_CACHE: Optional[str] = None

# Node resolution + validation executed immediately before input. Returns
# null (→ stale error) unless the element is still connected, enabled,
# visible, inside the viewport, and top-most at its center. Select kind also
# validates + applies the option in-page (matches upstream).
_JEV_ACT_RESOLVE = """(action => {
  const e=window.__jevFast?.nodes.get(action.node);
  if (!e?.isConnected || e.matches(':disabled') || e.closest('[aria-disabled="true"],[inert]') ||
      !e.checkVisibility({checkOpacity:true,checkVisibilityCSS:true})) return null;
  if (action.kind==='fill' && (e.readOnly || e.getAttribute('aria-readonly')==='true')) return null;
  const r=e.getBoundingClientRect(), x=r.x+r.width/2, y=r.y+r.height/2;
  if (!r.width || !r.height || x<0 || y<0 || x>=innerWidth || y>=innerHeight) return null;
  if (!e.contains(document.elementFromPoint(x,y))) return null;
  if (action.kind==='select') {
    if (e.tagName!=='SELECT' || ![...e.options].some(o=>o.value===action.value &&
        !o.disabled && !o.closest('optgroup[disabled]'))) return null;
    e.value=action.value;
    e.dispatchEvent(new Event('input',{bubbles:true}));
    e.dispatchEvent(new Event('change',{bubbles:true}));
  }
  return {x,y};
})"""


def _snapshot_js() -> Optional[str]:
    """Vendored jev-ultrafast snapshot.js, read once and cached."""
    global _SNAPSHOT_JS_CACHE
    if _SNAPSHOT_JS_CACHE is None:
        try:
            p = _JEV_TOOLS_DIR / "snapshot.js"
            _SNAPSHOT_JS_CACHE = p.read_text(encoding="utf-8") if p.exists() else ""
        except Exception:
            _SNAPSHOT_JS_CACHE = ""
    return _SNAPSHOT_JS_CACHE or None


def _jev_evaluate(page, expr: str, retries: int = 10):
    """Evaluate with retries: navigation destroys the execution context
    mid-evaluate (upstream retries StalePage the same way)."""
    last: Optional[Exception] = None
    for _ in range(max(1, retries)):
        try:
            return page.evaluate(expr)
        except Exception as e:  # noqa: BLE001
            last = e
            page.wait_for_timeout(20)
    raise RuntimeError(f"page_did_not_settle: {last}")


def _jev_observe(sess: Session, page) -> Optional[dict]:
    """Run the snapshot and stash the raw observation on the session. Applies
    the upstream post-input wait first (combobox 200ms, else 50ms) so the
    snapshot sees suggestion popups / animations settle."""
    js = _snapshot_js()
    if not js:
        raise RuntimeError("tools/jev/snapshot.js missing next to server.py")
    ai = sess._jev_after_input
    sess._jev_after_input = None
    if ai:
        page.wait_for_timeout(200 if ai.get("combobox") else 50)
    try:
        page.wait_for_load_state("load", timeout=15000)
    except Exception:
        pass
    state = None
    for _ in range(10):
        state = _jev_evaluate(page, js)
        if state:
            break
        page.wait_for_timeout(50)
    if not state:
        return None  # document navigating (no body yet)
    sess._jev_obs = {
        "marker": state.get("marker"),
        "page_key": state.get("page_key"),
        "guards": state.get("guards") or {},
        "actions": state.get("actions") or [],
        "url": state.get("url"),
        "ts": _utc(),
    }
    return state


def _jev_compact(state: dict, max_actions: int = 120, max_text: int = 2500) -> dict:
    """LLM-facing projection of a snapshot: short action rows without internal
    node ids / rects / guards (geometry is re-resolved at act time). The
    scroll/wait pseudo-actions are always kept even when capping."""
    real, pseudo = [], []
    for a in state.get("actions") or []:
        if a.get("kind") in ("scroll", "wait"):
            pseudo.append(a)
        else:
            real.append(a)
    rows = []
    for a in real[:max(1, max_actions)]:
        row = {"id": a.get("id"), "kind": a.get("kind"), "label": str(a.get("label") or "")[:80]}
        if a.get("role"):
            row["role"] = a["role"]
        if a.get("value"):
            if str(a.get("input_type") or "").lower() == "password":
                row["value"] = "********"
            else:
                row["value"] = str(a["value"])[:40]
        for k in ("checked", "expanded", "selected"):
            if a.get(k) is not None:
                row[k] = a[k]
        rows.append(row)
    for a in pseudo:
        rows.append({"id": a.get("id"), "kind": a.get("kind"), "label": a.get("label")})
    omitted = (state.get("omitted_actions") or 0) + max(0, len(real) - min(len(real), max(1, max_actions)))
    return {
        "url": state.get("url"),
        "title": state.get("title"),
        "scroll": state.get("scroll"),
        "text": str(state.get("text") or "")[: max(1, max_text)],
        "actions": rows,
        "omitted_actions": omitted,
    }


def _jev_fresh(sess: Session, page, action: dict) -> bool:
    """Upstream freshness port: click/select targets compare page_key + the
    element's guard tuple; everything else compares the page marker."""
    obs = sess._jev_obs
    if not obs:
        return False
    if action.get("kind") in ("click", "select") and type(action.get("node")) is int:
        node = action["node"]
        cur = page.evaluate(
            "(() => { const c=window.__jevFast; "
            f"return c ? [c.pageKey(),c.guard(c.nodes.get({node}))] : null; }})()"
        )
        return cur == [obs.get("page_key"), (obs.get("guards") or {}).get(str(node))]
    js = _snapshot_js()
    if not js:
        return False
    return (
        page.evaluate(f"(() => {{ const state={js}; return state?.marker ?? null; }})()")
        == obs.get("marker")
    )


def _jev_mask_text(label: str, text: str) -> str:
    """Evidence-log masking: never write credential-looking fill text."""
    if re.search(r"pass|pwd|密码|secret|otp|验证码|captcha", str(label or ""), re.I):
        return "***REDACTED***"
    return text


def _jev_act(sess: Session, page, action: dict, text: str) -> dict:
    kind = action.get("kind")
    if kind == "wait":
        page.wait_for_timeout(200)
        return {"executed": action.get("id")}
    if kind == "scroll":
        page.mouse.move(550, 650)
        page.mouse.wheel(0, action.get("delta") or 0)
        page.wait_for_timeout(120)
        return {"executed": action.get("id")}
    target = page.evaluate(_JEV_ACT_RESOLVE + "(" + json.dumps(action) + ")")
    if target is None:
        raise RuntimeError(
            "target_changed_or_covered: element no longer visible/clickable — "
            "re-run browser_snapshot_actions and pick a fresh id"
        )
    if kind == "select":
        return {"executed": action.get("id")}  # applied + validated in-page
    x, y = target["x"], target["y"]
    page.mouse.click(x, y)
    if kind == "fill":
        page.keyboard.press("Meta+a" if IS_MACOS else "Control+a")
        page.keyboard.insert_text(text or "")
    # pump Playwright's event loop so click-triggered requests land in capture
    page.wait_for_timeout(150)
    return {"executed": action.get("id"), "x": x, "y": y}


# ---------------------------------------------------------------------------
# Tools — every tool takes optional slot= (empty → active slot)
# Auth/profile are PROJECT-SCOPED: never share auth across targets.
# ---------------------------------------------------------------------------


@mcp.tool()
@pw_thread
def browser_set_project(project: str = "default") -> str:
    """Set the active project namespace for auth/profile isolation.

    Auth lives under ~/.grok/tools/chrome-hook-mcp/auth/<project>/<slot>.json
    Profiles under .../profiles/<project>/<slot>/.

    Args:
        project: Short id e.g. 'demo', 'shop'. [a-z0-9_-]
    """
    proj = REG.normalize_project(project)
    REG.active_project = proj
    return json.dumps(
        {
            "ok": True,
            "active_project": REG.active_project,
            "active": REG.active,
            "auth_root": str(AUTH_ROOT / proj),
            "profile_root": str(PROFILE_ROOT / proj),
            "hint": "browser_launch(project=..., slot='a'|'b') — keep one project per target site",
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_sessions() -> str:
    """List all browser slots and which is active. Dual-account: expect slots a + b both launched."""
    items = []
    for _name, sess in sorted(REG.sessions.items()):
        items.append(_status_dict(sess))
    return json.dumps(
        {
            "ok": True,
            "version": SERVER_VERSION,
            "active": REG.active,
            "active_project": REG.active_project,
            "active_slot": REG.active_slot,
            "count": len(items),
            "launched": sum(1 for x in items if x["launched"]),
            "sessions": items,
            "auth_layout": "auth/<project>/<slot>.json",
            "hint": "browser_launch(project='myproject', slot='a') then slot='b' for dual browsers",
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_focus(slot: str = "a", project: str = "") -> str:
    """Set the default active project/slot for subsequent tools that omit slot=.

    Args:
        slot: Slot name, e.g. 'a' or 'b'.
        project: Project id; empty keeps current active_project.
    """
    if project and project.strip():
        REG.active_project = REG.normalize_project(project)
    name = REG.normalize_slot(slot)
    REG.active_slot = name
    sess = REG.get(name, create=True, project=REG.active_project)
    return json.dumps(
        {
            "ok": True,
            "active": REG.active,
            "active_project": REG.active_project,
            "active_slot": REG.active_slot,
            "launched": sess.page is not None,
            "url": sess.page.url if sess.page else None,
        }
    )


@mcp.tool()
@pw_thread
def browser_launch(
    headless: bool = True,
    channel: str = "",
    user_data_dir: str = "",
    network_filter: str = "",
    capture_mode: str = "all",
    save_bodies: bool = True,
    max_body_bytes: int = 512000,
    slot: str = "a",
    project: str = "",
    label: str = "",
    isolate_profile: bool = True,
    set_active: bool = True,
    auto_restore: bool = True,
    auto_save: bool = True,
    storage_state: str = "",
    start_url: str = "",
    cdp_url: str = "",
    locale: str = "",
    timezone_id: str = "",
    proxy: str = "",
    preload_hooks: bool = True,
) -> str:
    """Launch Chromium/Chrome in a project-scoped slot with persistent auth.

    ATTACH MODE (cdp_url set): instead of launching a fresh browser, connect over
    CDP to an already-running real Chrome you started with
    --remote-debugging-port. This is the ONLY reliable path for high-security
    High-security bot-protected sites: a freshly launched /
    cold-profile automated browser gets an unsolvable managed challenge even under
    patchright, while a real warm browser you passed CF in already holds
    cf_clearance. Same capture/multi-slot machinery applies to the attached tab.
    Prefer browser_open_real() to spawn that browser cross-platform, then
    browser_launch(cdp_url="http://127.0.0.1:9222", project=..., slot=...) (or the
    browser_attach() convenience wrapper).

    Dual-account: launch slot='a' then slot='b' under the SAME project — never logout A to switch.
    Auth path: ~/.grok/tools/chrome-hook-mcp/auth/<project>/<slot>.json
    Profile:  ~/.grok/tools/chrome-hook-mcp/profiles/<project>/<slot>/

    Args:
        headless: Run without UI (default True). Use False for captcha/login.
        channel: '' (default) = bundled Chromium in an isolated project profile —
            never touches the operator's daily system Chrome. Pass 'chrome' for
            fingerprint-sensitive targets that require the real Chrome binary:
            on macOS it is launched from an isolated app-bundle clone ("Chrome
            Hook", private bundle id, bit-identical binary) so it gets its own
            Dock/Cmd-Tab identity and cannot bind to your everyday Chrome; on
            other OSes the system binary runs with a dedicated user-data-dir.
            cdp_url/browser_open_real attach mode remains the strict-bot path.
        user_data_dir: Optional persistent profile path. Overrides isolate_profile.
        network_filter: Regex when capture_mode=api.
        capture_mode: 'all' or 'api' (default all).
        save_bodies: Save bodies under session bodies/ (default True).
        max_body_bytes: Max body size per req/resp (default 512000).
        slot: Browser slot name — 'a', 'b', … (default 'a'). Independent cookies.
        project: Project id for auth/profile isolation (e.g. demo, shop).
            Empty → CHROME_HOOK_PROJECT env or current active_project.
        label: Optional human label (e.g. 'account_a').
        isolate_profile: If True and user_data_dir empty, use project profile dir.
        set_active: Make this slot the default for tools that omit slot= (default True).
        auto_restore: Load saved storage_state into this slot on launch (default True).
        auto_save: Persist storage_state on close / browser_persist (default True).
        storage_state: Optional explicit storage_state JSON path to restore.
        start_url: Optional URL to open after restore.
        proxy: Optional HTTP(S) proxy. Empty = env CHROME_HOOK_PROXY if set, else
            direct (no proxy). Pass "none" to force direct. Examples:
            "http://127.0.0.1:8080" (Burp), "http://127.0.0.1:7897" (Clash).
            Ignored in attach mode (cdp_url) — proxy is whatever the real browser uses.
    """
    proj = REG.normalize_project(project if project and project.strip() else REG.active_project)
    REG.active_project = proj
    name = REG.normalize_slot(slot)
    sess = REG.get(name, create=True, project=proj)
    sess.project = proj
    if label:
        sess.label = label
    elif not sess.label:
        sess.label = name

    if set_active:
        REG.active_project = proj
        REG.active_slot = name

    sess.auto_save = bool(auto_save)
    sess.auto_restore = bool(auto_restore)

    if sess.page is not None:
        return json.dumps(
            {
                "ok": True,
                "msg": "already launched",
                **_slot_meta(sess),
                "url": sess.page.url,
                "session_dir": str(sess.session_dir) if sess.session_dir else None,
                "capture_mode": sess.capture_mode,
                "auth_state_path": str(sess.auth_state_path)
                if sess.auth_state_path
                else str(_default_auth_path(name, proj)),
                "active": REG.active,
                "active_project": REG.active_project,
            }
        )

    mode = (capture_mode or "all").lower().strip()
    if mode not in ("all", "api"):
        mode = "all"
    sess.capture_mode = mode
    sess.save_bodies = bool(save_bodies)
    sess.max_body_bytes = int(max_body_bytes) if max_body_bytes > 0 else 512000

    if mode == "all":
        sess.network_filter = ALL_FILTER
    elif network_filter:
        sess.network_filter = re.compile(network_filter, re.I)
    else:
        sess.network_filter = API_FILTER

    profile = (user_data_dir or "").strip()
    if not profile and isolate_profile:
        profile = str(_profile_dir(name, proj))
        Path(profile).mkdir(parents=True, exist_ok=True)
        # Stale Chrome locks from crashed MCP kills often break persistent launch
        for lock_name in (
            "SingletonLock",
            "SingletonSocket",
            "SingletonCookie",
            "DevToolsActivePort",
        ):
            lp = Path(profile) / lock_name
            try:
                if lp.exists() or lp.is_symlink():
                    lp.unlink()
            except Exception:
                pass

    # Prefer seeding new_context with storage_state when not using persistent profile
    restore_path = (
        _pick_restore_path(name, storage_state, project=proj) if auto_restore else None
    )

    pw = REG.ensure_playwright()
    sess.playwright = pw
    sess.headless = headless
    sess.user_data_dir = profile or None
    sess.started_at = _utc()
    sess.network.clear()
    sess.har_entries.clear()
    sess.pending_req.clear()
    sess._hooked_pages.clear()
    sess.pages.clear()
    sess.auth_state_path = _default_auth_path(name, proj)

    session_dir = _init_session_dir(sess)

    ox, oy = _SLOT_OFFSETS.get(name, (40 + 40 * len(name), 40))
    args = [
        f"--window-position={ox},{oy}",
        f"--window-size=1100,800",
    ]
    # patchright manages automation flags internally; re-adding this flag is itself
    # a detectable inconsistency. Only stock playwright needs the manual override.
    if DRIVER != "patchright":
        args.insert(0, "--disable-blink-features=AutomationControlled")
    for _zk in ("--use-mock-keychain", "--password-store=basic", "--disable-sync"):
        if _zk not in args:
            args.append(_zk)
    proxy_server = _resolve_proxy(proxy)
    proxy_kw = _proxy_playwright_kw(proxy)
    # Also set Chrome CLI proxy so channel=chrome / external binary paths honor it
    if proxy_server:
        args.append(f"--proxy-server={proxy_server}")
        # MITM proxies (Burp/ZAP) use a custom CA; without this HTTPS pages fail.
        args.append("--ignore-certificate-errors")
        args.append("--allow-insecure-localhost")
    # common is shared by launch() and launch_persistent_context; only put
    # launch-safe keys here. ignore_https_errors is context-only (added below).
    common = dict(headless=headless, args=args, **proxy_kw)
    ch = channel.strip() or None
    # macOS: launch from the isolated app clone so automation never shares an
    # app identity (Dock/Cmd-Tab/quit coupling) with the user's everyday
    # Chrome. Same binary bits, private bundle id. Fallback: original bundle.
    iso_bin = None
    bundled_env = (os.environ.get("HOLMES_BUNDLED_BROWSER_BIN") or "").strip()
    if ch in ("chrome", "brave"):
        iso_bin = _ensure_isolated_app(ch)
        if iso_bin:
            _APP_CLONE_FAIL.pop(ch, None)
    elif not ch and bundled_env and os.path.isfile(bundled_env):
        iso_bin = bundled_env
    # Fingerprint kwargs. Under patchright + real Chrome the native UA/locale/
    # timezone are already self-consistent with the TLS/engine fingerprint and the
    # host IP; overriding them (e.g. forcing en-US on an Asia machine) creates the
    # exact timezone/locale mismatch Cloudflare flags. So default to NOT overriding
    # under patchright, and only apply what the caller explicitly passes. Stock
    # playwright has no native Chrome identity, so seed UA + en-US.
    fp_kw: dict[str, Any] = {}
    if DRIVER != "patchright":
        fp_kw["user_agent"] = UA
        fp_kw["locale"] = "en-US"
    if locale.strip():
        fp_kw["locale"] = locale.strip()
    if timezone_id.strip():
        fp_kw["timezone_id"] = timezone_id.strip()

    used_persistent = False
    attached = False
    attach_land_url = ""
    launch_fallback = None
    cdp = (cdp_url or "").strip()
    try:
        if cdp:
            # Attach to a real, already-warmed browser over CDP. Do NOT create a
            # fresh context, override UA, or inject stealth: it is a genuine browser.
            # Proxy is NOT applied here — use whatever the real browser was started with.
            sess.browser = pw.chromium.connect_over_cdp(cdp)
            ctxs = list(sess.browser.contexts)
            sess.context = ctxs[0] if ctxs else sess.browser.new_context()
            # A page that already existed in the CDP browser does NOT emit Playwright
            # network events (they aren't routed to a page Playwright didn't create),
            # so capture on it silently yields nothing. A fresh page in the SAME
            # context DOES emit events and inherits the context cookies (incl.
            # cf_clearance) — so it loads the site past Cloudflare without a new
            # challenge. Remember the existing tab's URL to land the capture page on.
            try:
                for _p in sess.context.pages:
                    if str(_p.url).startswith("http"):
                        attach_land_url = _p.url
                        break
            except Exception:
                pass
            sess.page = sess.context.new_page()
            attached = True
            used_persistent = True  # real profile; skip our storage_state restore
            sess.attached = True
            sess.user_data_dir = None
            proxy_server = None  # attach: proxy belongs to the real browser
        if not attached and profile:
            kwargs = dict(
                user_data_dir=profile,
                viewport={"width": 1280, "height": 900},
                **fp_kw,
                **common,
            )
            kwargs["ignore_https_errors"] = True
            if iso_bin:
                kwargs["executable_path"] = iso_bin
            elif ch:
                kwargs["channel"] = ch
            try:
                sess.context = pw.chromium.launch_persistent_context(**kwargs)
                sess.browser = None
                sess.page = (
                    sess.context.pages[0]
                    if sess.context.pages
                    else sess.context.new_page()
                )
                used_persistent = True
            except Exception as pe:
                # Profile lock / crash: fall back to ephemeral + storage_state
                launch_fallback = f"persistent_failed:{pe}"
                profile = ""
                sess.user_data_dir = None
        if not used_persistent:
            launch_kw = dict(common)
            if iso_bin:
                launch_kw["executable_path"] = iso_bin
            elif ch:
                launch_kw["channel"] = ch
            try:
                sess.browser = pw.chromium.launch(**launch_kw)
            except Exception:
                sess.browser = pw.chromium.launch(
                    headless=headless,
                    args=args,
                    **proxy_kw,
                )
            ctx_kw: dict[str, Any] = dict(
                viewport={"width": 1280, "height": 900},
                **fp_kw,
            )
            ctx_kw["ignore_https_errors"] = True
            if restore_path is not None:
                ctx_kw["storage_state"] = str(restore_path)
            sess.context = sess.browser.new_context(**ctx_kw)
            sess.page = sess.context.new_page()
    except Exception as e:
        _cleanup_slot(sess)
        return json.dumps(
            {
                "ok": False,
                "error": str(e),
                "project": proj,
                "slot": name,
                "fallback": launch_fallback,
            }
        )

    sess.page.set_default_timeout(30000)
    if not attached:
        _apply_stealth(sess)
        if preload_hooks:
            _hooks_dir = Path(__file__).resolve().parent / "tools" / "hooks"
            for _hk in ("crypto_log.js", "xhr_log.js", "fetch_log.js"):
                _hp = _hooks_dir / _hk
                if _hp.is_file():
                    try:
                        _src = _hp.read_text(encoding="utf-8")
                        sess.context.add_init_script(_src)
                        if DRIVER == "patchright":
                            sess.page.evaluate(_src, isolated_context=False)
                        else:
                            sess.page.evaluate(_src)
                    except Exception:
                        pass
    # Hook our capture page (the fresh page in attach mode, the launched page
    # otherwise). Pre-existing CDP tabs are intentionally NOT hooked: they emit no
    # Playwright network events, so hooking them captures nothing and only adds noise.
    _attach_hooks(sess, sess.page)
    sess.pages.append(sess.page)
    try:
        sess.context.on("page", _make_on_new_page(sess))
    except Exception:
        pass

    restore_info: dict[str, Any] = {"restored": False}
    # Persistent profiles: inject backup cookies/localStorage on top of disk profile
    # Ephemeral: already seeded via storage_state; re-apply localStorage if needed
    # Attached real browser: never inject our stored auth — it is already logged in
    # and holds live cf_clearance; injecting stale cookies would break the session.
    if auto_restore and not attached:
        if used_persistent:
            restore_info = _restore_session(
                sess, explicit=storage_state, apply_local_storage=True
            )
        elif restore_path is not None:
            # cookies already in context; still apply localStorage via page
            restore_info = _restore_session(
                sess, explicit=str(restore_path), apply_local_storage=True
            )
            restore_info["via"] = restore_info.get("via") or "storage_state+inject"
        else:
            restore_info = _restore_session(sess, explicit=storage_state)
    if launch_fallback:
        restore_info["launch_fallback"] = launch_fallback

    # In attach mode the fresh capture page starts blank; land it on the tab you
    # passed Cloudflare in (or an explicit start_url). Same context => cf_clearance
    # travels with it, so no new challenge.
    land = (start_url or "").strip() or (attach_land_url if attached else "")
    if land:
        try:
            sess.page.goto(land, wait_until="domcontentloaded")
            sess.page.wait_for_timeout(1500)
        except Exception as e:
            restore_info["start_url_error"] = str(e)

    # If restore brought us to a site, persist back so profile + auth stay in sync
    if sess.auto_save and restore_info.get("restored"):
        try:
            _persist_session(sess)
        except Exception:
            pass

    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "headless": headless,
            "driver": DRIVER,
            "channel": ch or "chromium",
            **(_isolated_app_note(ch) if ch in ("chrome", "brave") else {}),
            "user_data_dir": sess.user_data_dir,
            "isolate_profile": bool(profile),
            "auto_restore": auto_restore,
            "auto_save": sess.auto_save,
            "auth_state_path": str(sess.auth_state_path),
            "restore": restore_info,
            "started_at": sess.started_at,
            "capture_mode": sess.capture_mode,
            "save_bodies": sess.save_bodies,
            "max_body_bytes": sess.max_body_bytes,
            "session_id": sess.session_id,
            "session_dir": str(session_dir),
            "network_jsonl": str(sess.jsonl_path),
            "url": sess.page.url if sess.page else None,
            "proxy": proxy_server,
            "active": REG.active,
            "active_project": REG.active_project,
            "note": "Auth/profile are project-scoped: auth/<project>/<slot>.json + profiles/<project>/<slot>/. Dual-account: same project, slots a+b, never logout to switch. Proxy is optional (off by default); set CHROME_HOOK_PROXY or proxy= to enable.",
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
def browser_open_real(
    project: str = "",
    slot: str = "a",
    url: str = "",
    port: int = 9222,
    user_data_dir: str = "",
    fresh: bool = False,
    browser: str = "chrome",
    proxy: str = "",
) -> str:
    """Plan A · step 1 — spawn YOUR real browser with remote debugging so you can
    pass the challenge by hand, then attach with browser_attach(slot=..., cdp_url=...).

    This is the only reliable route for high-security bot-protected sites where
    a freshly launched / cold automated browser
    gets an unsolvable challenge even under patchright. The window is a genuine
    browser — solve the challenge once and it stays warm (cf_clearance persists in a
    dedicated, reused profile), then the MCP attaches over CDP and captures traffic.

    Args:
        project: Project id (isolates the dedicated profile dir).
        slot: Slot name (a/b/…). Each project+slot gets an isolated profile and CDP port.
        url: URL to open (the protected page). Optional.
        port: Optional remote debugging port override (auto-assigned per project+slot by default).
        user_data_dir: Override profile dir. Default REAL_CHROME_ROOT/<project>/<slot>[-browser].
        fresh: If True, wipe the dedicated profile first (lose warmed cf_clearance).
        browser: 'chrome' (default) or 'brave'. Brave's anti-fingerprinting often
            clears managed challenges where a cold Chrome profile cannot. The profile is kept
            per-browser and REUSED across runs so its settings/clearance persist.
        proxy: Optional HTTP(S) proxy. Empty = env CHROME_HOOK_PROXY if set, else
            direct. Pass "none" to force direct.

    NOTE: uses a SEPARATE profile from your everyday browser (a running browser locks
    its own profile and cannot expose CDP on it). On macOS the browser is launched
    from an isolated app-bundle clone ("Chrome Hook" / "Brave Hook", private bundle
    id) so it gets its own Dock icon and Cmd-Tab entry — your normal Chrome app is
    never activated, merged into, or quit by the automation window.
    """
    proj = REG.normalize_project(project if project and project.strip() else REG.active_project)
    name = REG.normalize_slot(slot)
    kind = (browser or "chrome").lower().strip()
    if kind not in ("chrome", "brave"):
        kind = "chrome"
    iso_bin = _ensure_isolated_app(kind)
    if iso_bin:
        _APP_CLONE_FAIL.pop(kind, None)
    binp = iso_bin or _browser_binary(kind)
    if not binp:
        return json.dumps({"ok": False, "error": f"{kind} browser binary not found"})

    # Distinct default port derived from stable hash of `project::slot` across a 10,000-port range
    # plus live-PID ownership verification (#12.2, #62.6).
    session_key = f"{proj}::{name}"
    if port == 9222:
        if proj == "default" and name == "a":
            port = 9222
        else:
            digest = hashlib.sha256(session_key.encode("utf-8")).hexdigest()
            port = 19230 + (int(digest[:8], 16) % 10000)

    # Per-browser dedicated profile; chrome keeps the original path for back-compat.
    default_prof = REAL_CHROME_ROOT / proj / (name if kind == "chrome" else f"{name}-{kind}")
    prof = (user_data_dir or "").strip() or str(default_prof)
    owner_marker = Path(prof) / ".holmes-cdp-owner.json"

    def _pid_is_alive(pid_val: int) -> bool:
        if pid_val <= 1:
            return False
        if sys.platform == "win32":
            try:
                import ctypes
                k32 = ctypes.windll.kernel32
                handle = k32.OpenProcess(0x1000, False, int(pid_val))
                if not handle:
                    return False
                try:
                    code = ctypes.c_ulong(0)
                    if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                        return code.value == 259  # STILL_ACTIVE
                    return False
                finally:
                    k32.CloseHandle(handle)
            except Exception:
                return False
        try:
            os.kill(pid_val, 0)
            return True
        except PermissionError:
            return True
        except Exception:
            return False

    def _port_owned_by_this_slot(check_port: int) -> bool:
        try:
            if not owner_marker.is_file():
                return False
            meta = json.loads(owner_marker.read_text(encoding="utf-8"))
            rec_pid = int(meta.get("pid") or 0)
            if not _pid_is_alive(rec_pid):
                try:
                    owner_marker.unlink(missing_ok=True)
                except Exception:
                    pass
                return False
            return (
                meta.get("project") == proj
                and meta.get("slot") == name
                and int(meta.get("port") or 0) == int(check_port)
            )
        except Exception:
            return False

    def _tcp_port_busy(check_port: int) -> bool:
        import socket as _sock
        with _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM) as s:
            s.settimeout(0.2)
            return s.connect_ex(("127.0.0.1", int(check_port))) == 0

    # If a live CDP endpoint answers on `port`, only reuse it when the profile marker proves
    # THIS `project::slot`'s live PID owns it; otherwise step to the next free port!
    for _step in range(64):
        if _cdp_alive(port):
            if _port_owned_by_this_slot(port):
                cdp_u = f"http://127.0.0.1:{int(port)}"
                return json.dumps(
                    {
                        "ok": True,
                        "reused": True,
                        "project": proj,
                        "slot": name,
                        "browser": kind,
                        "port": int(port),
                        "cdp_url": cdp_u,
                        "user_data_dir": prof,
                        "note": f"Reused existing debug browser for {session_key}. Attach via browser_attach(slot='{name}', cdp_url='{cdp_u}').",
                        **_isolated_app_note(kind),
                    },
                    ensure_ascii=False,
                )
            port += 1
        elif _tcp_port_busy(port):
            port += 1
        else:
            break
    if fresh and _profile_in_use(prof):
        return json.dumps(
            {
                "ok": False,
                "error": "profile_in_use",
                "user_data_dir": prof,
                "hint": "A process still holds this profile but CDP is not answering. "
                "Close that browser window (or kill the zombie process), then retry.",
            }
        )
    if fresh:
        try:
            shutil.rmtree(prof, ignore_errors=True)
        except Exception:
            pass
    Path(prof).mkdir(parents=True, exist_ok=True)

    proxy_server = _resolve_proxy(proxy)
    args = [
        binp,
        f"--remote-debugging-port={int(port)}",
        f"--user-data-dir={prof}",
        "--no-first-run",
        "--no-default-browser-check",
        "--use-mock-keychain",
        "--password-store=basic",
        "--disable-sync",
        "--window-size=1100,800",
    ]
    if proxy_server:
        args.append(f"--proxy-server={proxy_server}")
        args.append("--ignore-certificate-errors")
        args.append("--allow-insecure-localhost")
    if url and url.strip():
        args.append(url.strip())
    # Detach so the browser outlives this call. POSIX uses a new session;
    # Windows uses DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP.
    popen_kw: dict[str, Any] = dict(
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if IS_WINDOWS:
        popen_kw["creationflags"] = 0x00000008 | 0x00000200
    else:
        popen_kw["start_new_session"] = True
    try:
        proc = subprocess.Popen(args, **popen_kw)
    except Exception as e:
        return json.dumps({"ok": False, "error": f"spawn failed: {e}"})

    # Wait for CDP readiness: a hand-off to an existing instance (stale profile
    # lock) or a blocked debug flag exits silently and would otherwise leave
    # browser_attach hanging on a dead port.
    cdp_ok = False
    deadline = time.time() + 20
    while time.time() < deadline:
        if _cdp_alive(port):
            cdp_ok = True
            break
        if proc.poll() is not None:
            break
        time.sleep(0.5)

    cdp_url = f"http://127.0.0.1:{int(port)}"
    if not cdp_ok:
        return json.dumps(
            {
                "ok": False,
                "error": "cdp_not_ready",
                "project": proj,
                "slot": name,
                "pid": proc.pid,
                "port": int(port),
                "binary": binp,
                "user_data_dir": prof,
                "hint": "Browser spawned but the debug endpoint never answered. Usually a "
                "stale profile lock handed the launch to a zombie window — close every "
                "window of that profile, or retry with fresh=true (loses warmed state).",
                **_isolated_app_note(kind),
            },
            ensure_ascii=False,
        )
    _REAL_BROWSER_PIDS[session_key] = (proc.pid, int(port), prof)
    try:
        owner_marker.write_text(
            json.dumps({"pid": proc.pid, "project": proj, "slot": name, "port": int(port)}),
            encoding="utf-8",
        )
    except Exception:
        pass
    return json.dumps(
        {
            "ok": True,
            "project": proj,
            "slot": name,
            "browser": kind,
            "binary": binp,
            "pid": proc.pid,
            "port": int(port),
            "cdp_url": cdp_url,
            "user_data_dir": prof,
            "url": url or None,
            "proxy": proxy_server,
            **_isolated_app_note(kind),
            "next": f"Solve the challenge in the opened window, then call "
            f"browser_attach(project='{proj}', slot='{name}', cdp_url='{cdp_url}').",
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_attach(
    project: str = "",
    slot: str = "a",
    port: int = 9222,
    host: str = "127.0.0.1",
    cdp_url: str = "",
    capture_mode: str = "all",
    start_url: str = "",
) -> str:
    """Plan A · step 2 — attach the MCP to the real Chrome you passed the challenge in.

    Connects over CDP to the browser started by browser_open_real (or any Chrome
    launched with --remote-debugging-port) and takes over its live tab: full
    capture, multi-slot, request replay all work against the warm session. The real
    browser is never closed by browser_close (only disconnected) and its cookies are
    never overwritten with stale auth.

    Args:
        project: Project id (must match browser_open_real).
        slot: Slot name.
        port: Remote debugging port used in browser_open_real.
        host: Debug host (default 127.0.0.1).
        cdp_url: Full CDP URL; overrides host/port when set.
        capture_mode: 'all' (default) or 'api'.
        start_url: Optional URL to open in the attached browser after connecting.
    """
    endpoint = (cdp_url or "").strip() or f"http://{host}:{int(port)}"
    return browser_launch(
        project=project,
        slot=slot,
        cdp_url=endpoint,
        capture_mode=capture_mode,
        start_url=start_url,
        auto_restore=False,
    )


@mcp.tool()
@pw_thread
def browser_persist(slot: str = "", path: str = "") -> str:
    """Save cookies + localStorage for a slot (manual or called automatically on close).

    Args:
        slot: Slot name; empty = active.
        path: Optional extra path; always also writes auth/<project>/<slot>.json.
    """
    sess = REG.get(slot if slot else None)
    return json.dumps(_persist_session(sess, path=path), ensure_ascii=False)


@mcp.tool()
@pw_thread
def browser_restore(slot: str = "", path: str = "", start_url: str = "") -> str:
    """Restore cookies + localStorage into a live slot from disk backup.

    Args:
        slot: Slot name; empty = active.
        path: Optional storage_state JSON; default searches auth/<slot>.json etc.
        start_url: Optional URL to open after restore.
    """
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    info = _restore_session(sess, explicit=path, apply_local_storage=True)
    if start_url and start_url.strip():
        try:
            sess.page.goto(start_url.strip(), wait_until="domcontentloaded")
            sess.page.wait_for_timeout(1000)
            info["url"] = sess.page.url
        except Exception as e:
            info["start_url_error"] = str(e)
    elif sess.page:
        info["url"] = sess.page.url
    if sess.auto_save and info.get("restored"):
        info["persist"] = _persist_session(sess)
    return json.dumps(info, ensure_ascii=False, default=str)


def _terminate_real_browser(session_key: str) -> Optional[int]:
    rec = _REAL_BROWSER_PIDS.pop(session_key, None)
    if not rec:
        return None
    pid, _port, prof = rec
    try:
        owner_marker = Path(prof) / ".holmes-cdp-owner.json"
        if owner_marker.exists():
            owner_marker.unlink(missing_ok=True)
    except Exception:
        pass
    try:
        import signal
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=5)
        else:
            os.kill(pid, signal.SIGTERM)
        return pid
    except Exception:
        return None


def _close_one_session(sess: Session, persist: bool = True, close_real: bool = False) -> dict:
    was_launched = bool(sess.page is not None or sess.context is not None or sess.browser is not None)
    skey = REG.session_key(sess.project, sess.slot)
    info = {
        **_slot_meta(sess),
        "was_launched": was_launched,
        "session_dir": str(sess.session_dir) if sess.session_dir else None,
        "network_jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
        "events_memory": len(sess.network),
        "har_entries": len(sess.har_entries),
    }
    if persist and sess.auto_save and sess.page is not None:
        info["persist"] = _persist_session(sess)
    if sess.jsonl_path and was_launched:
        _append_jsonl(sess, {"ts": _utc(), "dir": "meta", "event": "session_end"})
    if sess.har_entries and sess.session_dir:
        har_path = str(sess.session_dir / "network.har")
        try:
            _write_har(sess, Path(har_path))
            info["har"] = har_path
        except Exception as e:
            info["har_error"] = str(e)
    _cleanup_slot(sess)
    _prune_old_session_dirs(sess.project, sess.slot)
    if close_real:
        killed_pid = _terminate_real_browser(skey)
        if killed_pid is not None:
            info["terminated_real_pid"] = killed_pid
    return {"ok": True, "closed": was_launched, **info}


@mcp.tool()
@pw_thread
def browser_close(
    slot: str = "",
    all_slots: bool = False,
    persist: bool = True,
    close_real: bool = False,
) -> str:
    """Close one slot (default active) or all slots in the active project. Auto-saves auth by default.

    Args:
        slot: Slot to close; empty = active slot (scoped to the active project).
        all_slots: If True, close every launched browser slot in the active project.
        persist: Save storage_state before close (default True if auto_save).
        close_real: Also terminate any detached browser_open_real process for the slot(s).
    """
    active_proj = REG.normalize_project(REG.active_project)
    if all_slots:
        proj = active_proj
        proj_prefix = f"{proj}::"
        results = []
        for skey in list(REG.sessions.keys()):
            if not skey.startswith(proj_prefix):
                continue
            sess_obj = REG.sessions.get(skey)
            if sess_obj is None:
                continue
            results.append(_close_one_session(sess_obj, persist=persist, close_real=close_real))
        if close_real:
            for skey in list(_REAL_BROWSER_PIDS.keys()):
                if not skey.startswith(proj_prefix):
                    continue
                killed = _terminate_real_browser(skey)
                if killed is not None:
                    results.append({"session_key": skey, "terminated_real_pid": killed, "closed": True})
        return json.dumps({"ok": True, "project": proj, "closed_all": True, "results": results})

    raw_slot = (slot or "").strip()
    if "::" in raw_slot:
        proj_part, slot_part = raw_slot.split("::", 1)
        if REG.normalize_project(proj_part) != active_proj:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"cross-project browser_close denied: active project is '{active_proj}'",
                }
            )
        skey = REG.session_key(active_proj, slot_part)
    else:
        skey = REG.session_key(active_proj, raw_slot if raw_slot else None)
    sess = REG.sessions.get(skey)
    if sess is None:
        killed_pid = _terminate_real_browser(skey) if close_real else None
        proj_p, slot_p = skey.split("::", 1)
        return json.dumps(
            {
                "ok": True,
                "closed": bool(killed_pid),
                "was_launched": False,
                "project": proj_p,
                "slot": slot_p,
                "session_key": skey,
                **({"terminated_real_pid": killed_pid} if killed_pid else {}),
            }
        )
    return json.dumps(_close_one_session(sess, persist=persist, close_real=close_real))


@mcp.tool()
@pw_thread
def browser_navigate(url: str, wait_ms: int = 2000, slot: str = "") -> str:
    """Navigate current page to URL.

    Args:
        url: Absolute URL.
        wait_ms: Extra wait after load (milliseconds, capped at 15000).
        slot: Browser slot (empty = active).
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    page.goto(url, wait_until="domcontentloaded", timeout=25000)
    capped_wait = max(0, min(int(wait_ms), 15000))
    if capped_wait > 0:
        page.wait_for_timeout(capped_wait)
    return json.dumps(
        {"ok": True, **_slot_meta(sess), "url": page.url, "title": page.title()}
    )


@mcp.tool()
@pw_thread
def browser_snapshot(max_text: int = 3000, slot: str = "") -> str:
    """Get page URL, title, visible text sample, and form inputs."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    inputs = page.eval_on_selector_all(
        "input, textarea, select, button",
        """els => els.slice(0, 80).map(e => ({
          tag: e.tagName.toLowerCase(),
          type: e.type || '',
          name: e.name || '',
          id: e.id || '',
          text: (e.type === 'password' ? (e.value ? '********' : '') : (e.innerText || e.value || e.placeholder || '')).trim().slice(0, 80),
          visible: !!(e.offsetParent || e.getClientRects().length)
        })).filter(x => x.visible || x.type === 'hidden')""",
    )
    links = page.eval_on_selector_all(
        "a[href]",
        """els => els.slice(0, 40).map(e => ({
          text: (e.innerText||'').trim().slice(0,60),
          href: e.href
        })).filter(x => x.text || /login|sign|register|account|order|book/i.test(x.href))""",
    )
    try:
        text = page.inner_text("body")[:max_text]
    except Exception:
        text = ""
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "url": page.url,
            "title": page.title(),
            "inputs": inputs,
            "links": links[:30],
            "text": text,
            "capture_mode": sess.capture_mode,
            "network_events": len(sess.network),
            "session_dir": str(sess.session_dir) if sess.session_dir else None,
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_snapshot_actions(
    slot: str = "",
    max_actions: int = 120,
    max_text: int = 2500,
) -> str:
    """Indexed DOM snapshot (jev-ultrafast port): one atomic read of every
    visible interactive element as short ids (e1, e2, …) with role/label/value,
    plus visible page text — the action table for browser_action().

    Replaces selector authoring: pick an id and call
    browser_action(action_id='e17', text=…). Ids refer to elements observed by
    THIS snapshot; any page change invalidates them (enforced again at act
    time). Select elements appear as one action per option, labeled 'X → Y'.

    Args:
        slot: Browser slot (empty = active).
        max_actions: Max real actions returned (scroll/wait always kept).
        max_text: Max visible text chars returned.
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    try:
        state = _jev_observe(sess, page)
    except Exception as e:
        return json.dumps({"ok": False, **_slot_meta(sess), "error": str(e)})
    if not state:
        return json.dumps(
            {"ok": False, **_slot_meta(sess), "error": "page_navigating", "hint": "retry"}
        )
    comp = _jev_compact(state, max_actions, max_text)
    _append_jsonl(
        sess,
        {
            "ts": _utc(),
            "dir": "act",
            "event": "snapshot_actions",
            "url": state.get("url"),
            "n_actions": len(state.get("actions") or []),
        },
    )
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            **comp,
            "hint": "browser_action(action_id='eN', text=…) — fill needs text (empty = clear); "
            "stale ids fail loudly, then re-snapshot",
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_action(
    action_id: str,
    text: str = "",
    slot: str = "",
    observe: bool = True,
) -> str:
    """Execute an indexed action from the last browser_snapshot_actions.

    jev-ultrafast act() port: re-validates page freshness plus element
    visibility/enablement/hit-testing immediately before input, so a stale id
    fails loudly instead of clicking the wrong node. The id must come from the
    most recent snapshot on this slot. Kinds: click / fill (text=, empty
    string clears) / select (pick the 'X → Y' option row) / scroll_down /
    scroll_up / wait.

    Args:
        action_id: Id from the snapshot table, e.g. 'e17' or 'scroll_down'.
        text: Text to type for fill actions (empty string clears the field).
        slot: Browser slot (empty = active).
        observe: Re-snapshot after acting and return the next action table
            (default True — one call per step). False → minimal result.
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    obs = sess._jev_obs
    if not obs:
        return json.dumps(
            {
                "ok": False,
                **_slot_meta(sess),
                "error": "no_snapshot",
                "hint": "call browser_snapshot_actions first",
            }
        )
    aid = (action_id or "").strip()
    action = next(
        (a for a in obs.get("actions") or [] if a.get("id") == aid), None
    )
    if not action:
        return json.dumps(
            {
                "ok": False,
                **_slot_meta(sess),
                "error": f"unknown_action_id:{aid}",
                "hint": "re-run browser_snapshot_actions",
            }
        )
    try:
        if not _jev_fresh(sess, page, action):
            return json.dumps(
                {
                    "ok": False,
                    **_slot_meta(sess),
                    "error": "page_changed_since_snapshot",
                    "hint": "re-run browser_snapshot_actions and pick a fresh id",
                }
            )
        url_before = page.url
        old_marker = obs.get("marker")
        res = _jev_act(sess, page, action, text)
        sess._jev_after_input = (
            None
            if action.get("kind") == "wait"
            else {"combobox": action.get("role") == "combobox"}
        )
        out = {
            "ok": True,
            **_slot_meta(sess),
            "executed": res.get("executed"),
            "kind": action.get("kind"),
            "label": str(action.get("label") or "")[:80],
            "url_before": url_before,
            "url": page.url,
        }
        # Record `act` evidence event BEFORE `_jev_observe` so an observation error on a
        # navigating page never hides an already-executed click/submit (#16.5).
        act_ev = {
            "id": str(uuid.uuid4()),
            "t": time.time(),
            "ts": _utc(),
            "dir": "act",
            "event": "action",
            "action_id": aid,
            "kind": out.get("kind"),
            "label": out.get("label"),
            "url_before": url_before,
            "url": page.url,
        }
        if action.get("kind") == "fill":
            if str(action.get("input_type") or "").lower() == "password":
                act_ev["text"] = "***REDACTED***"
            else:
                act_ev["text"] = _jev_mask_text(action.get("label"), text)
        _push_memory(sess, act_ev)
        _append_jsonl(sess, act_ev)

        if observe:
            try:
                state = _jev_observe(sess, page)
                if state:
                    out["page_changed"] = state.get("marker") != old_marker
                    out["next"] = _jev_compact(state)
                    out["url"] = state.get("url") or page.url
                else:
                    out["page_changed"] = True
                    out["next"] = None
                    out["hint"] = "page navigating — re-run browser_snapshot_actions"
            except Exception as oe:
                out["page_changed"] = True
                out["next"] = None
                out["observe_error"] = str(oe)
                out["hint"] = "action executed, post-action snapshot failed — re-run browser_snapshot_actions"
        return json.dumps(out, ensure_ascii=False)
    except Exception as e:
        return json.dumps({"ok": False, **_slot_meta(sess), "action_id": aid, "error": str(e)})


@mcp.tool()
@pw_thread
def browser_click(selector: str, timeout_ms: int = 10000, slot: str = "") -> str:
    """Click element by CSS or text selector (e.g. text=Sign In)."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    page.locator(selector).first.click(timeout=timeout_ms)
    page.wait_for_timeout(500)
    return json.dumps(
        {"ok": True, **_slot_meta(sess), "url": page.url, "title": page.title()}
    )


@mcp.tool()
@pw_thread
def browser_type(
    selector: str,
    text: str,
    clear: bool = True,
    submit: bool = False,
    slot: str = "",
) -> str:
    """Type into an input."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    loc = page.locator(selector).first
    if clear:
        loc.fill(text)
    else:
        loc.type(text)
    if submit:
        loc.press("Enter")
    return json.dumps({"ok": True, **_slot_meta(sess), "url": page.url})


@mcp.tool()
@pw_thread
def browser_press(key: str, slot: str = "") -> str:
    """Press a key (e.g. Enter, Escape, Tab)."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    page.keyboard.press(key)
    return json.dumps({"ok": True, **_slot_meta(sess), "key": key})


@mcp.tool()
@pw_thread
def browser_wait(ms: int = 1000, slot: str = "") -> str:
    """Wait for milliseconds (capped at 15000 ms to protect shared Playwright worker)."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    capped_ms = max(0, min(int(ms), 15000))
    page.wait_for_timeout(capped_ms)
    return json.dumps({"ok": True, **_slot_meta(sess), "waited_ms": capped_ms})


@mcp.tool()
@pw_thread
def browser_screenshot(path: str = "", slot: str = "") -> str:
    """Take screenshot. Saves under session dir if path empty."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    if not path:
        base = sess.session_dir or OUT_ROOT
        path = str(base / f"shot_{sess.slot}_{int(time.time())}.png")
    p = Path(path)
    ws_err = _check_allowed_workspace(p)
    if ws_err:
        return json.dumps({"ok": False, **_slot_meta(sess), "error": ws_err})
    p.parent.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(p), full_page=False, timeout=20000)
    return json.dumps(
        {"ok": True, **_slot_meta(sess), "path": str(p), "url": page.url}
    )


@mcp.tool()
@pw_thread
def browser_eval(
    js: str,
    slot: str = "",
    isolated_context: bool = False,
    timeout_ms: int = 20000,
) -> str:
    """Evaluate JavaScript in the page (main world by default so runtime JS hooks & globals work under patchright), bounded by timeout_ms."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    cap_ms = max(500, min(int(timeout_ms), 25000))
    js_trimmed = (js or "").strip()
    invoke_fn_syntax = bool(
        re.match(
            r"^(?:\(\s*)*(?:async\s+(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)|function\b|(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)",
            js_trimmed,
        )
    )
    wrapped_js = (
        f"(() => {{ "
        f"const __tm = (typeof window !== 'undefined' && window.__holmesOrigSetTimeout) || setTimeout; "
        f"const __inv = { 'true' if invoke_fn_syntax else 'false' }; "
        f"const __run = async () => {{ "
        f"const __r = (0, eval)({json.dumps(js)}); "
        f"return (__inv && typeof __r === 'function') ? await __r() : await __r; "
        f"}}; "
        f"return Promise.race(["
        f"__run(), "
        f"new Promise((_, rej) => __tm(() => rej(new Error('browser_eval timed out after {cap_ms}ms')), {cap_ms}))"
        f"]); }})()"
    )
    try:
        if DRIVER == "patchright":
            result = page.evaluate(wrapped_js, isolated_context=isolated_context)
        else:
            result = page.evaluate(wrapped_js)
    except Exception as e:
        return json.dumps(
            {"ok": False, **_slot_meta(sess), "error": str(e)},
            ensure_ascii=False,
        )
    try:
        page.wait_for_timeout(150)
    except Exception:
        pass
    try:
        return json.dumps(
            {"ok": True, **_slot_meta(sess), "result": result},
            ensure_ascii=False,
            default=str,
        )
    except Exception:
        return json.dumps(
            {"ok": True, **_slot_meta(sess), "result": str(result)}
        )


@mcp.tool()
@pw_thread
def browser_cookies_get(slot: str = "") -> str:
    """Get all cookies in the slot's browser context."""
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    assert sess.context
    cookies = sess.context.cookies()
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "count": len(cookies),
            "cookies": cookies,
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_cookies_set(cookies_json: str, slot: str = "") -> str:
    """Set cookies from a JSON array (Playwright cookie format)."""
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    assert sess.context
    cookies = json.loads(cookies_json)
    sess.context.add_cookies(cookies)
    return json.dumps({"ok": True, **_slot_meta(sess), "added": len(cookies)})


@mcp.tool()
@pw_thread
def browser_storage_save(path: str = "", slot: str = "") -> str:
    """Save storage state (cookies + localStorage) for a slot.

    Args:
        path: Optional extra path. Empty → auth/<slot>.json + profile backup.
        slot: Browser slot (empty = active).
    """
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    if path and path.strip():
        ws_err = _check_allowed_workspace(Path(path.strip()))
        if ws_err:
            return json.dumps({"ok": False, **_slot_meta(sess), "error": ws_err})
    return json.dumps(_persist_session(sess, path=path), ensure_ascii=False)


@mcp.tool()
@pw_thread
def browser_storage_load(path: str, slot: str = "") -> str:
    """Load storage state into the slot (non-persistent launch only).

    For dual-account prefer two slots (a/b) instead of load/switch.
    Persistent isolate_profile sessions should re-login in that profile.

    Args:
        path: Path from browser_storage_save.
        slot: Target slot.
    """
    sess = REG.get(slot if slot else None)
    ws_err = _check_allowed_workspace(Path(path))
    if ws_err:
        return json.dumps({"ok": False, "error": ws_err, "slot": sess.slot})
    if REG.playwright is None:
        return json.dumps({"ok": False, "error": "launch browser first", "slot": sess.slot})
    if sess.user_data_dir:
        return json.dumps(
            {
                "ok": False,
                "error": "storage_load not supported with isolate_profile/user_data_dir; "
                "use a separate slot for the other account instead.",
                "slot": sess.slot,
            }
        )
    try:
        if sess.context:
            sess.context.close()
    except Exception:
        pass
    if sess.browser is None:
        return json.dumps(
            {
                "ok": False,
                "error": "storage_load requires non-persistent launch (isolate_profile=false).",
                "slot": sess.slot,
            }
        )
    sess.context = sess.browser.new_context(
        storage_state=path,
        viewport={"width": 1280, "height": 900},
        **({} if DRIVER == "patchright" else {"user_agent": UA, "locale": "en-US"}),
    )
    sess.page = sess.context.new_page()
    sess.page.set_default_timeout(30000)
    sess._hooked_pages.clear()
    _apply_stealth(sess)
    _attach_hooks(sess, sess.page)
    try:
        sess.context.on("page", _make_on_new_page(sess))
    except Exception:
        pass
    sess.pages = [sess.page]
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "loaded": path,
            "url": sess.page.url,
        }
    )


@mcp.tool()
@pw_thread
def browser_network_dump(
    clear: bool = False,
    limit: int = 200,
    include_preview: bool = True,
    method: str = "",
    status_min: int = 0,
    status_max: int = 0,
    host: str = "",
    contains: str = "",
    compact: bool = False,
    redact: bool = False,
    slot: str = "",
) -> str:
    """Return captured network events for a slot, with structured search.

    Args:
        method: exact method filter, e.g. 'POST'.
        status_min/status_max: inclusive status range (0 = unbounded).
        host: substring match against the URL (case-insensitive).
        contains: substring match against url+postData+preview.
        compact: one line per event — `*` marks annotated (finding) events.
            Great for token-efficient triage before drilling into one event.
        redact: mask auth/cookie/token headers and JWT/bearer/secret-looking
            strings (safe for reports; bodies may still contain secrets).
        include_preview: False strips heavy fields (preview/postData/headers).

    Filters scan the in-memory ring; full on-disk history is reachable via
    browser_sitemap / browser_replay(event_id) / annotations.
    """
    sess = REG.get(slot if slot else None)
    m = (method or "").upper().strip()
    h = (host or "").lower().strip()
    q = (contains or "").lower()
    structured = bool(m or status_min or status_max or h or q)
    ann_ids = _annotated_ids(sess)

    def _match(ev: dict) -> bool:
        if structured and ev.get("dir") not in ("req", "resp"):
            return False
        if m and (ev.get("method") or "").upper() != m:
            return False
        st = ev.get("status") or 0
        if status_min and (not st or st < status_min):
            return False
        if status_max and (not st or st > status_max):
            return False
        if h and h not in (ev.get("url") or "").lower():
            return False
        if q:
            blob = json.dumps(
                {k: ev.get(k) for k in ("url", "postData", "preview")}, default=str
            ).lower()
            if q not in blob:
                return False
        return True

    hits = [ev for ev in sess.network if _match(ev)][-limit:]
    if clear:
        with sess._lock:
            sess.network.clear()

    def _redact_event(ev: dict) -> dict:
        ev = dict(ev)
        for k in ("headers", "requestHeaders"):
            if isinstance(ev.get(k), dict):
                ev[k] = _redact_headers(ev[k])
        for k in ("postData", "preview"):
            if ev.get(k):
                ev[k] = _redact_str(ev[k])
        return ev

    if compact:
        rows = []
        for ev in hits:
            mark = "*" if str(ev.get("id") or "") in ann_ids else " "
            u = (ev.get("url") or "").split("//", 1)[-1]
            st = ev.get("status")
            st = st if st is not None else "-"
            ms = ev.get("timeMs")
            ms = f"{ms}ms" if ms is not None else ""
            rows.append(
                f"{mark}{str(ev.get('id') or '')[:8]} {(ev.get('method') or ev.get('dir') or '-'):<7} "
                f"{str(st):<4} {ms:>7} {u[:150]}"
            )
        body_out: Any = rows
    else:
        if redact:
            hits = [_redact_event(ev) for ev in hits]
        if not include_preview:
            hits = [
                {k: v for k, v in ev.items() if k not in ("preview", "postData", "headers", "requestHeaders")}
                for ev in hits
            ]
        body_out = hits
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "count": len(hits),
            "total_memory": len(sess.network) if not clear else 0,
            "capture_mode": sess.capture_mode,
            "jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
            "session_dir": str(sess.session_dir) if sess.session_dir else None,
            "hits": body_out,
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
@pw_thread
def browser_network_set_filter(pattern: str, slot: str = "") -> str:
    """Set regex filter (only when capture_mode=api)."""
    sess = REG.get(slot if slot else None)
    sess.network_filter = re.compile(pattern, re.I)
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "pattern": pattern,
            "capture_mode": sess.capture_mode,
        }
    )


@mcp.tool()
@pw_thread
def browser_network_set_mode(
    capture_mode: str = "all",
    save_bodies: Optional[bool] = None,
    max_body_bytes: int = 0,
    slot: str = "",
) -> str:
    """Switch capture mode at runtime for a slot."""
    sess = REG.get(slot if slot else None)
    mode = (capture_mode or "all").lower().strip()
    if mode not in ("all", "api"):
        return json.dumps({"ok": False, "error": "capture_mode must be all|api"})
    sess.capture_mode = mode
    if mode == "all":
        sess.network_filter = ALL_FILTER
    else:
        sess.network_filter = API_FILTER
    if save_bodies is not None:
        sess.save_bodies = bool(save_bodies)
    if max_body_bytes and max_body_bytes > 0:
        sess.max_body_bytes = int(max_body_bytes)
    _append_jsonl(
        sess,
        {
            "ts": _utc(),
            "dir": "meta",
            "event": "set_mode",
            "capture_mode": sess.capture_mode,
            "save_bodies": sess.save_bodies,
            "max_body_bytes": sess.max_body_bytes,
        },
    )
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "capture_mode": sess.capture_mode,
            "save_bodies": sess.save_bodies,
            "max_body_bytes": sess.max_body_bytes,
        }
    )


@mcp.tool()
@pw_thread
def browser_export_har(path: str = "", with_annotations: bool = False, slot: str = "") -> str:
    """Export captured traffic as HAR 1.2 JSON for a slot.

    Args:
        with_annotations: embed `comment` fields on annotated entries (matched
            by event id) and write a sibling `<har>.annotations.json` sidecar.
    """
    sess = REG.get(slot if slot else None)
    if not path:
        if not sess.session_dir:
            path = str(OUT_ROOT / f"network_{sess.slot}_{int(time.time())}.har")
        else:
            path = str(sess.session_dir / "network.har")
    ws_err = _check_allowed_workspace(Path(path))
    if ws_err:
        return json.dumps({"ok": False, **_slot_meta(sess), "error": ws_err})
    anns = _load_annotations(sess) if with_annotations else []
    p = _write_har(sess, Path(path), annotations=anns)
    side = None
    if with_annotations:
        side = Path(path).with_name(Path(path).stem + ".annotations.json")
        try:
            side.write_text(
                json.dumps({"annotations": anns}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception:
            side = None
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "path": str(p),
            "annotations_sidecar": str(side) if side else None,
            "annotations": len(anns),
            "entries": len(sess.har_entries),
            "session_dir": str(sess.session_dir) if sess.session_dir else None,
            "jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
        }
    )


@mcp.tool()
@pw_thread
def browser_sitemap(max_routes: int = 300, slot: str = "") -> str:
    """Build a host→route sitemap from captured traffic (HuntProxy-style).

    Aggregates the FULL on-disk history (all session dirs of this project+slot)
    plus the current memory ring: methods, status codes, query-param names and
    request counts per route. Ideal first step after exploring a target.

    Args:
        max_routes: max routes listed per host (ranked by request count).
    """
    sess = REG.get(slot if slot else None)
    events = _load_jsonl_events(sess) or list(sess.network)
    seen_ids: set = set()
    tree: dict = {}
    total = 0
    for ev in events:
        if not isinstance(ev, dict) or ev.get("dir") != "resp":
            continue
        eid = str(ev.get("id") or "")
        if eid in seen_ids:
            continue
        seen_ids.add(eid)
        sp = urlsplit(ev.get("url") or "")
        if not sp.netloc:
            continue
        hname = sp.netloc.lower()
        node = tree.setdefault(hname, {}).setdefault(
            sp.path or "/",
            {"count": 0, "methods": {}, "statuses": {}, "params": set(), "last_ts": ""},
        )
        node["count"] += 1
        mth = (ev.get("method") or "?").upper()
        node["methods"][mth] = node["methods"].get(mth, 0) + 1
        st = str(ev.get("status") or "?")
        node["statuses"][st] = node["statuses"].get(st, 0) + 1
        for k, _v in parse_qsl(sp.query, keep_blank_values=True):
            node["params"].add(k)
        node["last_ts"] = ev.get("ts") or node["last_ts"]
        total += 1
    out_hosts: dict = {}
    for hname, routes in tree.items():
        ranked = sorted(routes.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        out_hosts[hname] = {
            "route_count": len(routes),
            "truncated": len(routes) > max_routes,
            "routes": [
                {
                    "path": rp,
                    "count": nd["count"],
                    "methods": nd["methods"],
                    "statuses": nd["statuses"],
                    "params": sorted(nd["params"])[:40],
                    "last_ts": nd["last_ts"],
                }
                for rp, nd in ranked[:max_routes]
            ],
        }
    hosts = sorted(out_hosts, key=lambda x: -sum(r["count"] for r in out_hosts[x]["routes"]))
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "resp_events": total,
            "host_count": len(out_hosts),
            "hosts": {h: out_hosts[h] for h in hosts},
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
@pw_thread
def browser_annotate(event_id: str = "", note: str = "", finding: bool = False, slot: str = "") -> str:
    """Attach notes/findings to captured events (HuntProxy-style evidence).

    - event_id + note → append an annotation (event_id may be an 8-char prefix)
    - event_id only   → show annotations for that event
    - neither         → list all annotations for this slot

    Findings ride along in browser_network_dump(compact) (`*` marker) and in
    browser_export_har(with_annotations) as entry comments.
    """
    sess = REG.get(slot if slot else None)
    p = _annotations_path(sess)
    if not p:
        return json.dumps(
            {"ok": False, "error": "no session_dir yet — launch the browser first"}
        )
    eid = (event_id or "").strip()
    if eid and (note or "").strip():
        ev = _find_event(sess, eid)
        rec = {
            "ts": _utc(),
            "event_id": (ev or {}).get("id") or eid,
            "finding": bool(finding),
            "note": note.strip(),
            "url": (ev or {}).get("url") or "",
            "method": (ev or {}).get("method") or "",
            "status": (ev or {}).get("status"),
            "slot": sess.slot,
        }
        with sess._lock:
            with open(p, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return json.dumps(
            {"ok": True, **_slot_meta(sess), "added": rec, "annotations_path": str(p)},
            ensure_ascii=False,
        )
    all_ann = _load_annotations(sess)
    if eid:
        all_ann = [a for a in all_ann if str(a.get("event_id") or "").startswith(eid)]
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "count": len(all_ann),
            "annotations": all_ann,
            "annotations_path": str(p),
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
@pw_thread
def browser_har_import(path: str, max_entries: int = 5000, slot: str = "") -> str:
    """Import a HAR 1.2 file (e.g. exported from Burp / HuntProxy) into this
    slot's history for search / replay / annotate.

    Imported events carry source='har-import', land in memory+jsonl (so
    browser_network_dump and browser_replay see them) but are NOT added to the
    HAR export buffer.

    Args:
        path: absolute path to the .har file.
        max_entries: safety cap (oldest entries are dropped beyond this).
    """
    sess = REG.get(slot if slot else None)
    p = Path(path).expanduser()
    ws_err = _check_allowed_workspace(p)
    if ws_err:
        return json.dumps({"ok": False, **_slot_meta(sess), "error": ws_err})
    if not p.exists():
        return json.dumps({"ok": False, "error": f"file not found: {p}"})
    try:
        har = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except Exception as e:
        return json.dumps({"ok": False, "error": f"invalid HAR json: {e}"})
    entries = (har.get("log") or {}).get("entries") or []
    if max_entries and len(entries) > max_entries:
        entries = entries[-max_entries:]
    imported = 0
    for ent in entries:
        try:
            req = ent.get("request") or {}
            resp = ent.get("response") or {}
            url = req.get("url") or ""
            if not url:
                continue
            cont = resp.get("content") or {}
            text = cont.get("text") or ""
            if cont.get("encoding") == "base64" and text:
                try:
                    text = base64.b64decode(text).decode("utf-8", "replace")[:4000]
                except Exception:
                    text = "[binary]"
            headers = {
                h.get("name", ""): h.get("value", "")
                for h in resp.get("headers") or []
                if isinstance(h, dict)
            }
            req_headers = {
                h.get("name", ""): h.get("value", "")
                for h in req.get("headers") or []
                if isinstance(h, dict)
            }
            post = ((req.get("postData") or {}).get("text")) or ""
            ev = {
                "id": "imp" + uuid.uuid4().hex[:12],
                "t": time.time(),
                "ts": _utc(),
                "dir": "resp",
                "source": "har-import",
                "status": resp.get("status") or 0,
                "url": url,
                "method": (req.get("method") or "GET").upper(),
                "resource": "",
                "headers": headers,
                "requestHeaders": req_headers,
                "postData": post[:8000],
                "preview": text[:8000],
                "bodyNote": "imported",
                "bodyFile": None,
                "timeMs": int(ent.get("time") or 0),
                "pageUrl": "",
                "slot": sess.slot,
            }
            _push_memory(sess, ev)
            _append_jsonl(sess, ev)
            imported += 1
        except Exception:
            continue
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "imported": imported,
            "source_entries": len((har.get("log") or {}).get("entries") or []),
            "har": str(p),
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_replay(
    event_id: str,
    url: str = "",
    method: str = "",
    body: str = "",
    headers_json: str = "{}",
    find: str = "",
    replace_with: str = "",
    diff_with: str = "",
    slot: str = "",
    resolve_only: bool = False,
) -> str:
    """Replay a captured request through the slot's live cookie jar
    (HuntProxy 'Reply' style) and diff against the original response.

    Build: method/url/headers/body from the captured event, then
      1) explicit url/method/body overrides,
      2) find→replace_with string replacement across url+body,
      3) headers_json merge.
    The captured Cookie header is dropped — cookies come from the slot's live
    jar (so replay follows re-auth). NOT byte-exact (browser stack); framing /
    HTTP-fingerprint tests belong to Burp / HuntProxy upstream.

    Args:
        event_id: captured event id (8-char prefix ok).
        find / replace_with: quick 'change id 123→124' style tweaks.
        diff_with: baseline event id; default = the replayed event itself.
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    ev = _find_event(sess, event_id)
    if not ev:
        return json.dumps(
            {"ok": False, "error": f"event '{event_id}' not found in memory/jsonl"}
        )
    if ev.get("dir") == "req":
        base = None
        for cand in list(sess.network) + _load_jsonl_events(sess):
            if (
                isinstance(cand, dict)
                and cand.get("dir") == "resp"
                and str(cand.get("reqId") or "") == str(ev.get("id") or "")
            ):
                base = cand
                break
        if base:
            ev = base

    r_url = (ev.get("url") or "").strip()
    r_method = (ev.get("method") or "GET").upper()
    r_body = ev.get("postData") or ""
    r_headers = _strip_replay_headers(ev.get("requestHeaders") or ev.get("headers") or {})

    if url.strip():
        r_url = url.strip()
    if method.strip():
        r_method = method.strip().upper()
    if body:
        r_body = body
    if find:
        r_url = r_url.replace(find, replace_with)
        r_body = r_body.replace(find, replace_with)
    try:
        extra = json.loads(headers_json or "{}")
    except Exception as e:
        return json.dumps({"ok": False, "error": f"headers_json invalid: {e}"})
    r_headers.update({str(k): str(v) for k, v in extra.items()})
    r_headers = _strip_replay_headers(r_headers)

    if resolve_only:
        return json.dumps(
            {
                "ok": True,
                "resolved_only": True,
                **_slot_meta(sess),
                "source_event": (ev or {}).get("id"),
                "resolved_event_id": str((ev or {}).get("id") or ""),
                "method": r_method,
                "effective_method": r_method,
                "url": r_url,
                "effective_url": r_url,
                "body_preview": r_body[:2048],
            },
            ensure_ascii=False,
        )

    started = time.time()
    try:
        resp = page.request.fetch(
            r_url,
            method=r_method,
            headers=r_headers,
            data=None if r_method in ("GET", "HEAD") else r_body,
            max_redirects=0,
        )
    except Exception as e:
        return json.dumps({"ok": False, "error": f"replay failed: {e}", "url": r_url})
    elapsed = int((time.time() - started) * 1000)
    try:
        new_text = resp.text()[:100_000]
    except Exception:
        new_text = ""

    base_ev = _find_event(sess, diff_with) if diff_with.strip() else ev
    diff = None
    if base_ev and base_ev.get("dir") == "resp":
        diff = _diff_describe(_event_resp_body(base_ev), new_text, base_ev.get("status"), resp.status)

    _log_tool_event(
        sess,
        "replay",
        {
            "source_event": (ev or {}).get("id"),
            "method": r_method,
            "url": r_url,
            "status": resp.status,
            "timeMs": elapsed,
            **_body_sig(new_text),
            "find": find or None,
            "replace_with": replace_with or None,
        },
    )
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "source_event": (ev or {}).get("id"),
            "request": {"method": r_method, "url": r_url, "headers": r_headers, "body": r_body[:8000]},
            "response": {"status": resp.status, "headers": dict(resp.headers), "timeMs": elapsed,
                         "body": new_text[:4000], **_body_sig(new_text)},
            "diff": diff,
            "note": "cookie header dropped; cookies come from the live slot jar",
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
@pw_thread
def browser_fuzz(
    event_id: str,
    param: str,
    payloads: str,
    delay_ms: int = 200,
    max_runs: int = 50,
    slot: str = "",
    resolve_only: bool = False,
) -> str:
    """Fuzz ONE parameter of a captured request through the slot's cookie jar.

    A baseline request re-sends the ORIGINAL value first; then each payload is
    substituted into whichever location contains `param` (URL query, JSON body
    key, or form body). Responses are grouped by (status, body hash); groups
    that differ from the baseline are flagged as anomalies.

    Runs sequentially on the Playwright thread (blocks other browser ops for
    ~runs×(delay+rtt) — keep max_runs modest).

    Args:
        event_id: captured event id (8-char prefix ok).
        param: parameter name to substitute.
        payloads: JSON array of strings, OR "@path/to/wordlist.txt" (one per line).
        delay_ms: sleep between requests (be polite; avoid rate limits).
        max_runs: hard cap, ≤100.
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    ev = _find_event(sess, event_id)
    if not ev or ev.get("dir") != "resp":
        return json.dumps({"ok": False, "error": f"resp event '{event_id}' not found"})
    r_url = ev.get("url") or ""
    r_method = (ev.get("method") or "GET").upper()
    r_body = ev.get("postData") or ""
    headers = _strip_replay_headers(ev.get("requestHeaders") or ev.get("headers") or {})
    original = _extract_param_value(r_url, r_body, param)
    if original is None:
        return json.dumps(
            {"ok": False, "error": f"param '{param}' not found in url query, JSON body, or form body"}
        )
    if resolve_only:
        return json.dumps(
            {
                "ok": True,
                "resolved_only": True,
                **_slot_meta(sess),
                "source_event": ev.get("id"),
                "resolved_event_id": str(ev.get("id") or ""),
                "method": r_method,
                "effective_method": r_method,
                "url": r_url,
                "effective_url": r_url,
                "param": param,
            },
            ensure_ascii=False,
        )
    if (payloads or "").strip().startswith("@"):
        wl = Path(payloads.strip()[1:]).expanduser()
        ws_err = _check_allowed_workspace(wl)
        if ws_err:
            return json.dumps({"ok": False, "error": ws_err})
        try:
            plist = [l.strip() for l in wl.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        except Exception as e:
            return json.dumps({"ok": False, "error": f"wordlist unreadable: {e}"})
    else:
        try:
            plist = json.loads(payloads)
            if not isinstance(plist, list):
                raise ValueError("payloads must be a JSON array")
            plist = [str(x) for x in plist]
        except Exception as e:
            return json.dumps({"ok": False, "error": f"payloads invalid: {e}"})
    max_runs = max(1, min(int(max_runs), 100))
    plist = plist[:max_runs]

    def _one(value: str, label: str) -> dict:
        u2, b2, _hit = _substitute_param(r_url, r_body, param, value)
        t0 = time.time()
        try:
            resp = page.request.fetch(
                u2, method=r_method, headers=headers,
                data=None if r_method in ("GET", "HEAD") else b2,
                max_redirects=0,
            )
        except Exception as e:
            return {"label": label, "value": value[:200], "error": str(e)}
        ms = int((time.time() - t0) * 1000)
        try:
            txt = resp.text()[:50_000]
        except Exception:
            txt = ""
        return {"label": label, "value": value[:200], "url": u2, "status": resp.status,
                "timeMs": ms, **_body_sig(txt), "excerpt": txt[:200]}

    runs = [_one(original, "BASELINE")]
    for i, pv in enumerate(plist):
        if delay_ms and i:
            time.sleep(min(delay_ms, 2000) / 1000.0)
        runs.append(_one(pv, f"run{i:03d}"))

    groups: dict = {}
    for r in runs:
        key = f"{r.get('status', 'ERR')}:{r.get('body_hash', 'ERR')}"
        groups.setdefault(key, {"labels": [], "sample": r})
        groups[key]["labels"].append(r["label"])
    baseline_key = f"{runs[0].get('status', 'ERR')}:{runs[0].get('body_hash', 'ERR')}"
    anomalies = {k: v for k, v in groups.items() if k != baseline_key}
    _log_tool_event(
        sess,
        "fuzz",
        {
            "source_event": ev.get("id"),
            "param": param,
            "runs": len(runs),
            "groups": {k: len(v["labels"]) for k, v in groups.items()},
            "anomaly_keys": list(anomalies),
        },
    )
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "source_event": ev.get("id"),
            "param": param,
            "baseline": runs[0],
            "baseline_key": baseline_key,
            "groups": {
                k: {"labels": v["labels"][:50], "count": len(v["labels"]),
                    "status": v["sample"].get("status"), "body_len": v["sample"].get("body_len")}
                for k, v in groups.items()
            },
            "anomalies": {
                k: {"labels": v["labels"][:50], "sample": v["sample"]}
                for k, v in anomalies.items()
            },
            "runs": runs[:100],
            "note": "grouped by status+body hash; anomalies differ from BASELINE",
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
@pw_thread
def browser_request_dual(
    url: str,
    method: str = "GET",
    body: str = "",
    headers_json: str = "{}",
    slot_a: str = "a",
    slot_b: str = "b",
) -> str:
    """Send the same request through TWO account slots and diff the responses.

    The one-shot workhorse for IDOR/BOLA dual-account checks: each slot uses
    its own cookie jar, no logout switching. Requires both slots launched
    (browser_launch(project=..., slot='a'/'b')).

    Args:
        slot_a / slot_b: slot names, e.g. 'a' and 'b'.
    """
    try:
        headers = json.loads(headers_json or "{}")
    except Exception as e:
        return json.dumps({"ok": False, "error": f"headers_json invalid: {e}"})
    headers = {str(k): str(v) for k, v in headers.items()}
    method_u = (method or "GET").upper()
    out: dict = {}
    sess_a = None
    for tag, sname in (("a", slot_a), ("b", slot_b)):
        try:
            sess = REG.get(sname)
            if tag == "a":
                sess_a = sess
            page = _ensure_page(sess)
        except Exception as e:
            out[tag] = {"ok": False, "error": str(e), "slot": sname}
            continue
        t0 = time.time()
        try:
            if method_u == "POST":
                h = dict(headers)
                if "content-type" not in {k.lower() for k in h}:
                    h.setdefault("Content-Type", "application/json")
                r = page.request.post(url, data=body or "{}", headers=h, max_redirects=0)
            elif method_u == "PUT":
                r = page.request.put(url, data=body or "{}", headers=headers, max_redirects=0)
            elif method_u == "DELETE":
                r = page.request.delete(url, headers=headers, max_redirects=0)
            else:
                r = page.request.get(url, headers=headers, max_redirects=0)
        except Exception as e:
            out[tag] = {"ok": False, "error": str(e), **_slot_meta(sess)}
            continue
        ms = int((time.time() - t0) * 1000)
        try:
            txt = r.text()[:50_000]
        except Exception:
            txt = ""
        out[tag] = {"ok": True, **_slot_meta(sess), "status": r.status,
                    "timeMs": ms, **_body_sig(txt), "body": txt[:4000]}
    diff = None
    if out.get("a", {}).get("ok") and out.get("b", {}).get("ok"):
        diff = _diff_describe(
            out["a"].get("body") or "", out["b"].get("body") or "",
            out["a"].get("status"), out["b"].get("status"),
        )
    try:
        if sess_a is not None:
            _log_tool_event(
                sess_a, "dual",
                {"method": method_u, "url": url, "slot_a": slot_a, "slot_b": slot_b,
                 "status_a": out.get("a", {}).get("status"), "status_b": out.get("b", {}).get("status"),
                 "body_same": (diff or {}).get("body", {}).get("same")},
            )
    except Exception:
        pass
    any_ok = bool(out.get("a", {}).get("ok") or out.get("b", {}).get("ok"))
    return json.dumps(
        {"ok": any_ok, "url": url, "method": method_u, "slots": out, "diff": diff},
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
@pw_thread
def browser_request(
    url: str,
    method: str = "GET",
    body: str = "",
    headers_json: str = "{}",
    slot: str = "",
) -> str:
    """HTTP request through a slot's cookie jar (ideal for dual-account IDOR).

    Args:
        url: Absolute URL.
        method: GET/POST/PUT/DELETE.
        body: Request body.
        headers_json: Extra headers JSON object.
        slot: Which account's cookies — 'a' or 'b'.
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    headers = json.loads(headers_json or "{}")
    method = method.upper()
    if method == "POST":
        if "content-type" not in {k.lower() for k in headers}:
            headers["Content-Type"] = "application/json"
        resp = page.request.post(url, data=body or "{}", headers=headers, max_redirects=0)
    elif method == "PUT":
        resp = page.request.put(url, data=body or "{}", headers=headers, max_redirects=0)
    elif method == "DELETE":
        resp = page.request.delete(url, headers=headers, max_redirects=0)
    else:
        resp = page.request.get(url, headers=headers, max_redirects=0)
    text = ""
    try:
        text = resp.text()[:8000]
    except Exception:
        pass
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "status": resp.status,
            "url": resp.url,
            "headers": dict(resp.headers),
            "body": text,
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_status(slot: str = "", all_slots: bool = False) -> str:
    """Return browser/capture status for one slot or all.

    Args:
        slot: Slot name; empty = active.
        all_slots: If True, return every slot.
    """
    if all_slots:
        return browser_sessions()
    sess = REG.get(slot if slot else None, create=True)
    return json.dumps(
        {"ok": True, "active_default": REG.active, **_status_dict(sess)},
        ensure_ascii=False,
    )


if __name__ == "__main__":
    mcp.run(transport="stdio")
