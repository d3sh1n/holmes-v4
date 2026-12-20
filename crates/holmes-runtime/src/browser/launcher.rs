//! Zero-Keyring Chromium process launcher & per-Case `BrowserManager` (`#93`).
//!
//! Guarantees:
//! 1. Single canonical [`BrowserLauncher::build_headless_args`] unconditionally injects
//!    `--use-mock-keychain`, `--password-store=basic`, `--disable-sync`, `--no-first-run`,
//!    `--no-default-browser-check`, `--disable-background-networking`, `--disable-dev-shm-usage`,
//!    `--remote-debugging-port=0`, `--proxy-server=<egress_proxy_url>`, and
//!    `--proxy-bypass-list=<-loopback>`.
//! 2. Subprocess environment starts from `.env_clear()` + [`BrowserLauncher::build_sanitized_env`],
//!    physically severing `DBUS_SESSION_BUS_ADDRESS`, `GNOME_KEYRING_CONTROL`, `SSH_AUTH_SOCK`,
//!    and host API keys.
//! 3. One shared headless Chromium process per Case multiplexed via `BrowserContext` slots,
//!    deterministically torn down in `< 3s` on Case stop or deletion (`#79.1`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use holmes_kernel::CaseStore;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use uuid::Uuid;

use crate::browser::cdp::CdpClient;
use crate::browser::installer::{
    is_inside_case_workspace, locate_managed_or_system_browser_binary,
};
use crate::browser::slot::{BrowserSlot, BrowserSlotSummary};
use crate::{Result, RuntimeError};

/// Mandatory zero-keyring & headless isolation flags verified by `browser_doctor` and static tests.
pub const ZERO_KEYRING_MANDATORY_FLAGS: &[&str] = &[
    "--headless=new",
    "--use-mock-keychain",
    "--password-store=basic",
    "--disable-sync",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-dev-shm-usage",
];

const FORBIDDEN_EXTRA_ARG_PREFIXES: &[&str] = &[
    "--proxy-server",
    "--proxy-bypass-list",
    "--user-data-dir",
    "--password-store",
    "--use-mock-keychain",
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--load-extension",
    "--disable-extensions-except",
];

fn should_enable_no_sandbox() -> bool {
    std::env::var("HOLMES_CHROME_NO_SANDBOX")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        || {
            #[cfg(unix)]
            {
                unsafe { libc::geteuid() == 0 }
            }
            #[cfg(not(unix))]
            {
                false
            }
        }
}

pub struct BrowserLauncher;

impl BrowserLauncher {
    /// Canonical headless argument builder enforcing Zero-Keyring isolation and mandatory
    /// `EgressProxy` routing (`<-loopback>`).
    pub fn build_headless_args(
        egress_proxy_url: &str,
        profile_dir: &Path,
        extra_args: &[String],
    ) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "--headless=new".into(),
            "--use-mock-keychain".into(),
            "--password-store=basic".into(),
            "--disable-sync".into(),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-background-networking".into(),
            "--disable-component-update".into(),
            "--disable-default-apps".into(),
            "--disable-domain-reliability".into(),
            "--disable-client-side-phishing-detection".into(),
            "--disable-breakpad".into(),
            "--metrics-recording-only".into(),
            "--disable-features=AutofillServerCommunication,OptimizationHints,MediaRouter,DialMediaRouteProvider,CertificateTransparencyComponentUpdater,Translate,SearchEnginePreconnector,PreconnectToSearch,NetworkTimeServiceQuerying".into(),
            "--disable-dev-shm-usage".into(),
            "--disable-gpu".into(),
            "--disable-extensions".into(),
            "--disable-popup-blocking".into(),
            "--ignore-certificate-errors".into(),
            "--window-size=1280,800".into(),
            "--remote-debugging-port=0".into(),
            format!("--proxy-server={egress_proxy_url}"),
            "--proxy-bypass-list=<-loopback>".into(),
            format!("--user-data-dir={}", profile_dir.display()),
        ];

        if should_enable_no_sandbox() {
            args.push("--no-sandbox".into());
        }

        for raw in extra_args {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if FORBIDDEN_EXTRA_ARG_PREFIXES
                .iter()
                .any(|p| lower == *p || lower.starts_with(&format!("{p}=")))
            {
                continue;
            }
            args.push(trimmed.to_string());
        }

        args
    }

    /// Headed desktop argument builder for optional local `browser_open_real` — still enforces
    /// `--use-mock-keychain`, `--password-store=basic`, and `EgressProxy` routing!
    pub fn build_headed_real_args(egress_proxy_url: &str, profile_dir: &Path) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "--use-mock-keychain".into(),
            "--password-store=basic".into(),
            "--disable-sync".into(),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-background-networking".into(),
            "--disable-component-update".into(),
            "--disable-default-apps".into(),
            "--disable-domain-reliability".into(),
            "--disable-client-side-phishing-detection".into(),
            "--disable-breakpad".into(),
            "--metrics-recording-only".into(),
            "--disable-features=AutofillServerCommunication,OptimizationHints,MediaRouter,DialMediaRouteProvider,CertificateTransparencyComponentUpdater,Translate,SearchEnginePreconnector,PreconnectToSearch,NetworkTimeServiceQuerying".into(),
            "--disable-dev-shm-usage".into(),
            "--disable-extensions".into(),
            "--ignore-certificate-errors".into(),
            "--window-size=1280,840".into(),
            "--remote-debugging-port=0".into(),
            format!("--proxy-server={egress_proxy_url}"),
            "--proxy-bypass-list=<-loopback>".into(),
            format!("--user-data-dir={}", profile_dir.display()),
        ];
        if should_enable_no_sandbox() {
            args.push("--no-sandbox".into());
        }
        args
    }

    /// Construct the minimal clean environment passed after `.env_clear()`, stripping
    /// `DBUS_SESSION_BUS_ADDRESS`, `GNOME_KEYRING_CONTROL`, `SSH_AUTH_SOCK`, and host secrets.
    pub fn build_sanitized_env(isolated_dir: &Path) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        let dir_str = isolated_dir.to_string_lossy().into_owned();
        env.insert(
            "PATH".into(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        );
        env.insert("HOME".into(), dir_str.clone());
        env.insert("TMPDIR".into(), dir_str.clone());
        env.insert("TMP".into(), dir_str.clone());
        env.insert("TEMP".into(), dir_str.clone());
        env.insert("XDG_CONFIG_HOME".into(), dir_str.clone());
        env.insert("XDG_CACHE_HOME".into(), dir_str.clone());
        env.insert("XDG_RUNTIME_DIR".into(), dir_str.clone());
        env.insert("LANG".into(), "C.UTF-8".into());
        env.insert("CHROME_HEADLESS".into(), "1".into());

        #[cfg(windows)]
        {
            for win_key in ["SystemRoot", "WINDIR", "PATHEXT", "COMSPEC"] {
                if let Ok(val) = std::env::var(win_key) {
                    env.insert(win_key.into(), val);
                }
            }
            env.insert("USERPROFILE".into(), dir_str.clone());
            env.insert("LOCALAPPDATA".into(), dir_str);
        }

        env
    }

    /// Spawn an isolated Chromium child process and wait for its `ws://127.0.0.1:<port>/...`
    /// CDP WebSocket endpoint.
    pub async fn spawn_process(
        binary_path: &Path,
        egress_proxy_url: &str,
        headed: bool,
        extra_args: &[String],
    ) -> Result<SpawnedBrowserProcess> {
        if is_inside_case_workspace(binary_path) {
            return Err(RuntimeError::Denied(format!(
                "refusing to execute browser binary inside Case workspace ('{}') (#30)",
                binary_path.display()
            )));
        }
        if !binary_path.is_file() {
            return Err(RuntimeError::Sandbox(format!(
                "browser binary not found at '{}'",
                binary_path.display()
            )));
        }

        let profile_dir = std::env::temp_dir().join(format!(
            "holmes-cdp-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        fs::create_dir_all(&profile_dir)?;

        let mut env_map = Self::build_sanitized_env(&profile_dir);
        if headed {
            env_map.remove("CHROME_HEADLESS");
            for gui_key in ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"] {
                if let Ok(v) = std::env::var(gui_key)
                    && !v.trim().is_empty()
                {
                    env_map.insert(gui_key.into(), v);
                }
            }
        }

        let args = if headed {
            Self::build_headed_real_args(egress_proxy_url, &profile_dir)
        } else {
            Self::build_headless_args(egress_proxy_url, &profile_dir, extra_args)
        };

        let mut cmd = Command::new(binary_path);
        cmd.env_clear()
            .envs(&env_map)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|e| {
            let _ = fs::remove_dir_all(&profile_dir);
            RuntimeError::Sandbox(format!(
                "failed to spawn browser '{}': {e}",
                binary_path.display()
            ))
        })?;
        let pid = child.id();
        let stderr = child.stderr.take().ok_or_else(|| {
            RuntimeError::Sandbox("failed to capture browser stderr for CDP discovery".into())
        })?;

        let (ws_tx, ws_rx) = tokio::sync::oneshot::channel::<std::result::Result<String, String>>();
        let prof_for_port = profile_dir.clone();
        let stderr_drain = tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            let mut tx_opt = Some(ws_tx);
            let mut recent_err = Vec::new();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(idx) = line.find("DevTools listening on ") {
                    let ws = line[idx + "DevTools listening on ".len()..]
                        .trim()
                        .to_string();
                    if let Some(tx) = tx_opt.take() {
                        let _ = tx.send(Ok(ws));
                    }
                } else if tx_opt.is_some() && recent_err.len() < 12 {
                    recent_err.push(line);
                }
            }
            if let Some(tx) = tx_opt.take() {
                // Fallback: inspect `<profile_dir>/DevToolsActivePort` if stderr didn't flush it.
                if let Ok(port_file) = fs::read_to_string(prof_for_port.join("DevToolsActivePort"))
                {
                    let mut it = port_file.lines();
                    if let (Some(p), Some(path)) = (it.next(), it.next())
                        && let Ok(port_num) = p.trim().parse::<u16>()
                    {
                        let _ = tx.send(Ok(format!("ws://127.0.0.1:{port_num}{}", path.trim())));
                        return;
                    }
                }
                let _ = tx.send(Err(recent_err.join(" | ")));
            }
        });

        let ws_url = match tokio::time::timeout(Duration::from_secs(15), ws_rx).await {
            Ok(Ok(Ok(url))) => url,
            Ok(Ok(Err(stderr_tail))) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                stderr_drain.abort();
                let _ = fs::remove_dir_all(&profile_dir);
                return Err(RuntimeError::Sandbox(format!(
                    "browser exited before publishing CDP endpoint: {stderr_tail}"
                )));
            }
            _ => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                stderr_drain.abort();
                let _ = fs::remove_dir_all(&profile_dir);
                return Err(RuntimeError::Sandbox(
                    "timed out waiting for Chromium CDP WebSocket endpoint".into(),
                ));
            }
        };

        let cdp = match CdpClient::connect(&ws_url).await {
            Ok(c) => c,
            Err(err) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                stderr_drain.abort();
                let _ = fs::remove_dir_all(&profile_dir);
                return Err(err);
            }
        };

        Ok(SpawnedBrowserProcess {
            cdp,
            child: Some(child),
            pid,
            profile_dir: Some(profile_dir),
            stderr_drain: Some(stderr_drain),
            egress_proxy_url: egress_proxy_url.to_string(),
        })
    }
}

pub struct SpawnedBrowserProcess {
    pub cdp: CdpClient,
    child: Option<Child>,
    pid: Option<u32>,
    profile_dir: Option<PathBuf>,
    stderr_drain: Option<tokio::task::JoinHandle<()>>,
    pub egress_proxy_url: String,
}

impl SpawnedBrowserProcess {
    pub fn from_external_cdp(cdp: CdpClient, egress_proxy_url: String) -> Self {
        Self {
            cdp,
            child: None,
            pid: None,
            profile_dir: None,
            stderr_drain: None,
            egress_proxy_url,
        }
    }

    pub fn is_alive(&self) -> bool {
        self.cdp.is_alive()
    }

    /// Deterministically terminate the browser process and delete its temporary profile within `< 3s`.
    pub async fn shutdown(&mut self) {
        if self.cdp.is_alive() {
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                self.cdp.call("Browser.close", serde_json::json!({}), None),
            )
            .await;
        }
        self.cdp.shutdown();

        #[cfg(unix)]
        if let Some(pid) = self.pid {
            unsafe {
                let _ = libc::kill(-(pid as i32), libc::SIGTERM);
            }
        }

        if let Some(ref mut child) = self.child {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(1500), child.wait()).await;
        }

        #[cfg(unix)]
        if let Some(pid) = self.pid {
            unsafe {
                let _ = libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }

        if let Some(h) = self.stderr_drain.take() {
            h.abort();
        }
        if let Some(dir) = self.profile_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Per-Case browser orchestrator sharing 1 headless Chromium process across isolated `BrowserContext` slots.
pub struct BrowserManager {
    store: CaseStore,
    shared_headless: tokio::sync::Mutex<Option<SpawnedBrowserProcess>>,
    dedicated_processes: tokio::sync::Mutex<BTreeMap<String, SpawnedBrowserProcess>>,
    slots: tokio::sync::RwLock<BTreeMap<String, Arc<BrowserSlot>>>,
    test_cdp_endpoint: Mutex<Option<String>>,
    ephemeral_poc: std::sync::RwLock<Option<Arc<crate::broker::EphemeralPocRegistry>>>,
}

impl BrowserManager {
    pub fn new(store: CaseStore) -> Self {
        Self {
            store,
            shared_headless: tokio::sync::Mutex::new(None),
            dedicated_processes: tokio::sync::Mutex::new(BTreeMap::new()),
            slots: tokio::sync::RwLock::new(BTreeMap::new()),
            test_cdp_endpoint: Mutex::new(None),
            ephemeral_poc: std::sync::RwLock::new(None),
        }
    }

    pub fn set_ephemeral_poc_registry(&self, reg: Arc<crate::broker::EphemeralPocRegistry>) {
        if let Ok(mut g) = self.ephemeral_poc.write() {
            *g = Some(reg);
        }
    }

    fn current_ephemeral_poc(&self) -> Option<Arc<crate::broker::EphemeralPocRegistry>> {
        self.ephemeral_poc.read().ok().and_then(|g| g.clone())
    }

    /// Inject a deterministic loopback mock CDP WebSocket URL for unit/integration tests so zero
    /// OS browser processes need to be spawned.
    pub fn set_test_cdp_endpoint(&self, ws_url: Option<String>) {
        *self
            .test_cdp_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ws_url;
    }

    pub fn test_cdp_endpoint(&self) -> Option<String> {
        self.test_cdp_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn platform_root(&self) -> Option<PathBuf> {
        self.store.directory().parent().map(Path::to_path_buf)
    }

    /// Ensure the Case's shared headless CDP connection is alive and bound to `egress_proxy_url`.
    pub async fn ensure_shared_cdp(&self, egress_proxy_url: &str) -> Result<CdpClient> {
        let mut guard = self.shared_headless.lock().await;
        if let Some(ref mut existing) = *guard {
            if existing.is_alive() && existing.egress_proxy_url == egress_proxy_url {
                return Ok(existing.cdp.clone());
            }
            existing.shutdown().await;
            *guard = None;
        }

        if let Some(mock_ws) = self.test_cdp_endpoint() {
            let cdp = CdpClient::connect(&mock_ws).await?;
            *guard = Some(SpawnedBrowserProcess::from_external_cdp(
                cdp.clone(),
                egress_proxy_url.to_string(),
            ));
            return Ok(cdp);
        }

        let root = self.platform_root();
        let Some(bin) = locate_managed_or_system_browser_binary(root.as_deref()) else {
            return Err(RuntimeError::Sandbox(
                "no headless browser binary installed on host (run `holmes browser install` to provision standalone Chrome for Testing)".into(),
            ));
        };

        let proc = BrowserLauncher::spawn_process(&bin, egress_proxy_url, false, &[]).await?;
        let cdp = proc.cdp.clone();
        *guard = Some(proc);
        Ok(cdp)
    }

    /// Get or create a named persistent slot (`worker-1`, `worker-1-b`, `operator`, etc.).
    pub async fn get_or_create_slot(
        &self,
        slot_name: &str,
        egress_proxy_url: &str,
    ) -> Result<Arc<BrowserSlot>> {
        let clean = sanitize_slot_name(slot_name);
        {
            let rguard = self.slots.read().await;
            if let Some(existing) = rguard.get(&clean)
                && existing.is_alive()
            {
                return Ok(Arc::clone(existing));
            }
        }

        let cdp = self.ensure_shared_cdp(egress_proxy_url).await?;
        let slot = BrowserSlot::create_isolated(
            clean.clone(),
            cdp,
            self.store.clone(),
            egress_proxy_url,
            BTreeMap::new(),
        )
        .await?;
        if let Some(reg) = self.current_ephemeral_poc() {
            slot.bind_ephemeral_poc_registry(reg);
        }
        let arc_slot = Arc::new(slot);

        let mut wguard = self.slots.write().await;
        if let Some(raced) = wguard.get(&clean)
            && raced.is_alive()
        {
            let _ = arc_slot.close().await;
            return Ok(Arc::clone(raced));
        }
        wguard.insert(clean, Arc::clone(&arc_slot));
        Ok(arc_slot)
    }

    /// Spawn a local headed real-browser slot (`browser_open_real`) still isolated by
    /// `--use-mock-keychain`, `--password-store=basic`, and `EgressProxy`.
    pub async fn open_real_slot(
        &self,
        slot_name: &str,
        egress_proxy_url: &str,
    ) -> Result<Arc<BrowserSlot>> {
        let clean = sanitize_slot_name(slot_name);
        let _ = self.close_slot(&clean).await;

        let cdp = if let Some(mock_ws) = self.test_cdp_endpoint() {
            CdpClient::connect(&mock_ws).await?
        } else {
            let root = self.platform_root();
            let Some(bin) = locate_managed_or_system_browser_binary(root.as_deref()) else {
                return Err(RuntimeError::Sandbox(
                    "no browser binary installed on host (run `holmes browser install`)".into(),
                ));
            };
            let proc = BrowserLauncher::spawn_process(&bin, egress_proxy_url, true, &[]).await?;
            let client = proc.cdp.clone();
            self.dedicated_processes
                .lock()
                .await
                .insert(clean.clone(), proc);
            client
        };

        let slot = BrowserSlot::create_isolated(
            clean.clone(),
            cdp,
            self.store.clone(),
            egress_proxy_url,
            BTreeMap::new(),
        )
        .await?;
        if let Some(reg) = self.current_ephemeral_poc() {
            slot.bind_ephemeral_poc_registry(reg);
        }
        let arc_slot = Arc::new(slot);
        self.slots
            .write()
            .await
            .insert(clean, Arc::clone(&arc_slot));
        Ok(arc_slot)
    }

    /// Attach a slot to a loopback `ws://127.0.0.1:<port>/...` or `http://127.0.0.1:<port>` CDP endpoint.
    pub async fn attach_external_slot(
        &self,
        slot_name: &str,
        cdp_url: &str,
        egress_proxy_url: &str,
    ) -> Result<Arc<BrowserSlot>> {
        let clean = sanitize_slot_name(slot_name);
        let ws_endpoint = resolve_loopback_cdp_ws_url(cdp_url).await?;
        let _ = self.close_slot(&clean).await;

        let cdp = CdpClient::connect(&ws_endpoint).await?;
        let slot = BrowserSlot::attach_or_create_on_external(
            clean.clone(),
            cdp.clone(),
            self.store.clone(),
            egress_proxy_url,
        )
        .await?;
        if let Some(reg) = self.current_ephemeral_poc() {
            slot.bind_ephemeral_poc_registry(reg);
        }
        self.dedicated_processes.lock().await.insert(
            clean.clone(),
            SpawnedBrowserProcess::from_external_cdp(cdp, egress_proxy_url.to_string()),
        );
        let arc_slot = Arc::new(slot);
        self.slots
            .write()
            .await
            .insert(clean, Arc::clone(&arc_slot));
        Ok(arc_slot)
    }

    /// Create an ephemeral `BrowserContext` slot (not registered in the persistent slot table)
    /// for one-shot `browser_render` or `VerificationSpec::BrowserCheck` execution.
    pub async fn create_ephemeral_slot(
        &self,
        label: &str,
        egress_proxy_url: &str,
        origin_pinned_headers: BTreeMap<String, BTreeMap<String, String>>,
    ) -> Result<BrowserSlot> {
        let cdp = self.ensure_shared_cdp(egress_proxy_url).await?;
        let slot = BrowserSlot::create_isolated(
            label.to_string(),
            cdp,
            self.store.clone(),
            egress_proxy_url,
            origin_pinned_headers,
        )
        .await?;
        if let Some(reg) = self.current_ephemeral_poc() {
            slot.bind_ephemeral_poc_registry(reg);
        }
        Ok(slot)
    }

    pub async fn get_slot(&self, slot_name: &str) -> Option<Arc<BrowserSlot>> {
        let clean = sanitize_slot_name(slot_name);
        let guard = self.slots.read().await;
        guard.get(&clean).filter(|s| s.is_alive()).cloned()
    }

    pub async fn list_slots(&self) -> Vec<BrowserSlotSummary> {
        let slots_vec: Vec<Arc<BrowserSlot>> = {
            let guard = self.slots.read().await;
            guard.values().filter(|s| s.is_alive()).cloned().collect()
        };
        let mut out = Vec::with_capacity(slots_vec.len());
        for s in slots_vec {
            out.push(s.summary().await);
        }
        out
    }

    pub async fn close_slot(&self, slot_name: &str) -> bool {
        let clean = sanitize_slot_name(slot_name);
        let removed = self.slots.write().await.remove(&clean);
        let mut existed = false;
        if let Some(slot) = removed {
            existed = true;
            let _ = tokio::time::timeout(Duration::from_secs(2), slot.close()).await;
        }
        if let Some(mut ded) = self.dedicated_processes.lock().await.remove(&clean) {
            existed = true;
            ded.shutdown().await;
        }
        existed
    }

    /// Close slots belonging to a finished Worker (`worker-1`, `worker-1-b`), syncing any active
    /// in-scope session material into the Case vault first.
    pub async fn close_actor_slots(&self, actor_prefix: &str) {
        let pfx = sanitize_slot_name(actor_prefix);
        let to_close: Vec<String> = {
            let guard = self.slots.read().await;
            guard
                .keys()
                .filter(|k| {
                    if actor_prefix == "*" {
                        true
                    } else {
                        **k == pfx || k.starts_with(&format!("{pfx}-"))
                    }
                })
                .cloned()
                .collect()
        };
        for name in to_close {
            if let Some(slot) = self.get_slot(&name).await {
                let _ = slot
                    .sync_slot_to_vault(
                        holmes_kernel::ActorRole::Runtime,
                        "browser-manager",
                        &Default::default(),
                        false,
                    )
                    .await;
            }
            let _ = self.close_slot(&name).await;
        }
    }

    /// Deterministic `< 3s` shutdown of all browser contexts and child Chromium processes (`#79.1`).
    pub async fn shutdown(&self) {
        let all_slots: Vec<Arc<BrowserSlot>> = {
            let mut wguard = self.slots.write().await;
            std::mem::take(&mut *wguard).into_values().collect()
        };
        for slot in all_slots {
            let _ = tokio::time::timeout(Duration::from_millis(400), slot.close()).await;
        }

        let dedicated: Vec<SpawnedBrowserProcess> = {
            let mut dguard = self.dedicated_processes.lock().await;
            std::mem::take(&mut *dguard).into_values().collect()
        };
        for mut proc in dedicated {
            proc.shutdown().await;
        }

        if let Some(mut shared) = self.shared_headless.lock().await.take() {
            shared.shutdown().await;
        }
    }
}

pub fn sanitize_slot_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "operator".into()
    } else {
        cleaned
    }
}

async fn resolve_loopback_cdp_ws_url(raw_url: &str) -> Result<String> {
    let trimmed = raw_url.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| RuntimeError::Denied(format!("invalid `cdp_url` '{trimmed}': {e}")))?;
    let host = parsed.host_str().unwrap_or("");
    if !matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
        return Err(RuntimeError::Denied(format!(
            "`cdp_url` must point to local loopback browser (got '{host}')"
        )));
    }
    match parsed.scheme() {
        "ws" | "wss" => Ok(trimmed.to_string()),
        "http" | "https" => {
            let ver_url = format!(
                "{}://{}:{}/json/version",
                parsed.scheme(),
                host,
                parsed.port_or_known_default().unwrap_or(9222)
            );
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()?;
            let info: serde_json::Value = client.get(&ver_url).send().await?.json().await?;
            let ws = info
                .get("webSocketDebuggerUrl")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    RuntimeError::Sandbox(format!(
                        "CDP /json/version at '{ver_url}' missing webSocketDebuggerUrl"
                    ))
                })?;
            Ok(ws.to_string())
        }
        other => Err(RuntimeError::Denied(format!(
            "unsupported `cdp_url` scheme '{other}' (expected ws:// or http:// on loopback)"
        ))),
    }
}
