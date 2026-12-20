//! Holmes v4 async `axum` backend, single-binary embedded SPA, and Case mission manager.

#![forbid(clippy::disallowed_methods)]

pub mod auth;
pub mod report;
pub mod routes;
pub mod scheduler;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use holmes_agent::{
    McpRegistry, McpServerConfig, MissionHandle, ProviderConfig, ProviderKind, WebIntelBackendKind,
};
use holmes_kernel::{
    ActorRole, AssetProgram, AssetProgramStore, CaseState, CaseStore, EmbeddedEstateGraph,
    EstateGraphStore, MAX_TEXT_BYTES, MindPalaceStore, UpstreamProxyConfig,
    derive_program_seed_from_case,
};
use holmes_runtime::{
    ApprovalHub, AsyncOobWakeupHook, DEFAULT_MAX_UPLOAD_COMPRESSION_RATIO,
    DEFAULT_MAX_UPLOAD_ENTRIES, DEFAULT_MAX_UPLOAD_RATIO_FLOOR_BYTES,
    DEFAULT_MAX_UPLOAD_SINGLE_FILE_BYTES, DEFAULT_MAX_UPLOAD_UNPACK_BYTES,
    DEFAULT_MAX_UPLOAD_ZIP_BYTES, PersistentOobConfig, PersistentOobDaemon, RuntimeBroker,
    RuntimeEvent, SharedGlobalProxy, SourceZipExtractLimits,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, OnceCell, Semaphore, broadcast, watch};

pub const VERSION: &str = "4.0.0";

/// An AssetProgram's display name as recorded on its Cases. The Case ledger accepts text of
/// at most `MAX_TEXT_BYTES`, and a program name is free text.
pub(crate) fn program_name_for_ledger(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_TEXT_BYTES {
        return Some(trimmed.to_string());
    }
    let mut end = MAX_TEXT_BYTES;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(trimmed[..end].to_string())
}

static PLATFORM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Telemetry snapshot of the currently running mission configuration (`#107`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveMissionProfile {
    pub provider_id: String,
    pub provider_name: String,
    pub model: String,
    pub mode: holmes_kernel::MissionMode,
    pub worker_count: u32,
    pub sandbox_proxy_enabled: bool,
}

/// Server-side size and extraction limits for uploaded source `.zip` archives.
///
/// Defaults allow compressed uploads up to 5 GiB and total extracted size up to 25 GiB,
/// overridable via `HOLMES_MAX_UPLOAD_*` environment variables (or [`AppState::with_upload_config`]
/// in tests without mutating global process environment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadConfig {
    pub max_zip_bytes: u64,
    pub extract_limits: SourceZipExtractLimits,
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            max_zip_bytes: DEFAULT_MAX_UPLOAD_ZIP_BYTES,
            extract_limits: SourceZipExtractLimits::default(),
        }
    }
}

impl UploadConfig {
    pub fn from_env() -> Self {
        let env_u64 = |key: &str, default: u64| {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default)
        };
        let env_usize = |key: &str, default: usize| {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default)
        };
        let max_zip_bytes = env_u64("HOLMES_MAX_UPLOAD_ZIP_BYTES", DEFAULT_MAX_UPLOAD_ZIP_BYTES);
        let max_total_bytes = env_u64(
            "HOLMES_MAX_UPLOAD_UNPACK_BYTES",
            DEFAULT_MAX_UPLOAD_UNPACK_BYTES.max(max_zip_bytes),
        );
        let max_single_file_bytes = env_u64(
            "HOLMES_MAX_UPLOAD_SINGLE_FILE_BYTES",
            DEFAULT_MAX_UPLOAD_SINGLE_FILE_BYTES.min(max_total_bytes),
        );
        Self {
            max_zip_bytes,
            extract_limits: SourceZipExtractLimits {
                max_entries: env_usize("HOLMES_MAX_UPLOAD_ENTRIES", DEFAULT_MAX_UPLOAD_ENTRIES),
                max_total_bytes,
                max_single_file_bytes,
                ratio_check_floor_bytes: env_u64(
                    "HOLMES_MAX_UPLOAD_RATIO_FLOOR_BYTES",
                    DEFAULT_MAX_UPLOAD_RATIO_FLOOR_BYTES,
                ),
                max_compression_ratio: env_u64(
                    "HOLMES_MAX_UPLOAD_COMPRESSION_RATIO",
                    DEFAULT_MAX_UPLOAD_COMPRESSION_RATIO,
                ),
            },
        }
    }
}

/// Per-Case live runtime state (broker, approval waiters, SSE broadcast channel, active mission).
pub struct LiveCase {
    pub broker: RuntimeBroker,
    pub mission: Option<MissionHandle>,
    pub active_profile: Option<ActiveMissionProfile>,
}

/// Live handle for one running Discovery Agent task (tracked per-run and per-program).
#[derive(Clone)]
pub struct DiscoveryTaskHandle {
    pub program_id: String,
    pub cancel_tx: watch::Sender<bool>,
}

/// Per-program status and concurrency guard for standalone Red-Team AI Discovery Triage jobs.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryTriageJobStatus {
    pub running: bool,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Progress item inside an asynchronous managed tool install or wordlist sync task.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolInstallTaskItem {
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Asynchronous status record for local managed tool installs / DNS wordlist syncs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolInstallTask {
    pub task_id: String,
    pub kind: String,
    pub status: String,
    #[serde(default)]
    pub items: Vec<ToolInstallTaskItem>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub root_dir: PathBuf,
    pub operator_token: String,
    pub bound_host: Option<std::net::IpAddr>,
    pub bound_port: Option<u16>,
    pub live_cases: Arc<Mutex<HashMap<String, LiveCase>>>,
    pub starting_cases: Arc<Mutex<std::collections::HashSet<String>>>,
    pub providers: Arc<Mutex<Vec<ProviderConfig>>>,
    pub mcp_configs: Arc<Mutex<Vec<McpServerConfig>>>,
    pub mcp_registry: McpRegistry,
    pub estate_graph: Arc<dyn EstateGraphStore>,
    pub global_proxy: SharedGlobalProxy,
    pub oob_daemon: Arc<OnceCell<Arc<PersistentOobDaemon>>>,
    pub upload_config: UploadConfig,
    /// Live Discovery Agent tasks keyed by discovery run id.
    pub discovery_tasks: Arc<Mutex<HashMap<String, DiscoveryTaskHandle>>>,
    /// Per-program Red-Team AI Discovery Triage concurrency & status tracker.
    pub discovery_triage_jobs: Arc<Mutex<HashMap<String, DiscoveryTriageJobStatus>>>,
    /// Async local toolchain install / wordlist sync tasks keyed by task id.
    pub tool_tasks: Arc<Mutex<HashMap<String, ToolInstallTask>>>,
    /// Local scheduled discovery concurrency guard (1 active scheduled pipeline at a time).
    pub discovery_scheduler_semaphore: Arc<Semaphore>,
    /// Queued `OverlapPolicy::QueueNext` schedules keyed by `program_id -> schedule_id`.
    pub queued_discovery_schedules: Arc<Mutex<HashMap<String, String>>>,
}

impl AppState {
    pub fn load_from_root(
        root_dir: impl Into<PathBuf>,
        operator_token: impl Into<String>,
    ) -> std::io::Result<Self> {
        Self::new(root_dir, operator_token.into())
    }

    pub fn new(root_dir: impl Into<PathBuf>, operator_token: String) -> std::io::Result<Self> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;
        fs::create_dir_all(root_dir.join("platform"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700));
            let _ =
                fs::set_permissions(root_dir.join("platform"), fs::Permissions::from_mode(0o700));
        }

        let providers = load_or_seed_providers(&root_dir);
        let mcp_configs = load_mcp_configs(&root_dir);
        let global_proxy_cfg = load_global_proxy(&root_dir);
        let estate_graph: Arc<dyn EstateGraphStore> = Arc::new(
            EmbeddedEstateGraph::open(root_dir.join("platform/estate"))
                .map_err(|e| std::io::Error::other(e.to_string()))?,
        );
        let state = Self {
            root_dir,
            operator_token,
            bound_host: None,
            bound_port: None,
            live_cases: Arc::new(Mutex::new(HashMap::new())),
            starting_cases: Arc::new(Mutex::new(std::collections::HashSet::new())),
            providers: Arc::new(Mutex::new(providers)),
            mcp_configs: Arc::new(Mutex::new(mcp_configs)),
            mcp_registry: McpRegistry::new(),
            estate_graph,
            global_proxy: Arc::new(std::sync::RwLock::new(global_proxy_cfg)),
            oob_daemon: Arc::new(OnceCell::new()),
            upload_config: UploadConfig::from_env(),
            discovery_tasks: Arc::new(Mutex::new(HashMap::new())),
            discovery_triage_jobs: Arc::new(Mutex::new(HashMap::new())),
            tool_tasks: Arc::new(Mutex::new(HashMap::new())),
            discovery_scheduler_semaphore: Arc::new(Semaphore::new(1)),
            queued_discovery_schedules: Arc::new(Mutex::new(HashMap::new())),
        };
        let _ = state.evolution_store().ensure_seeded();
        state.sync_programs_and_migrate_orphans();
        if let Ok(programs) = state.program_store().list() {
            let dstore = state.discovery_store();
            let empty_live = std::collections::BTreeSet::new();
            for p in programs {
                let _ = dstore.reconcile_stale_runs(
                    &p.id,
                    &empty_live,
                    "Discovery run interrupted by server restart",
                );
            }
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let st_bg = state.clone();
            handle.spawn(async move {
                let _ = st_bg.ensure_oob_daemon().await;
            });
        }
        Ok(state)
    }

    pub fn with_bound_port(mut self, port: u16) -> Self {
        self.bound_port = Some(port);
        self
    }

    pub fn with_bound_addr(mut self, addr: std::net::SocketAddr) -> Self {
        self.bound_host = Some(addr.ip());
        self.bound_port = Some(addr.port());
        self
    }

    pub fn with_upload_config(mut self, upload_config: UploadConfig) -> Self {
        self.upload_config = upload_config;
        self
    }

    pub fn mind_palace_dir(&self) -> PathBuf {
        self.root_dir.join("platform/mind-palace")
    }

    pub fn programs_dir(&self) -> PathBuf {
        self.root_dir.join("platform/programs")
    }

    pub fn program_store(&self) -> AssetProgramStore {
        AssetProgramStore::new(self.programs_dir())
    }

    /// Program-level authoritative Discovery store (inventory + discovery runs).
    pub fn discovery_store(&self) -> holmes_kernel::DiscoveryStore {
        holmes_kernel::DiscoveryStore::new(self.programs_dir())
    }

    pub fn evolution_dir(&self) -> PathBuf {
        self.root_dir.join("platform/evolution")
    }

    pub fn evolution_store(&self) -> holmes_kernel::PlatformEvolutionStore {
        holmes_kernel::PlatformEvolutionStore::new(self.evolution_dir())
    }

    pub fn estate_dir(&self) -> PathBuf {
        self.root_dir.join("platform/estate")
    }

    pub fn oob_dir(&self) -> PathBuf {
        self.root_dir.join("platform/oob")
    }

    /// Start (or return) the platform-wide `PersistentOobDaemon` under `<root>/platform/oob`
    /// (`require_exact_port: false` so concurrent test `AppState` instances never collide on ports)
    /// and wire its `AsyncOobWakeupHook` to wake `CaseOperationalState::Active` cases (`14.4`).
    pub async fn ensure_oob_daemon(&self) -> Option<Arc<PersistentOobDaemon>> {
        let app_clone = self.clone();
        self.oob_daemon
            .get_or_try_init(|| async move {
                let mut cfg = PersistentOobConfig::new(app_clone.oob_dir());
                cfg.require_exact_port = false;
                if let Ok(pub_url) = std::env::var("HOLMES_OOB_PUBLIC_URL")
                    && !pub_url.trim().is_empty()
                {
                    cfg.oob_public_url = Some(pub_url);
                }
                let daemon = PersistentOobDaemon::start(cfg).await?;
                for (cid, dir) in app_clone.list_case_dirs() {
                    daemon.register_case_store(&cid, CaseStore::new(dir));
                }
                let app_for_hook = app_clone.clone();
                let hook: AsyncOobWakeupHook = Arc::new(move |notif| {
                    let app = app_for_hook.clone();
                    Box::pin(async move {
                        let Some(dir) = app.case_dir(&notif.case_id) else {
                            return;
                        };
                        let Ok(st) = CaseStore::new(&dir).read_arc() else {
                            return;
                        };
                        if st.operational_state != holmes_kernel::CaseOperationalState::Active {
                            return;
                        }
                        let existing_oob = app.oob_daemon.get().cloned();
                        if let Some(broker) = app
                            .ensure_live_broker_with_oob(&notif.case_id, existing_oob)
                            .await
                        {
                            let ready_fids = holmes_agent::graph::nodes::verifier::collect_ready_oob_wakeup_finding_ids(
                                &broker,
                                &notif.token,
                                notif.finding_id.as_deref(),
                            );
                            let live_mission = {
                                let guard = app.live_cases.lock().await;
                                guard
                                    .get(&notif.case_id)
                                    .and_then(|lc| lc.mission.clone())
                                    .filter(|m| !m.is_stopped())
                            };
                            for fid in ready_fids {
                                let dispatched_to_reactor = live_mission
                                    .as_ref()
                                    .is_some_and(|handle| handle.wake_oob_verification(fid.clone()));
                                if !dispatched_to_reactor {
                                    holmes_agent::graph::nodes::verifier::run_standalone_oob_verification(
                                        broker.clone(),
                                        None,
                                        fid,
                                    )
                                    .await;
                                }
                            }
                            if let Ok(post_st) = broker.store().read_arc() {
                                let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                                    case_id: post_st.case_id.clone(),
                                    revision: post_st.revision,
                                });
                            }
                        }
                    })
                });
                daemon.set_async_wakeup_hook(Some(hook));
                Ok::<_, holmes_runtime::RuntimeError>(daemon)
            })
            .await
            .ok()
            .cloned()
    }

    pub fn estate_graph(&self) -> Arc<dyn EstateGraphStore> {
        Arc::clone(&self.estate_graph)
    }

    pub fn global_proxy(&self) -> SharedGlobalProxy {
        Arc::clone(&self.global_proxy)
    }

    pub fn get_global_proxy_config(&self) -> Option<UpstreamProxyConfig> {
        self.global_proxy.read().ok().and_then(|g| g.clone())
    }

    pub fn save_global_proxy_disk(&self, cfg: Option<&UpstreamProxyConfig>) -> std::io::Result<()> {
        let path = self.root_dir.join("platform/proxy_settings.json");
        let bytes = serde_json::to_vec_pretty(&cfg).unwrap_or_else(|_| b"null".to_vec());
        atomic_write_0600(&path, &bytes)?;
        if let Ok(mut g) = self.global_proxy.write() {
            *g = cfg.cloned();
        }
        Ok(())
    }

    /// Record the program's display name on one of its Cases when the Case does not have it
    /// (`#90`: the web-intel leak guard refuses those names, so a rename and a Case written
    /// before the name was recorded are both brought up to date).
    fn record_program_name(dir: &Path, case: &CaseState, program: &AssetProgram) {
        let Some(name) = program_name_for_ledger(&program.name) else {
            return;
        };
        if case.program_names.contains(&name) {
            return;
        }
        let _ = CaseStore::new(dir).link_program(
            ActorRole::Runtime,
            "program-sync",
            &program.id,
            Some(name),
            Vec::new(),
        );
    }

    /// Bring every Case linked to `program` up to date with its current display name.
    pub fn refresh_program_name(&self, program: &AssetProgram) {
        for (_case_id, dir) in self.list_case_dirs() {
            let Ok(case) = CaseStore::new(&dir).read_arc() else {
                continue;
            };
            if case.program_id.as_deref() == Some(program.id.as_str()) {
                Self::record_program_name(&dir, &case, program);
            }
        }
    }

    /// Ensure every readable Case on disk is linked to an `AssetProgram` and syncs its
    /// Scope + Cognition + shared vault (`auth_profiles.json` / `RECON_STATE.md`) non-destructively.
    pub fn sync_programs_and_migrate_orphans(&self) {
        let pstore = self.program_store();
        for (_case_id, dir) in self.list_case_dirs() {
            let store = CaseStore::new(&dir);
            let Ok(mut st) = store.read_arc() else {
                continue;
            };
            let pid = match &st.program_id {
                Some(existing_pid) => existing_pid.clone(),
                None => {
                    let (derived_id, derived_name) = if st.policy.isolate_case_scope {
                        let (_, dname) = derive_program_seed_from_case(&st);
                        (
                            holmes_kernel::derive_isolated_program_id(&st.case_id),
                            Some(dname),
                        )
                    } else {
                        let (did, _) = derive_program_seed_from_case(&st);
                        (did, None)
                    };
                    let focus: Vec<String> = st.targets.keys().cloned().collect();
                    let ledger_pname = derived_name.as_deref().and_then(program_name_for_ledger);
                    if let Ok(updated) = store.link_program(
                        ActorRole::Runtime,
                        "program-migrator",
                        &derived_id,
                        ledger_pname,
                        focus,
                    ) {
                        st = updated;
                    }
                    derived_id
                }
            };
            let is_own_solo = holmes_kernel::is_dedicated_isolated_program_id(&pid, &st.case_id);
            if !st.policy.isolate_case_scope || is_own_solo {
                let _ = pstore.sync_from_case(&pid, &st);
            }
            if !st.policy.isolate_case_scope
                && !holmes_kernel::is_dedicated_isolated_program_prefix(&pid)
            {
                let _ = self.estate_graph.sync_case_state(&pid, &st);
            }
            if let Ok(program) = pstore.load(&pid) {
                Self::record_program_name(&dir, &st, &program);
            }
            // Migrate any legacy cleartext `workspace/auth_profiles.json` into `<case_dir>/vault/`
            // first; only merge real Case vault profiles upward into Program shared vault when
            // the Case is NOT isolated on a shared parent AssetProgram (`A6`).
            let _ = holmes_runtime::ensure_case_vault_synced(&store);
            if (!st.policy.isolate_case_scope || is_own_solo)
                && let Some(raw) = holmes_runtime::read_vault_file_raw(&dir)
                && !raw.trim().is_empty()
            {
                let existing_prog_auth = pstore.read_shared_file(&pid, "auth_profiles.json");
                if let Ok(merged) = merge_auth_profiles_json(existing_prog_auth.as_deref(), &raw)
                    && existing_prog_auth.as_deref() != Some(merged.as_str())
                {
                    let _ = pstore.write_shared_file(&pid, "auth_profiles.json", &merged);
                }
            }
        }
        let mp_store = MindPalaceStore::new(self.mind_palace_dir());
        let now_ms = holmes_kernel::unix_millis();
        if let Ok(programs) = pstore.list() {
            for prog in &programs {
                if holmes_kernel::is_dedicated_isolated_program_prefix(&prog.id) {
                    continue;
                }
                let _ = self.estate_graph.import_legacy_program_and_palace(
                    prog,
                    Some(&mp_store),
                    now_ms,
                );
            }
        }
    }

    pub fn case_dir(&self, case_id: &str) -> Option<PathBuf> {
        if !valid_case_id(case_id) {
            return None;
        }
        let dir = self.root_dir.join(case_id);
        dir.join("events.jsonl").is_file().then_some(dir)
    }

    pub fn list_case_dirs(&self) -> Vec<(String, PathBuf)> {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return Vec::new();
        };
        let mut out: Vec<(String, PathBuf)> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("events.jsonl").is_file())
            .filter_map(|p| {
                let id = p.file_name()?.to_string_lossy().into_owned();
                valid_case_id(&id).then_some((id, p))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Return (or initialize) the live `RuntimeBroker` for an existing Case.
    pub async fn ensure_live_broker(&self, case_id: &str) -> Option<RuntimeBroker> {
        let oob = self.ensure_oob_daemon().await;
        self.ensure_live_broker_with_oob(case_id, oob).await
    }

    async fn ensure_live_broker_with_oob(
        &self,
        case_id: &str,
        oob: Option<Arc<PersistentOobDaemon>>,
    ) -> Option<RuntimeBroker> {
        let dir = self.case_dir(case_id)?;
        let mut guard = self.live_cases.lock().await;
        if let Some(live) = guard.get(case_id) {
            if live.broker.estate_graph().is_none() {
                live.broker.set_estate_graph(Some(self.estate_graph()));
            }
            if let Some(ref daemon) = oob {
                if live.broker.oob_daemon().is_none() {
                    live.broker.set_oob_daemon(Some(Arc::clone(daemon)));
                }
                daemon.register_case_store(case_id, live.broker.store().clone());
            }
            live.broker.set_global_proxy_handle(self.global_proxy());
            return Some(live.broker.clone());
        }
        let store = CaseStore::new(dir);
        let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
        let broker = RuntimeBroker::new(store, ApprovalHub::new(), tx).ok()?;
        broker.set_evolution_store(Some(self.evolution_store()));
        broker.set_estate_graph(Some(self.estate_graph()));
        if let Some(ref daemon) = oob {
            broker.set_oob_daemon(Some(Arc::clone(daemon)));
            daemon.register_case_store(case_id, broker.store().clone());
        }
        broker.set_global_proxy_handle(self.global_proxy());
        guard.insert(
            case_id.to_string(),
            LiveCase {
                broker: broker.clone(),
                mission: None,
                active_profile: None,
            },
        );
        Some(broker)
    }

    pub fn save_providers_disk(&self, list: &[ProviderConfig]) -> std::io::Result<()> {
        let path = self.root_dir.join("platform/providers.json");
        let bytes = serde_json::to_vec_pretty(list).unwrap_or_else(|_| b"[]".to_vec());
        atomic_write_0600(&path, &bytes)
    }

    pub fn save_mcp_configs_disk(&self, list: &[McpServerConfig]) -> std::io::Result<()> {
        let path = self.root_dir.join("platform/mcp.json");
        let bytes = serde_json::to_vec_pretty(list).unwrap_or_else(|_| b"[]".to_vec());
        atomic_write_0600(&path, &bytes)
    }

    /// Inspect native Rust CDP browser runtime readiness + reconnect persisted MCP servers on startup.
    pub async fn reconnect_saved_mcp_servers(&self) {
        let _ = self.ensure_oob_daemon().await;
        let opt_out_env = std::env::var("HOLMES_DISABLE_BUNDLED_BROWSER")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });
        if !opt_out_env {
            let native_status = holmes_runtime::browser_status(Some(&self.root_dir));
            if native_status.ready {
                tracing::info!(
                    source = %native_status.source,
                    binary = ?native_status.binary_path,
                    sha256_verified = native_status.sha256_verified,
                    "Native Rust CDP browser runtime ready (Zero-Keyring isolated)"
                );
            } else {
                tracing::warn!(
                    platform = %native_status.platform,
                    "Native browser binary not yet installed (run `holmes browser install` to provision standalone Chrome for Testing)"
                );
            }
        }
        let configs = self.mcp_configs.lock().await.clone();
        for cfg in configs {
            if !cfg.is_active() {
                continue;
            }
            match self.mcp_registry.connect_server(&cfg).await {
                Ok(tools) => {
                    tracing::info!(
                        server = %cfg.name,
                        tools = tools.len(),
                        "Reconnected persisted MCP server"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        server = %cfg.name,
                        error = %err,
                        "Failed to reconnect persisted MCP server"
                    );
                }
            }
        }
    }
}

pub fn valid_case_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn profile_entry_key(obj: &Map<String, Value>) -> Option<String> {
    for field in ["role", "name", "id"] {
        if let Some(s) = obj.get(field).and_then(Value::as_str) {
            let t = s.trim();
            if !t.is_empty() && !t.starts_with('_') {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// Normalize either `[ { "role"|"name": ... }, ... ]` or legacy `{ "role_a": { ... } }` into a
/// canonical `Vec<Value>` of profile objects preserving both Web Console (`role`/`header_name`/`header_value`)
/// and Agent (`name`/`bearer`/`cookies`/`headers`) schemas.
pub fn parse_auth_profiles_list(raw: &str) -> Result<Vec<Value>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("invalid auth_profiles.json JSON: {e}"))?;
    match parsed {
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Value::Object(mut obj) = item
                    && let Some(key) = profile_entry_key(&obj)
                {
                    if !obj.contains_key("name") {
                        obj.insert("name".into(), Value::String(key.clone()));
                    }
                    if !obj.contains_key("role") {
                        obj.insert("role".into(), Value::String(key));
                    }
                    out.push(Value::Object(obj));
                }
            }
            Ok(out)
        }
        Value::Object(mut map) => {
            // Single profile object vs legacy map `{ "user_a": { ... } }`.
            if let Some(key) = profile_entry_key(&map)
                && (map.contains_key("cookies")
                    || map.contains_key("headers")
                    || map.contains_key("bearer")
                    || map.contains_key("token")
                    || map.contains_key("header_name")
                    || map.contains_key("header_value"))
            {
                if !map.contains_key("name") {
                    map.insert("name".into(), Value::String(key.clone()));
                }
                if !map.contains_key("role") {
                    map.insert("role".into(), Value::String(key));
                }
                return Ok(vec![Value::Object(map)]);
            }
            let mut out = Vec::with_capacity(map.len());
            for (role_name, val) in map {
                let rname = role_name.trim().to_string();
                if rname.is_empty() || rname.starts_with('_') {
                    continue;
                }
                match val {
                    Value::Object(mut inner) => {
                        inner.insert("name".into(), Value::String(rname.clone()));
                        inner.insert("role".into(), Value::String(rname));
                        out.push(Value::Object(inner));
                    }
                    Value::String(tok) => {
                        let mut inner = Map::new();
                        inner.insert("name".into(), Value::String(rname.clone()));
                        inner.insert("role".into(), Value::String(rname));
                        if tok.contains('=') {
                            inner.insert("cookies".into(), Value::String(tok));
                        } else {
                            inner.insert("bearer".into(), Value::String(tok));
                        }
                        out.push(Value::Object(inner));
                    }
                    _ => {}
                }
            }
            Ok(out)
        }
        _ => Err("auth_profiles.json must be a JSON array or role object".into()),
    }
}

/// Non-destructively merge `incoming` `auth_profiles.json` onto `existing` by profile `role`/`name` (`#4`).
pub fn merge_auth_profiles_json(existing: Option<&str>, incoming: &str) -> Result<String, String> {
    let mut merged = existing
        .map(parse_auth_profiles_list)
        .transpose()?
        .unwrap_or_default();
    let incoming_list = parse_auth_profiles_list(incoming)?;
    for entry in incoming_list {
        let Some(name) = entry.as_object().and_then(profile_entry_key) else {
            continue;
        };
        if let Some(slot) = merged.iter_mut().find(|e| {
            e.as_object()
                .and_then(profile_entry_key)
                .is_some_and(|n| n.eq_ignore_ascii_case(&name))
        }) {
            *slot = entry;
        } else {
            merged.push(entry);
        }
    }
    serde_json::to_string_pretty(&merged).map_err(|e| e.to_string())
}

/// Remove a single credential profile by `role`/`name`/`id` while preserving all fields
/// (`headers` maps, `cookies`, `domain`, etc.) on every remaining entry (#67.3).
pub fn remove_auth_profile_by_role(
    existing: Option<&str>,
    role_to_delete: &str,
) -> Result<String, String> {
    let target = role_to_delete.trim();
    if target.is_empty() {
        return Err("role_to_delete cannot be empty".into());
    }
    let mut entries = existing
        .map(parse_auth_profiles_list)
        .transpose()?
        .unwrap_or_default();
    entries.retain(|e| match e.as_object().and_then(profile_entry_key) {
        Some(k) => !k.eq_ignore_ascii_case(target),
        None => true,
    });
    serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())
}

/// Extract non-empty non-heading lines that existed in `base` and were deleted in `edited` (`#80.2`).
pub fn compute_recon_deleted_lines(
    base: Option<&str>,
    edited: &str,
) -> std::collections::HashSet<String> {
    let Some(base_raw) = base.filter(|b| !b.trim().is_empty()) else {
        return std::collections::HashSet::new();
    };
    let edited_set: std::collections::HashSet<&str> = edited
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    base_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !edited_set.contains(*l))
        .map(ToOwned::to_owned)
        .collect()
}

/// Remove `deleted_lines` from an existing `RECON_STATE.md` while preserving all remaining sections (`#80.2`).
pub fn apply_recon_line_deletions(
    existing: Option<&str>,
    deleted_lines: &std::collections::HashSet<String>,
) -> String {
    let raw = existing.unwrap_or("").trim();
    if raw.is_empty() || deleted_lines.is_empty() {
        return if raw.is_empty() {
            String::new()
        } else {
            format!("{raw}\n")
        };
    }
    let kept: Vec<&str> = raw
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.is_empty() || t.starts_with('#') || !deleted_lines.contains(t)
        })
        .collect();
    let joined = kept.join("\n").trim().to_string();
    if joined.is_empty() {
        String::new()
    } else {
        format!("{joined}\n")
    }
}

/// Three-way merge for `RECON_STATE.md` (#66, #80.2):
/// - When `base` (the content loaded into the operator's editor) is supplied, any line present in
///   `base` that the operator deleted or rewrote in `edited` stays deleted, while ONLY lines newly
///   appended to `current_disk` AFTER `base` (`!in base && !in edited`) — together with any newly
///   introduced section heading — are preserved!
/// - When `base` is `None`, falls back to `merge_recon_markdown(current_disk, edited)`.
pub fn merge_recon_markdown_three_way(
    base: Option<&str>,
    current_disk: Option<&str>,
    edited: &str,
) -> String {
    let Some(base_raw) = base else {
        return merge_recon_markdown(current_disk, edited);
    };
    let disk_txt = current_disk.unwrap_or("").trim();
    let new_txt = edited.trim();
    let base_lines: std::collections::HashSet<&str> = base_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let new_lines: std::collections::HashSet<&str> = new_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut concurrent_appends = Vec::new();
    let mut pending_heading: Option<&str> = None;
    for line in disk_txt.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('#') {
            pending_heading = Some(line);
            continue;
        }
        if !base_lines.contains(t) && !new_lines.contains(t) {
            if let Some(hdr) = pending_heading.take()
                && !new_lines.contains(hdr.trim())
            {
                concurrent_appends.push(hdr);
            }
            concurrent_appends.push(line);
        }
    }
    if new_txt.is_empty() {
        return if concurrent_appends.is_empty() {
            String::new()
        } else {
            format!("{}\n", concurrent_appends.join("\n"))
        };
    }
    if concurrent_appends.is_empty() {
        format!("{new_txt}\n")
    } else {
        format!("{new_txt}\n\n{}\n", concurrent_appends.join("\n"))
    }
}

/// Non-destructively merge `RECON_STATE.md` edits so saving in Program view or Case view
/// never wipes lines concurrently appended by Swarm Workers or sibling Cases (`#4`).
pub fn merge_recon_markdown(existing: Option<&str>, incoming: &str) -> String {
    let old_txt = existing.unwrap_or("").trim();
    let new_txt = incoming.trim();
    if new_txt.is_empty() {
        return if old_txt.is_empty() {
            String::new()
        } else {
            format!("{old_txt}\n")
        };
    }
    if old_txt.is_empty() || new_txt == old_txt || new_txt.contains(old_txt) {
        return format!("{new_txt}\n");
    }
    let new_lines: std::collections::HashSet<&str> = new_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut preserved_tail = Vec::new();
    for line in old_txt.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') && !new_lines.contains(t) {
            preserved_tail.push(line);
        }
    }
    if preserved_tail.is_empty() {
        format!("{new_txt}\n")
    } else {
        format!("{new_txt}\n\n{}\n", preserved_tail.join("\n"))
    }
}

fn atomic_write_0600(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = PLATFORM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config.json");
    let tmp = parent.join(format!(".tmp.{}.{ts}.{seq}.{fname}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn backup_corrupt_platform_file(path: &Path, label: &str, raw: &[u8], err: &dyn std::fmt::Display) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let bak = path.with_extension(format!("json.corrupt-{ts}.bak"));
    let _ = atomic_write_0600(&bak, raw);
    tracing::warn!(
        file = %path.display(),
        backup = %bak.display(),
        error = %err,
        "Failed to parse {label}; backed up corrupt file instead of silently overwriting"
    );
}

fn load_global_proxy(root_dir: &Path) -> Option<UpstreamProxyConfig> {
    let path = root_dir.join("platform/proxy_settings.json");
    let Ok(bytes) = fs::read(&path) else {
        return None;
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return None;
    }
    match serde_json::from_slice::<Option<UpstreamProxyConfig>>(&bytes) {
        Ok(cfg) => cfg,
        Err(err) => {
            backup_corrupt_platform_file(&path, "platform/proxy_settings.json", &bytes, &err);
            None
        }
    }
}

fn load_mcp_configs(root_dir: &Path) -> Vec<McpServerConfig> {
    let path = root_dir.join("platform/mcp.json");
    let Ok(bytes) = fs::read(&path) else {
        return Vec::new();
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Vec::new();
    }
    match serde_json::from_slice::<Vec<McpServerConfig>>(&bytes) {
        Ok(list) => list,
        Err(err) => {
            backup_corrupt_platform_file(&path, "platform/mcp.json", &bytes, &err);
            Vec::new()
        }
    }
}

fn load_or_seed_providers(root_dir: &Path) -> Vec<ProviderConfig> {
    let path = root_dir.join("platform/providers.json");
    if let Ok(bytes) = fs::read(&path)
        && !bytes.iter().all(|b| b.is_ascii_whitespace())
    {
        match serde_json::from_slice::<Vec<ProviderConfig>>(&bytes) {
            Ok(mut list) if !list.is_empty() => {
                append_search_provider(&mut list, xai_search_provider_from_env());
                return list;
            }
            Ok(_) => {}
            Err(err) => {
                backup_corrupt_platform_file(&path, "platform/providers.json", &bytes, &err);
            }
        }
    }
    let mut seeded = Vec::new();
    if let Ok(key) = std::env::var("OPENCODE_API_KEY")
        && !key.is_empty()
    {
        seeded.push(ProviderConfig {
            id: "opencode".into(),
            name: "OpenCode Zen".into(),
            kind: ProviderKind::OpenCode,
            base_url: std::env::var("OPENCODE_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://opencode.ai/zen/v1".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "glm-5".into()),
            fast_model: Some(
                std::env::var("HOLMES_FAST_MODEL").unwrap_or_else(|_| "glm-4.7-flash".into()),
            ),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("OPENAI_API_KEY")
        && !key.is_empty()
    {
        seeded.push(ProviderConfig {
            id: "openai".into(),
            name: "OpenAI".into(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: std::env::var("OPENAI_BASE_URL")
                .unwrap_or_else(|_| "https://api.openai.com/v1".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "gpt-4.1".into()),
            fast_model: Some("gpt-4.1-mini".into()),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("BIGMODEL_API_KEY")
        && !key.is_empty()
    {
        seeded.push(ProviderConfig {
            id: "bigmodel".into(),
            name: "BigModel GLM".into(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: std::env::var("BIGMODEL_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://open.bigmodel.cn/api/paas/v4".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "glm-4.5".into()),
            fast_model: Some(
                std::env::var("HOLMES_FAST_MODEL").unwrap_or_else(|_| "glm-4-air".into()),
            ),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("ANTHROPIC_API_KEY")
        && !key.is_empty()
    {
        seeded.push(ProviderConfig {
            id: "anthropic".into(),
            name: "Anthropic".into(),
            kind: ProviderKind::Anthropic,
            base_url: "https://api.anthropic.com".into(),
            api_key: key,
            default_model: "claude-sonnet-4-20250514".into(),
            fast_model: Some("claude-3-5-haiku-latest".into()),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("GEMINI_API_KEY")
        && !key.is_empty()
    {
        seeded.push(ProviderConfig {
            id: "gemini".into(),
            name: "Google Gemini".into(),
            kind: ProviderKind::Gemini,
            base_url: std::env::var("GEMINI_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta".into()),
            api_key: key,
            default_model: "gemini-2.5-pro".into(),
            fast_model: Some("gemini-2.5-flash".into()),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    append_search_provider(&mut seeded, xai_search_provider_from_env());
    let _ = json!({}); // keep json macro used cleanly
    seeded
}

/// Model of the search provider registered for `XAI_API_KEY` when nothing more specific is
/// configured (the Responses API example model in xAI's tool documentation).
const DEFAULT_XAI_SEARCH_MODEL: &str = "grok-4.7";

/// `#90`: the search-capable provider entry registered for `XAI_API_KEY`. It makes xAI's
/// server-side web search usable by `web_search`; the chat path is unaffected.
///
/// The model comes from `XAI_SEARCH_MODEL`, then `XAI_MODEL`, else [`DEFAULT_XAI_SEARCH_MODEL`];
/// `WebIntelPolicy.search_model` overrides both per Case.
pub(crate) fn xai_search_provider(
    api_key: String,
    model: Option<String>,
    base_url: Option<String>,
) -> ProviderConfig {
    ProviderConfig {
        id: "xai".into(),
        name: "xAI (web search)".into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: base_url.unwrap_or_else(|| "https://api.x.ai/v1".into()),
        api_key,
        default_model: model.unwrap_or_else(|| DEFAULT_XAI_SEARCH_MODEL.into()),
        fast_model: None,
        web_intel: Some(WebIntelBackendKind::XaiResponses),
        max_output_tokens: None,
        max_concurrency: None,
        headers: Default::default(),
    }
}

/// The entry for `XAI_API_KEY`, from the environment; `None` when the key is unset or blank.
pub fn xai_search_provider_from_env() -> Option<ProviderConfig> {
    let non_empty = |value: String| {
        let trimmed = value.trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    };
    let key = std::env::var("XAI_API_KEY").ok().and_then(non_empty)?;
    let model = std::env::var("XAI_SEARCH_MODEL")
        .ok()
        .and_then(non_empty)
        .or_else(|| std::env::var("XAI_MODEL").ok().and_then(non_empty));
    let base_url = std::env::var("XAI_BASE_URL").ok().and_then(non_empty);
    Some(xai_search_provider(key, model, base_url))
}

/// Append `candidate` at the end of `providers`, so the first entry stays the main provider.
/// An entry the operator saved under the same id is left exactly as it is.
pub fn append_search_provider(
    providers: &mut Vec<ProviderConfig>,
    candidate: Option<ProviderConfig>,
) {
    let Some(candidate) = candidate else {
        return;
    };
    if providers.iter().any(|provider| provider.id == candidate.id) {
        return;
    }
    providers.push(candidate);
}

pub fn build_router(state: AppState) -> axum::Router {
    routes::router(state)
}
