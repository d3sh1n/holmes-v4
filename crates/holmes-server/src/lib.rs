//! Holmes v4 async `axum` backend, single-binary embedded SPA, and Case mission manager.

pub mod auth;
pub mod report;
pub mod routes;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use holmes_agent::{McpRegistry, McpServerConfig, MissionHandle, ProviderConfig, ProviderKind};
use holmes_kernel::{ActorRole, AssetProgramStore, CaseStore, derive_program_seed_from_case};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use tokio::sync::{Mutex, broadcast};

pub const VERSION: &str = "4.0.0";

/// Per-Case live runtime state (broker, approval waiters, SSE broadcast channel, active mission).
pub struct LiveCase {
    pub broker: RuntimeBroker,
    pub mission: Option<MissionHandle>,
}

#[derive(Clone)]
pub struct AppState {
    pub root_dir: PathBuf,
    pub operator_token: String,
    pub bound_port: Option<u16>,
    pub live_cases: Arc<Mutex<HashMap<String, LiveCase>>>,
    pub providers: Arc<Mutex<Vec<ProviderConfig>>>,
    pub mcp_configs: Arc<Mutex<Vec<McpServerConfig>>>,
    pub mcp_registry: McpRegistry,
}

impl AppState {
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
        let state = Self {
            root_dir,
            operator_token,
            bound_port: None,
            live_cases: Arc::new(Mutex::new(HashMap::new())),
            providers: Arc::new(Mutex::new(providers)),
            mcp_configs: Arc::new(Mutex::new(mcp_configs)),
            mcp_registry: McpRegistry::new(),
        };
        state.sync_programs_and_migrate_orphans();
        Ok(state)
    }

    pub fn with_bound_port(mut self, port: u16) -> Self {
        self.bound_port = Some(port);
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

    /// Ensure every readable Case on disk is linked to an `AssetProgram` and syncs its
    /// Scope + Cognition into `platform/programs/<program_id>/program.json`.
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
                    let (derived_id, _) = derive_program_seed_from_case(&st);
                    let focus: Vec<String> = st.targets.keys().cloned().collect();
                    if let Ok(updated) = store.link_program(
                        ActorRole::Runtime,
                        "program-migrator",
                        &derived_id,
                        focus,
                    ) {
                        st = updated;
                    }
                    derived_id
                }
            };
            let _ = pstore.sync_from_case(&pid, &st);
            // Carry over existing Case auth_profiles.json if Program shared vault is empty.
            let case_auth = dir.join("workspace/auth_profiles.json");
            if case_auth.is_file()
                && pstore
                    .read_shared_file(&pid, "auth_profiles.json")
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                && let Ok(raw) = fs::read_to_string(&case_auth)
                && !raw.trim().is_empty()
            {
                let _ = pstore.write_shared_file(&pid, "auth_profiles.json", &raw);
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
        let dir = self.case_dir(case_id)?;
        let mut guard = self.live_cases.lock().await;
        if let Some(live) = guard.get(case_id) {
            return Some(live.broker.clone());
        }
        let store = CaseStore::new(dir);
        let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
        let broker = RuntimeBroker::new(store, ApprovalHub::new(), tx).ok()?;
        guard.insert(
            case_id.to_string(),
            LiveCase {
                broker: broker.clone(),
                mission: None,
            },
        );
        Some(broker)
    }

    pub fn save_providers_disk(&self, list: &[ProviderConfig]) -> std::io::Result<()> {
        let path = self.root_dir.join("platform/providers.json");
        let bytes = serde_json::to_vec_pretty(list).unwrap_or_else(|_| b"[]".to_vec());
        fs::write(&path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn save_mcp_configs_disk(&self, list: &[McpServerConfig]) -> std::io::Result<()> {
        let path = self.root_dir.join("platform/mcp.json");
        let bytes = serde_json::to_vec_pretty(list).unwrap_or_else(|_| b"[]".to_vec());
        fs::write(&path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Best-effort reconnect of bundled `chrome-hook` browser engine + persisted MCP servers on startup.
    pub async fn reconnect_saved_mcp_servers(&self) {
        let opt_out_env = std::env::var("HOLMES_DISABLE_BUNDLED_BROWSER")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });
        let configs = self.mcp_configs.lock().await.clone();
        let has_explicit_chrome_hook_entry = configs.iter().any(|c| c.name == "chrome-hook");
        if !opt_out_env && !has_explicit_chrome_hook_entry {
            match self
                .mcp_registry
                .connect_bundled_chrome_hook(&self.root_dir)
                .await
            {
                Ok(rt) => {
                    tracing::info!(
                        browser_source = %rt.browser_source,
                        browser_bin = ?rt.browser_bin,
                        python_bin = ?rt.python_bin,
                        "Connected built-in bundled chrome-hook browser runtime"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Bundled chrome-hook browser runtime unavailable (run `holmes browser-pack` to provision)"
                    );
                }
            }
        }
        for cfg in configs {
            if !cfg.enabled {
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

fn load_mcp_configs(root_dir: &Path) -> Vec<McpServerConfig> {
    let path = root_dir.join("platform/mcp.json");
    fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<McpServerConfig>>(&bytes).ok())
        .unwrap_or_default()
}

fn load_or_seed_providers(root_dir: &Path) -> Vec<ProviderConfig> {
    let path = root_dir.join("platform/providers.json");
    if let Ok(bytes) = fs::read(&path)
        && let Ok(list) = serde_json::from_slice::<Vec<ProviderConfig>>(&bytes)
        && !list.is_empty()
    {
        return list;
    }
    let mut seeded = Vec::new();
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
        });
    }
    seeded
}

pub fn build_router(state: AppState) -> axum::Router {
    routes::router(state)
}
