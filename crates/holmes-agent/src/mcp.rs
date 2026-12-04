//! JSON-RPC 2.0 stdio MCP (Model Context Protocol) client bridge.
//!
//! Lets operators plug external security research MCP servers (Ghidra, IDA,
//! Droid-ASC, Chrome-Hook, Nuclei, etc.) into Holmes v4 while routing every
//! invocation through `RuntimeBroker`'s artifact capture and audit trail.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::{AgentError, Result};

const SAFE_MCP_HOST_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PATHEXT",
    "WINDIR",
    "COMSPEC",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "CHROME_HOOK_PROXY",
    "CHROME_HOOK_PROJECT",
    "HOLMES_ALLOWED_WORKSPACE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "npm_config_registry",
    "NPM_CONFIG_REGISTRY",
    "npm_config_cache",
    "NPM_CONFIG_CACHE",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_CACHE_DIR",
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "DISPLAY",
    "SYSTEMROOT",
];

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

impl McpServerConfig {
    pub fn is_active(&self) -> bool {
        self.enabled && !self.disabled
    }
}

fn default_enabled() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub server: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

struct StdioTransport {
    child: Option<Child>,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        #[cfg(unix)]
        if let Some(pid) = child.id()
            && pid > 1
        {
            // Send `SIGTERM` to the entire MCP process group first (`#60.3`), then grant a 350ms
            // cleanup window (so `docker run -i --rm` wrappers can remove their container cleanly,
            // `#82.2`) before escalating to group `SIGKILL` (`9`).
            unsafe {
                let _ = kill(-(pid as i32), 15);
            }
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if tokio::time::timeout(std::time::Duration::from_millis(350), child.wait())
                        .await
                        .is_err()
                    {
                        unsafe {
                            let _ = kill(-(pid as i32), 9);
                        }
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                    }
                });
                return;
            }
        }
        let _ = child.start_kill();
    }
}

pub struct McpClient {
    name: String,
    cfg: McpServerConfig,
    transport: Mutex<StdioTransport>,
    next_id: AtomicU64,
    tools: Vec<McpToolInfo>,
}

impl McpClient {
    fn spawn_transport(cfg: &McpServerConfig) -> Result<StdioTransport> {
        let mut cmd = Command::new(&cfg.command);
        cmd.env_clear()
            .kill_on_drop(cfg!(not(unix)))
            .args(&cfg.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        cmd.process_group(0);
        for &key in SAFE_MCP_HOST_ENV_VARS {
            if let Ok(val) = std::env::var(key)
                && !val.is_empty()
            {
                cmd.env(key, val);
            }
        }
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().map_err(|e| {
            AgentError::Mcp(format!(
                "failed to launch MCP server '{}' ({}): {e}",
                cfg.name, cfg.command
            ))
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| AgentError::Mcp("MCP stdin unavailable".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AgentError::Mcp("MCP stdout unavailable".into()))?;
        Ok(StdioTransport {
            child: Some(child),
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    pub async fn connect(cfg: &McpServerConfig) -> Result<Self> {
        let tr = Self::spawn_transport(cfg)?;
        let mut client = Self {
            name: cfg.name.clone(),
            cfg: cfg.clone(),
            transport: Mutex::new(tr),
            next_id: AtomicU64::new(1),
            tools: Vec::new(),
        };

        // MCP handshake: initialize -> notifications/initialized -> tools/list.
        let _ = client
            .rpc_once(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "holmes-v4", "version": "4.0.0" }
                }),
            )
            .await?;
        client
            .notify("notifications/initialized", json!({}))
            .await?;
        let list_res = client.rpc_once("tools/list", json!({})).await?;
        if let Some(arr) = list_res.get("tools").and_then(Value::as_array) {
            for t in arr {
                let Some(name) = t.get("name").and_then(Value::as_str) else {
                    continue;
                };
                client.tools.push(McpToolInfo {
                    server: cfg.name.clone(),
                    name: name.to_string(),
                    description: t
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    input_schema: t
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object"})),
                });
            }
        }
        Ok(client)
    }

    async fn reconnect(&self) -> Result<()> {
        let new_tr = Self::spawn_transport(&self.cfg)?;
        {
            let mut guard = self.transport.lock().await;
            *guard = new_tr;
        }
        let _ = self
            .rpc_once(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "holmes-v4", "version": "4.0.0" }
                }),
            )
            .await?;
        self.notify("notifications/initialized", json!({})).await?;
        Ok(())
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn cfg(&self) -> &McpServerConfig {
        &self.cfg
    }

    pub fn tools(&self) -> &[McpToolInfo] {
        &self.tools
    }

    pub async fn call_tool(&self, tool_name: &str, arguments: Value) -> Result<Value> {
        self.rpc(
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        )
        .await
    }

    async fn notify(&self, method: &str, params: Value) -> Result<()> {
        let mut tr = self.transport.lock().await;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))?;
        tokio::time::timeout(Duration::from_secs(15), async {
            tr.stdin.write_all(line.as_bytes()).await?;
            tr.stdin.write_all(b"\n").await?;
            tr.stdin.flush().await?;
            Ok::<(), AgentError>(())
        })
        .await
        .map_err(|_| AgentError::Mcp(format!("MCP '{}' notify '{method}' timed out", self.name)))?
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        match self.rpc_once(method, params.clone()).await {
            Ok(v) => Ok(v),
            Err(err) if is_mcp_transport_dead(&err) => {
                tracing::warn!(
                    server = %self.name,
                    error = %err,
                    "MCP child process transport lost; attempting single reconnect"
                );
                self.reconnect().await?;
                self.rpc_once(method, params).await
            }
            Err(err) => Err(err),
        }
    }

    async fn rpc_once(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut tr = self.transport.lock().await;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;

        let io_fut = async {
            tr.stdin.write_all(line.as_bytes()).await?;
            tr.stdin.write_all(b"\n").await?;
            tr.stdin.flush().await?;

            let mut raw = String::new();
            loop {
                raw.clear();
                let n = tr.stdout.read_line(&mut raw).await?;
                if n == 0 {
                    return Err(AgentError::Mcp(format!(
                        "MCP server '{}' closed stdout unexpectedly",
                        self.name
                    )));
                }
                let Ok(msg) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                // Ignore server-initiated requests/notifications (`method` present); if the server
                // sent a request with an `id`, reply `-32601 Method not found` so it never hangs (#54.5).
                if msg.get("method").is_some() {
                    if let Some(srv_id) = msg.get("id") {
                        let err_reply = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": srv_id,
                            "error": { "code": -32601, "message": "Method not supported by client" }
                        }))?;
                        let _ = tr.stdin.write_all(err_reply.as_bytes()).await;
                        let _ = tr.stdin.write_all(b"\n").await;
                        let _ = tr.stdin.flush().await;
                    }
                    continue;
                }
                if msg.get("id").and_then(Value::as_u64) == Some(id) {
                    if let Some(err) = msg.get("error") {
                        return Err(AgentError::Mcp(format!("MCP {} error: {err}", self.name)));
                    }
                    return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
                }
            }
        };

        tokio::time::timeout(Duration::from_secs(60), io_fut)
            .await
            .map_err(|_| AgentError::Mcp(format!("MCP '{}' RPC '{method}' timed out", self.name)))?
    }
}

fn is_mcp_transport_dead(err: &AgentError) -> bool {
    match err {
        AgentError::Io(_) => true,
        AgentError::Mcp(msg) => {
            msg.contains("closed stdout unexpectedly") || msg.contains("Broken pipe")
        }
        _ => false,
    }
}

#[derive(Clone, Default)]
pub struct McpRegistry {
    clients: Arc<Mutex<BTreeMap<String, Arc<McpClient>>>>,
    tools_cache: Arc<std::sync::RwLock<BTreeMap<String, Vec<McpToolInfo>>>>,
    active_chrome_hook_project: Arc<Mutex<Option<String>>>,
}

impl McpRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn connect_server(&self, cfg: &McpServerConfig) -> Result<Vec<McpToolInfo>> {
        let client = Arc::new(McpClient::connect(cfg).await?);
        let tools = client.tools().to_vec();
        if cfg.name == "chrome-hook" {
            *self.active_chrome_hook_project.lock().await = None;
        }
        if let Ok(mut cache) = self.tools_cache.write() {
            cache.insert(cfg.name.clone(), tools.clone());
        }
        self.clients.lock().await.insert(cfg.name.clone(), client);
        Ok(tools)
    }

    /// Provision the bundled Chromium + embedded `chrome-hook` runtime under `platform_root`
    /// and auto-connect the `chrome-hook` MCP server if not already registered.
    pub async fn connect_bundled_chrome_hook(
        &self,
        platform_root: &std::path::Path,
    ) -> Result<holmes_runtime::BundledBrowserRuntime> {
        let rt = holmes_runtime::ensure_bundled_browser_runtime(platform_root, false)
            .map_err(|e| AgentError::Mcp(format!("bundled browser init failed: {e}")))?;
        if self.has_server("chrome-hook").await {
            return Ok(rt);
        }
        let Some(ref py) = rt.python_bin else {
            return Err(AgentError::Mcp(
                "no Python 3 interpreter with `mcp` + (`patchright` or `playwright`) found for bundled chrome-hook".into(),
            ));
        };
        let mut env = BTreeMap::new();
        env.insert(
            "HOLMES_CHROME_HOOK_ROOT".into(),
            rt.data_root.to_string_lossy().into_owned(),
        );
        env.insert("PYTHONDONTWRITEBYTECODE".into(), "1".into());
        if let Some(ref bin) = rt.browser_bin {
            let bin_str = bin.to_string_lossy().into_owned();
            env.insert("HOLMES_BUNDLED_BROWSER_BIN".into(), bin_str.clone());
            env.insert("HOLMES_CHROME_BIN".into(), bin_str);
        }
        let local_pw = rt.browsers_dir.join("ms-playwright");
        if local_pw.is_dir() {
            env.insert(
                "PLAYWRIGHT_BROWSERS_PATH".into(),
                local_pw.to_string_lossy().into_owned(),
            );
        }
        let cfg = McpServerConfig {
            name: "chrome-hook".into(),
            command: py.to_string_lossy().into_owned(),
            args: vec![rt.server_py.to_string_lossy().into_owned()],
            env,
            enabled: true,
            disabled: false,
        };
        self.connect_server(&cfg).await?;
        Ok(rt)
    }

    pub async fn has_server(&self, name: &str) -> bool {
        self.clients.lock().await.contains_key(name)
    }

    pub async fn server_count(&self) -> usize {
        self.clients.lock().await.len()
    }

    pub async fn connected_configs(&self) -> Vec<McpServerConfig> {
        let guard = self.clients.lock().await;
        guard.values().map(|c| c.cfg().clone()).collect()
    }

    pub async fn tool_properties(
        &self,
        server: &str,
        tool: &str,
    ) -> std::collections::BTreeSet<String> {
        let guard = self.clients.lock().await;
        let Some(client) = guard.get(server) else {
            return std::collections::BTreeSet::new();
        };
        client
            .tools()
            .iter()
            .find(|t| t.name == tool)
            .and_then(|t| t.input_schema.get("properties"))
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn remove_server(&self, name: &str) -> bool {
        if name == "chrome-hook" {
            *self.active_chrome_hook_project.lock().await = None;
        }
        if let Ok(mut cache) = self.tools_cache.write() {
            cache.remove(name);
        }
        self.clients.lock().await.remove(name).is_some()
    }

    pub async fn all_tools(&self) -> Vec<McpToolInfo> {
        let guard = self.clients.lock().await;
        let out: Vec<McpToolInfo> = guard
            .values()
            .flat_map(|c| c.tools().iter().cloned())
            .collect();
        if let Ok(mut cache) = self.tools_cache.write()
            && !guard.is_empty()
        {
            for (srv, cli) in guard.iter() {
                cache.insert(srv.clone(), cli.tools().to_vec());
            }
        }
        out
    }

    /// Non-blocking snapshot of connected MCP tools for per-turn dynamic capability projection (`#94` Item 1).
    pub fn all_tools_sync(&self) -> Vec<McpToolInfo> {
        self.tools_cache
            .read()
            .map(|cache| cache.values().flatten().cloned().collect())
            .unwrap_or_default()
    }

    /// Populate synthetic MCP tool metadata for unit tests without spawning a child stdio server.
    pub fn set_cached_tools_for_test(&self, server: &str, tools: Vec<McpToolInfo>) {
        if let Ok(mut cache) = self.tools_cache.write() {
            cache.insert(server.to_string(), tools);
        }
    }

    pub async fn call(&self, server: &str, tool: &str, arguments: Value) -> Result<Value> {
        let client = self
            .clients
            .lock()
            .await
            .get(server)
            .cloned()
            .ok_or_else(|| AgentError::Mcp(format!("unknown MCP server '{server}'")))?;
        client.call_tool(tool, arguments).await
    }

    /// Atomically pin `chrome-hook`'s active project to `case_id`, invoke `tool`,
    /// and optionally persist `slot` state to disk without cross-Case interleaving.
    pub async fn call_chrome_hook_for_case(
        &self,
        case_id: &str,
        tool: &str,
        arguments: Value,
        persist_slot_after: Option<&str>,
    ) -> Result<(Value, Option<Value>)> {
        let client = self
            .clients
            .lock()
            .await
            .get("chrome-hook")
            .cloned()
            .ok_or_else(|| AgentError::Mcp("unknown MCP server 'chrome-hook'".into()))?;
        let mut proj_guard = self.active_chrome_hook_project.lock().await;
        if proj_guard.as_deref() != Some(case_id)
            || matches!(
                tool,
                "browser_launch" | "browser_open_real" | "browser_attach"
            )
        {
            if let Err(err) = client
                .call_tool("browser_set_project", json!({ "project": case_id }))
                .await
            {
                *proj_guard = None;
                return Err(err);
            }
            *proj_guard = Some(case_id.to_string());
        }
        let main_res = match client.call_tool(tool, arguments).await {
            Ok(v) => v,
            Err(err) => {
                *proj_guard = None;
                return Err(err);
            }
        };
        let persist_res = if let Some(slot) = persist_slot_after {
            client
                .call_tool("browser_persist", json!({ "slot": slot }))
                .await
                .ok()
        } else {
            None
        };
        Ok((main_res, persist_res))
    }

    /// Automatically persist and close any live `chrome-hook` browser slots owned by `actor_prefix`
    /// (or all slots when `actor_prefix == "*"`) so headless Chromium instances never leak across intents.
    pub async fn close_actor_chrome_hook_slots(&self, case_id: &str, actor_prefix: &str) {
        self.close_actor_chrome_hook_slots_ext(case_id, actor_prefix, actor_prefix != "*")
            .await;
    }

    pub async fn close_case_chrome_hook_slots(&self, case_id: &str, close_real: bool) {
        self.close_actor_chrome_hook_slots_ext(case_id, "*", close_real)
            .await;
    }

    async fn close_actor_chrome_hook_slots_ext(
        &self,
        case_id: &str,
        actor_prefix: &str,
        close_real: bool,
    ) {
        let Some(client) = self.clients.lock().await.get("chrome-hook").cloned() else {
            return;
        };
        let mut proj_guard = self.active_chrome_hook_project.lock().await;
        if proj_guard.as_deref() != Some(case_id) {
            if client
                .call_tool("browser_set_project", json!({ "project": case_id }))
                .await
                .is_err()
            {
                *proj_guard = None;
                return;
            }
            *proj_guard = Some(case_id.to_string());
        }
        if actor_prefix == "*" {
            let _ = client
                .call_tool(
                    "browser_close",
                    json!({ "all_slots": true, "persist": true, "close_real": close_real }),
                )
                .await;
            return;
        }
        let Ok(sess_val) = client.call_tool("browser_sessions", json!({})).await else {
            return;
        };
        let Some(txt) = sess_val.pointer("/content/0/text").and_then(Value::as_str) else {
            return;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(txt) else {
            return;
        };
        let norm_case: String = case_id
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(64)
            .collect();
        let prefix_lc = actor_prefix.to_ascii_lowercase();
        let sub_prefix = format!("{prefix_lc}-");
        let mut closed_primary = false;
        if let Some(items) = parsed.get("sessions").and_then(Value::as_array) {
            for item in items {
                let launched = item
                    .get("launched")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let proj = item.get("project").and_then(Value::as_str).unwrap_or("");
                let slot = item.get("slot").and_then(Value::as_str).unwrap_or("");
                if proj == norm_case
                    && (slot == prefix_lc || slot.starts_with(&sub_prefix))
                    && launched
                {
                    if slot == prefix_lc {
                        closed_primary = true;
                    }
                    let _ = client
                        .call_tool(
                            "browser_close",
                            json!({ "slot": slot, "persist": true, "close_real": true }),
                        )
                        .await;
                }
            }
        }
        if !closed_primary {
            // Also reap any detached `browser_open_real` process opened for this worker's primary slot
            // even if `browser_attach` was never completed (#62.6).
            let _ = client
                .call_tool(
                    "browser_close",
                    json!({ "slot": prefix_lc, "persist": true, "close_real": true }),
                )
                .await;
        }
    }
}
