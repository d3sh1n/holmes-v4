//! Zero-trust ephemeral read-only PoC loopback server & native CDP `Fetch.enable`
//! browser navigation gate (`v4.2.2` `P4.2`).
//!
//! Security Invariants:
//! 1. Never permits `file:`, `chrome:`, `devtools:`, `chrome-extension:`, `javascript:`, or
//!    `view-source:` schemes, and never relaxes Case Scope to host-wide loopback (`127.0.0.1:*`).
//! 2. Ephemeral PoC mounts serve a single workspace-jailed regular file opened via
//!    `open_nofollow_read` (no symlinks, no directory listing, `<= 512 KiB`) under an
//!    unpredictable `/__holmes_poc/<32-hex-token>/<filename>` path on an OS-assigned port,
//!    hard-denying collisions with Holmes server, `EgressProxy`, upstream proxy, LLM, or CDP ports.
//! 3. Navigation to an ephemeral PoC loopback URL is permitted **strictly and exclusively** when
//!    native CDP `Fetch.enable` per-request origin interception is active on the browser slot;
//!    external MCP or unintercepted browser sessions are unconditionally denied!

use std::collections::BTreeSet;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;

use crate::sandbox::{open_nofollow_read, resolve_jailed_path};
use crate::{Result, RuntimeError};

pub const MAX_EPHEMERAL_POC_BYTES: usize = 512 * 1024;
pub const DEFAULT_EPHEMERAL_POC_TTL: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct EphemeralPocGrant {
    pub port: u16,
    pub token_prefix: String,
    pub exact_path: String,
    pub expires_at: Instant,
}

struct ActivePocMount {
    grant: EphemeralPocGrant,
    handle: JoinHandle<()>,
}

impl Drop for ActivePocMount {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Default)]
pub struct EphemeralPocRegistry {
    mounts: Mutex<Vec<ActivePocMount>>,
    forbidden_ports: Mutex<BTreeSet<u16>>,
}

impl EphemeralPocRegistry {
    pub fn new() -> Self {
        let mut initial_forbidden = BTreeSet::from([18090u16, 9222u16, 9229u16]);
        if let Ok(port_str) = std::env::var("HOLMES_SERVER_PORT")
            && let Ok(p) = port_str.trim().parse::<u16>()
        {
            initial_forbidden.insert(p);
        }
        Self {
            mounts: Mutex::new(Vec::new()),
            forbidden_ports: Mutex::new(initial_forbidden),
        }
    }

    pub fn register_forbidden_port(&self, port: u16) {
        if port > 0
            && let Ok(mut guard) = self.forbidden_ports.lock()
        {
            guard.insert(port);
        }
    }

    pub fn is_forbidden_internal_port(&self, port: u16) -> bool {
        self.forbidden_ports
            .lock()
            .map(|g| g.contains(&port))
            .unwrap_or(true)
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        if let Ok(mut guard) = self.mounts.lock() {
            guard.retain(|m| m.grant.expires_at > now);
        }
    }

    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.mounts.lock() {
            guard.clear();
        }
    }

    /// Validate whether `parsed_url` is an active, non-expired ephemeral PoC loopback URL
    /// AND the caller holds an active native CDP `Fetch.enable` per-request interceptor (`v4.2.2` `P4.2`).
    pub fn allows_browser_url(
        &self,
        parsed_url: &Url,
        has_native_cdp_fetch_interception: bool,
    ) -> bool {
        if !has_native_cdp_fetch_interception {
            return false;
        }
        if parsed_url.scheme() != "http" {
            return false;
        }
        let Some(host) = parsed_url.host_str() else {
            return false;
        };
        if host != "127.0.0.1" {
            return false;
        }
        let Some(port) = parsed_url.port() else {
            return false;
        };
        if self.is_forbidden_internal_port(port) {
            return false;
        }
        let path = parsed_url.path();
        let now = Instant::now();
        let Ok(mut guard) = self.mounts.lock() else {
            return false;
        };
        guard.retain(|m| m.grant.expires_at > now);
        guard.iter().any(|m| {
            m.grant.port == port
                && path == m.grant.exact_path
                && path.starts_with(&m.grant.token_prefix)
        })
    }

    /// Mount a single workspace-jailed regular file via `open_nofollow_read` (no directory listing,
    /// no symlinks) onto an ephemeral `127.0.0.1:0` listener for native CDP browser PoC rendering.
    pub async fn mount_workspace_file(
        self: &Arc<Self>,
        workspace_dir: &Path,
        rel_path: &str,
        ttl: Duration,
    ) -> Result<String> {
        self.prune_expired();
        let resolved = resolve_jailed_path(workspace_dir, rel_path, false)?;
        let file = open_nofollow_read(&resolved)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(RuntimeError::Denied(
                "ephemeral PoC server refuses directories and non-regular files".into(),
            ));
        }
        if meta.len() > MAX_EPHEMERAL_POC_BYTES as u64 {
            return Err(RuntimeError::Denied(format!(
                "ephemeral PoC file exceeds {} KiB limit",
                MAX_EPHEMERAL_POC_BYTES / 1024
            )));
        }
        let mut body = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_EPHEMERAL_POC_BYTES as u64 + 1)
            .read_to_end(&mut body)?;
        if body.len() > MAX_EPHEMERAL_POC_BYTES {
            return Err(RuntimeError::Denied(
                "ephemeral PoC file grew past size limit".into(),
            ));
        }

        let file_name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| {
                !n.is_empty()
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            })
            .unwrap_or("poc.html");
        let content_type = match resolved
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("html")
            .to_ascii_lowercase()
            .as_str()
        {
            "js" | "mjs" => "application/javascript; charset=utf-8",
            "json" => "application/json; charset=utf-8",
            "svg" => "image/svg+xml",
            "txt" => "text/plain; charset=utf-8",
            _ => "text/html; charset=utf-8",
        };

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr: SocketAddr = listener.local_addr()?;
        let port = local_addr.port();
        if self.is_forbidden_internal_port(port) {
            return Err(RuntimeError::Denied(format!(
                "ephemeral PoC listener collided with protected internal port {port}"
            )));
        }

        let token = Uuid::new_v4().simple().to_string();
        let token_prefix = format!("/__holmes_poc/{token}/");
        let exact_path = format!("{token_prefix}{file_name}");
        let effective_ttl = ttl.min(Duration::from_secs(300));
        let expires_at = Instant::now() + effective_ttl;
        let expected_path = exact_path.clone();
        let payload = Arc::new(body);

        let handle = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + effective_ttl;
            loop {
                let accept_res = tokio::time::timeout_at(deadline, listener.accept()).await;
                let Ok(Ok((mut stream, _))) = accept_res else {
                    break;
                };
                let exp_path = expected_path.clone();
                let data = Arc::clone(&payload);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await
                    else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_head = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = req_head.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let raw_target = parts.next().unwrap_or("");
                    let clean_path = raw_target.split('?').next().unwrap_or("");
                    if !matches!(method, "GET" | "HEAD") || clean_path != exp_path {
                        let deny = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
                        let _ = stream.write_all(deny).await;
                        return;
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    if method == "GET" {
                        let _ = stream.write_all(&data).await;
                    }
                });
            }
        });

        let url = format!("http://127.0.0.1:{port}{exact_path}");
        let mut guard = self.mounts.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 16 {
            guard.remove(0);
        }
        guard.push(ActivePocMount {
            grant: EphemeralPocGrant {
                port,
                token_prefix,
                exact_path,
                expires_at,
            },
            handle,
        });
        Ok(url)
    }
}

/// Hard scheme & ephemeral-loopback preflight check shared by native CDP `BrowserSlot` AND
/// external MCP browser tool adapters (`v4.2.2` `P4.2`).
///
/// When `has_native_cdp_fetch_interception == false` (e.g. external MCP browser), ANY navigation
/// to an ephemeral PoC loopback URL is unconditionally rejected alongside `file:/chrome:/devtools:`.
pub fn validate_browser_navigation_url_zero_trust(
    raw_url: &str,
    state: &holmes_kernel::CaseState,
    ephemeral_registry: Option<&EphemeralPocRegistry>,
    has_native_cdp_fetch_interception: bool,
) -> Result<Url> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| RuntimeError::Denied(format!("invalid browser URL '{trimmed}': {e}")))?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(RuntimeError::Denied(format!(
            "browser navigation protocol '{scheme}:' is hard-blocked by zero-trust sandbox policy"
        )));
    }
    let Some(host) = parsed.host_str() else {
        return Err(RuntimeError::Denied(
            "browser navigation URL is missing host".into(),
        ));
    };
    let port = parsed.port_or_known_default();
    let eff_port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    crate::oob_daemon::check_not_self_oob_target(host, eff_port, &[])?;

    if let Some(reg) = ephemeral_registry
        && parsed.path().starts_with("/__holmes_poc/")
    {
        if !has_native_cdp_fetch_interception {
            return Err(RuntimeError::Denied(
                "ephemeral PoC loopback URL requires active native CDP Fetch.enable per-request interception (external/unintercepted browser sessions are forbidden)"
                    .into(),
            ));
        }
        if reg.allows_browser_url(&parsed, true) {
            return Ok(parsed);
        }
        return Err(RuntimeError::Denied(
            "ephemeral PoC loopback token/port is invalid, expired, or targets a protected port"
                .into(),
        ));
    }

    if let Some(rule) = state.policy.denied_by(host, parsed.path()) {
        return Err(crate::broker::operator_ban_error(rule));
    }
    if let Some(hold) = state.policy.held_by(host, parsed.path()) {
        return Err(crate::broker::pending_chat_hold_error(hold));
    }
    if !state.is_network_in_scope(host, port) {
        if parsed.path().starts_with("/__holmes_poc/") && !has_native_cdp_fetch_interception {
            return Err(RuntimeError::Denied(
                "ephemeral PoC loopback URL requires active native CDP Fetch.enable per-request interception (external/unintercepted browser sessions are forbidden)"
                    .into(),
            ));
        }
        return Err(RuntimeError::Denied(format!(
            "browser navigation host '{host}' (port {:?}) is outside authorized Case Scope",
            port
        )));
    }
    Ok(parsed)
}
