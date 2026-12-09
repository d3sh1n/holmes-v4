//! Upstream HTTP/SOCKS5 proxy resolution, validation, and connectivity probing.

use std::time::{Duration, Instant};

use holmes_kernel::CaseState;
use url::Url;

use super::{RuntimeBroker, SharedGlobalProxy};
use crate::{Result, RuntimeError};

impl RuntimeBroker {
    pub async fn refresh_upstream_proxy_cache(&self) {
        let guard = self.proxy.lock().await;
        if let Some(p) = guard.as_ref() {
            p.clear_upstream_clients();
            p.abort_active_connections();
        }
    }

    /// Build a `reqwest::Proxy` from structured `UpstreamProxyConfig` using explicit decoded
    /// `.basic_auth(u, p)` or `.custom_http_auth(HeaderValue)` so passwords containing `@`, `:`, `#`,
    /// `/`, or `%` work 100% reliably across HTTP, HTTPS, SOCKS5, and SOCKS5h.
    pub fn build_reqwest_proxy_from_config(
        cfg: &holmes_kernel::UpstreamProxyConfig,
    ) -> Result<reqwest::Proxy> {
        cfg.validate()
            .map_err(|e| RuntimeError::Denied(e.to_string()))?;
        let base = cfg.to_base_proxy_url_without_auth().ok_or_else(|| {
            RuntimeError::Denied("upstream proxy is disabled or missing host:port".into())
        })?;
        let mut px = reqwest::Proxy::all(&base).map_err(|e| {
            RuntimeError::Denied(format!(
                "upstream proxy '{base}' failed to initialize (fail-closed, refusing direct egress): {e}"
            ))
        })?;
        match cfg.auth_mode {
            holmes_kernel::UpstreamProxyAuthMode::None => {}
            holmes_kernel::UpstreamProxyAuthMode::Basic => {
                let u = cfg.username.as_deref().unwrap_or("");
                let p = cfg.password.as_deref().unwrap_or("");
                if !u.is_empty() || !p.is_empty() {
                    px = px.basic_auth(u, p);
                }
            }
            holmes_kernel::UpstreamProxyAuthMode::CustomHeader => {
                let hdr = cfg.custom_auth_header.as_deref().unwrap_or("").trim();
                let hv = reqwest::header::HeaderValue::from_str(hdr).map_err(|e| {
                    RuntimeError::Denied(format!("invalid Proxy-Authorization header value: {e}"))
                })?;
                px = px.custom_http_auth(hv);
            }
        }
        Ok(px)
    }

    /// Execute a bounded connectivity & authentication probe through `cfg` against `target_url`,
    /// returning a structured JSON payload classifying `200`, `407 Proxy Authentication Required`,
    /// SOCKS5 RFC 1929 auth failure, TLS self-signed cert rejection, and connection timeouts.
    pub async fn probe_upstream_proxy_connectivity(
        cfg: &holmes_kernel::UpstreamProxyConfig,
        target_url: &Url,
    ) -> Result<serde_json::Value> {
        fn format_err_chain(err: &dyn std::error::Error) -> String {
            let mut parts = vec![err.to_string()];
            let mut cur = err.source();
            while let Some(src) = cur {
                let s = src.to_string();
                if !parts.iter().any(|p| p.contains(&s)) {
                    parts.push(s);
                }
                cur = src.source();
            }
            parts.join(": ")
        }

        let via_proxy = cfg.to_masked_display_url().unwrap_or_else(|| {
            format!(
                "{}://{}:{}",
                cfg.normalized_scheme(),
                cfg.clean_host(),
                cfg.port
            )
        });
        let reqwest_proxy = Self::build_reqwest_proxy_from_config(cfg)?;
        let client = reqwest::Client::builder()
            .proxy(reqwest_proxy)
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(cfg.tls_insecure)
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(10))
            .user_agent("Holmes-Proxy-Probe/4.5")
            .build()
            .map_err(RuntimeError::from)?;

        let started = Instant::now();
        match client.get(target_url.as_str()).send().await {
            Ok(resp) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let status = resp.status().as_u16();
                if status == 407 {
                    let proxy_auth_hint = resp
                        .headers()
                        .get("proxy-authenticate")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("Basic");
                    Ok(serde_json::json!({
                        "ok": false,
                        "status": status,
                        "latency_ms": latency_ms,
                        "via_proxy": via_proxy,
                        "target_url": target_url.as_str(),
                        "error_kind": "proxy_auth_required",
                        "message": format!(
                            "上游代理返回 HTTP 407 Proxy Authentication Required（要求认证方式: {proxy_auth_hint}），请检查代理用户名、密码或认证头（{latency_ms} ms）"
                        ),
                    }))
                } else if status < 500 {
                    Ok(serde_json::json!({
                        "ok": true,
                        "status": status,
                        "latency_ms": latency_ms,
                        "via_proxy": via_proxy,
                        "target_url": target_url.as_str(),
                        "error_kind": serde_json::Value::Null,
                        "message": format!(
                            "代理连通且认证成功：经 {via_proxy} 访问目标返回 HTTP {status}（{latency_ms} ms）"
                        ),
                    }))
                } else {
                    Ok(serde_json::json!({
                        "ok": false,
                        "status": status,
                        "latency_ms": latency_ms,
                        "via_proxy": via_proxy,
                        "target_url": target_url.as_str(),
                        "error_kind": "upstream_gateway_error",
                        "message": format!(
                            "代理连接已建立，但上游代理网关或目标站点返回 HTTP {status}（{latency_ms} ms）"
                        ),
                    }))
                }
            }
            Err(err) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let detail = format_err_chain(&err);
                let detail_lc = detail.to_ascii_lowercase();
                let (error_kind, message) = if detail_lc.contains("407")
                    || detail_lc.contains("proxy authentication")
                    || (detail_lc.contains("socks")
                        && (detail_lc.contains("auth") || detail_lc.contains("password")))
                {
                    (
                        "proxy_auth_failed",
                        format!(
                            "代理身份认证被拒绝（407 / SOCKS5 认证失败），请核对用户名、密码或 Proxy-Authorization 头：{detail}"
                        ),
                    )
                } else if detail_lc.contains("certificate")
                    || detail_lc.contains("tls")
                    || detail_lc.contains("ssl")
                    || detail_lc.contains("unknown issuer")
                {
                    (
                        "tls_error",
                        format!(
                            "TLS 证书校验或握手失败（若上游为 Burp / mitmproxy / Yakit，请勾选「信任上游 MITM 自签名证书」）：{detail}"
                        ),
                    )
                } else if err.is_timeout() || detail_lc.contains("timed out") {
                    (
                        "timeout",
                        format!(
                            "连接上游代理 {via_proxy} 或目标站点超时（{latency_ms} ms）：{detail}"
                        ),
                    )
                } else if detail_lc.contains("connection refused") {
                    (
                        "connection_refused",
                        format!(
                            "无法连接到上游代理 {}:{}（Connection refused，请确认代理服务已启动且监听端口正确）",
                            cfg.clean_host(),
                            cfg.port
                        ),
                    )
                } else {
                    ("transport_error", format!("代理连通性测试失败：{detail}"))
                };
                Ok(serde_json::json!({
                    "ok": false,
                    "status": serde_json::Value::Null,
                    "latency_ms": latency_ms,
                    "via_proxy": via_proxy,
                    "target_url": target_url.as_str(),
                    "error_kind": error_kind,
                    "message": message,
                }))
            }
        }
    }

    pub fn resolve_upstream_proxy_config_checked(
        state: &CaseState,
        global: Option<&SharedGlobalProxy>,
    ) -> Result<Option<holmes_kernel::UpstreamProxyConfig>> {
        if state.policy.has_explicit_direct_proxy_override() {
            return Ok(None);
        }
        if let Some(ref cfg) = state.policy.upstream_proxy_config {
            cfg.validate()
                .map_err(|e| RuntimeError::Denied(e.to_string()))?;
            return Ok(cfg.enabled.then(|| cfg.clone()));
        }
        if let Some(raw) = state
            .policy
            .upstream_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cfg = holmes_kernel::UpstreamProxyConfig::parse_smart(raw).map_err(|e| {
                RuntimeError::Denied(format!(
                    "invalid upstream proxy '{}' (fail-closed, refusing direct egress): {e}",
                    holmes_kernel::mask_proxy_url_credentials(raw)
                ))
            })?;
            return Ok(Some(cfg));
        }
        if let Some(g_handle) = global
            && let Ok(g_read) = g_handle.read()
            && let Some(ref g_cfg) = *g_read
            && g_cfg.enabled
            && !g_cfg.clean_host().is_empty()
        {
            g_cfg
                .validate()
                .map_err(|e| RuntimeError::Denied(e.to_string()))?;
            return Ok(Some(g_cfg.clone()));
        }
        if let Ok(env_raw) = std::env::var("HOLMES_UPSTREAM_PROXY") {
            let trimmed = env_raw.trim();
            if !trimmed.is_empty() {
                let cfg = holmes_kernel::UpstreamProxyConfig::parse_smart(trimmed).map_err(|e| {
                    RuntimeError::Denied(format!(
                        "invalid HOLMES_UPSTREAM_PROXY '{}' (fail-closed, refusing direct egress): {e}",
                        holmes_kernel::mask_proxy_url_credentials(trimmed)
                    ))
                })?;
                return Ok(Some(cfg));
            }
        }
        Ok(None)
    }

    pub fn effective_upstream_proxy_config_checked(
        &self,
        state: &CaseState,
    ) -> Result<Option<holmes_kernel::UpstreamProxyConfig>> {
        let gh = self.global_proxy_handle();
        Self::resolve_upstream_proxy_config_checked(state, Some(&gh))
    }

    pub fn effective_upstream_proxy_config_for(
        broker: &Self,
        state: &CaseState,
    ) -> Option<holmes_kernel::UpstreamProxyConfig> {
        broker
            .effective_upstream_proxy_config_checked(state)
            .ok()
            .flatten()
    }

    /// Fail-closed validation of `CaseState.policy.upstream_proxy` or `HOLMES_UPSTREAM_PROXY`.
    /// Never silently drops a malformed or unsupported proxy URL back to direct egress.
    pub fn effective_upstream_proxy_checked(state: &CaseState) -> Result<Option<String>> {
        Ok(
            Self::resolve_upstream_proxy_config_checked(state, None)?
                .and_then(|c| c.to_proxy_url()),
        )
    }

    /// Resolve effective upstream proxy (`CaseState.policy.upstream_proxy` or `HOLMES_UPSTREAM_PROXY` env).
    pub fn effective_upstream_proxy(state: &CaseState) -> Option<String> {
        Self::effective_upstream_proxy_checked(state).ok().flatten()
    }
}
