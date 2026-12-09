//! System settings routes for LLM providers, global upstream proxy, and MCP servers.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use holmes_agent::{
    ChatRequest, LlmMessage, McpServerConfig, ProviderConfig, ProviderKind, build_provider,
};
use holmes_kernel::{CaseStore, UpstreamProxyConfig, mask_proxy_url_credentials};
use holmes_runtime::RuntimeBroker;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{api_err, flag_on};
use crate::AppState;

pub(super) async fn list_providers(State(state): State<AppState>) -> impl IntoResponse {
    let masked: Vec<ProviderConfig> = state
        .providers
        .lock()
        .await
        .iter()
        .map(ProviderConfig::masked)
        .collect();
    Json(json!({ "providers": masked }))
}

#[derive(Deserialize, Default)]
pub(super) struct SaveProviderQuery {
    create: Option<String>,
}

fn normalize_provider_base_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

pub(super) async fn save_provider(
    State(state): State<AppState>,
    Query(q): Query<SaveProviderQuery>,
    Json(raw): Json<Value>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let has_web_intel_field = raw.as_object().is_some_and(|m| m.contains_key("web_intel"));
    let has_max_tokens_field = raw
        .as_object()
        .is_some_and(|m| m.contains_key("max_output_tokens") || m.contains_key("max_tokens"));
    let has_max_concurrency_field = raw
        .as_object()
        .is_some_and(|m| m.contains_key("max_concurrency"));
    let has_headers_field = raw.as_object().is_some_and(|m| m.contains_key("headers"));
    let mut cfg: ProviderConfig = serde_json::from_value(raw).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("invalid provider config: {e}"),
        )
    })?;
    let create_only = flag_on(&q.create);
    let mut list = state.providers.lock().await;
    if let Some(existing) = list.iter_mut().find(|p| p.id == cfg.id) {
        if create_only {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!(
                    "Provider id '{}' already exists; choose a distinct name/id or edit the existing entry",
                    cfg.id
                ),
            ));
        }
        let existing_masked = existing.masked();
        let incoming = cfg.api_key.trim();
        if incoming.is_empty() || incoming == "***" || incoming == existing_masked.api_key {
            cfg.api_key = existing.api_key.clone();
        }
        if !has_web_intel_field {
            cfg.web_intel = existing.web_intel;
        }
        if !has_max_tokens_field {
            cfg.max_output_tokens = existing.max_output_tokens;
        }
        if !has_max_concurrency_field {
            cfg.max_concurrency = existing.max_concurrency;
        }
        if !has_headers_field {
            cfg.headers = existing.headers.clone();
        } else {
            for (k, v) in &mut cfg.headers {
                if let Some(masked_v) = existing_masked.headers.get(k)
                    && (v == "***" || v == masked_v)
                    && let Some(orig_v) = existing.headers.get(k)
                {
                    *v = orig_v.clone();
                }
            }
        }
        *existing = cfg;
    } else {
        list.push(cfg);
    }
    state
        .save_providers_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub(super) struct TestProviderReq {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: String,
    kind: ProviderKind,
    base_url: String,
    #[serde(default)]
    api_key: String,
    default_model: String,
    #[serde(default)]
    fast_model: Option<String>,
    #[serde(default)]
    max_concurrency: Option<usize>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

pub(super) async fn test_provider(
    State(state): State<AppState>,
    Json(req): Json<TestProviderReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut cfg = ProviderConfig {
        id: req.id.unwrap_or_else(|| "test-unsaved".into()),
        name: if req.name.is_empty() {
            "Test Provider".into()
        } else {
            req.name
        },
        kind: req.kind,
        base_url: req.base_url,
        api_key: req.api_key,
        default_model: req.default_model,
        fast_model: req.fast_model,
        web_intel: None,
        max_output_tokens: None,
        max_concurrency: req.max_concurrency,
        headers: req.headers,
    };
    {
        let list = state.providers.lock().await;
        if let Some(existing) = list.iter().find(|p| p.id == cfg.id) {
            let existing_masked = existing.masked();
            let incoming = cfg.api_key.trim();
            if incoming.is_empty() || incoming == "***" || incoming == existing_masked.api_key {
                // Issue #10.3: refuse to forward stored secret to a different `base_url`!
                if normalize_provider_base_url(&cfg.base_url)
                    != normalize_provider_base_url(&existing.base_url)
                {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        "Enter the API key explicitly when testing a changed base_url (stored key is bound to its saved endpoint)",
                    ));
                }
                cfg.api_key = existing.api_key.clone();
            }
            if cfg.headers.is_empty() && !existing.headers.is_empty() {
                if normalize_provider_base_url(&cfg.base_url)
                    == normalize_provider_base_url(&existing.base_url)
                {
                    cfg.headers = existing.headers.clone();
                }
            } else if normalize_provider_base_url(&cfg.base_url)
                == normalize_provider_base_url(&existing.base_url)
            {
                for (k, v) in &mut cfg.headers {
                    if let Some(masked_v) = existing_masked.headers.get(k)
                        && (v == "***" || v == masked_v)
                        && let Some(orig_v) = existing.headers.get(k)
                    {
                        *v = orig_v.clone();
                    }
                }
            }
        }
    }
    let provider =
        build_provider(&cfg).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let started = std::time::Instant::now();
    let ping_req = ChatRequest {
        model: cfg.default_model.clone(),
        system: "Reply with the single word READY.".into(),
        messages: vec![LlmMessage::User {
            content: "Ping".into(),
        }],
        tools: Vec::new(),
        tool_choice: holmes_agent::provider::ToolChoicePolicy::Auto,
        temperature: Some(0.0),
        max_tokens: Some(24),
    };
    match tokio::time::timeout(Duration::from_secs(15), provider.complete(ping_req)).await {
        Ok(Ok(resp)) => Ok(Json(json!({
            "ok": true,
            "latency_ms": started.elapsed().as_millis() as u64,
            "model": cfg.default_model,
            "reply_preview": resp.text.trim().chars().take(80).collect::<String>(),
        }))),
        Ok(Err(err)) => Ok(Json(json!({
            "ok": false,
            "latency_ms": started.elapsed().as_millis() as u64,
            "model": cfg.default_model,
            "error": err.to_string(),
        }))),
        Err(_) => Ok(Json(json!({
            "ok": false,
            "latency_ms": 15_000,
            "model": cfg.default_model,
            "error": "connection test timed out after 15s",
        }))),
    }
}

pub(super) async fn delete_provider(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut list = state.providers.lock().await;
    let before = list.len();
    list.retain(|p| p.id != provider_id);
    if list.len() == before {
        return Err(api_err(StatusCode::NOT_FOUND, "provider not found"));
    }
    state
        .save_providers_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "deleted": true })))
}

fn global_proxy_response_payload(cfg: Option<&UpstreamProxyConfig>) -> Value {
    let has_saved_secret = cfg.is_some_and(|c| {
        c.password
            .as_deref()
            .is_some_and(|p| !p.is_empty() && p != "***")
            || c.custom_auth_header
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty() && h.trim() != "***")
    });
    let env_fallback_masked = std::env::var("HOLMES_UPSTREAM_PROXY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| mask_proxy_url_credentials(&s));
    json!({
        "config": cfg.map(UpstreamProxyConfig::masked_for_api),
        "masked_url": cfg
            .filter(|c| c.enabled && !c.clean_host().is_empty())
            .and_then(UpstreamProxyConfig::to_masked_display_url),
        "has_saved_secret": has_saved_secret,
        "env_fallback_masked": env_fallback_masked,
    })
}

pub(super) async fn get_global_proxy(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.get_global_proxy_config();
    Json(global_proxy_response_payload(cfg.as_ref()))
}

pub(super) async fn put_global_proxy(
    State(state): State<AppState>,
    Json(raw): Json<Value>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let incoming: Option<UpstreamProxyConfig> = if let Some(inner) = raw.get("config") {
        if inner.is_null() {
            None
        } else {
            Some(
                serde_json::from_value(inner.clone())
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
            )
        }
    } else if raw.is_null() {
        None
    } else {
        Some(
            serde_json::from_value(raw)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?,
        )
    };

    let final_cfg = if let Some(mut cfg) = incoming {
        if let Some(prev) = state.get_global_proxy_config() {
            cfg.restore_masked_secrets_from(&prev);
        }
        if cfg.password.as_deref() == Some("***")
            || cfg.custom_auth_header.as_deref() == Some("***")
        {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "代理认证密钥不能为脱敏占位符 '***'，请输入真实密码或认证头后再保存。",
            ));
        }
        cfg.validate()
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        Some(cfg)
    } else {
        None
    };

    state
        .save_global_proxy_disk(final_cfg.as_ref())
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let brokers: Vec<RuntimeBroker> = {
        let guard = state.live_cases.lock().await;
        guard.values().map(|lc| lc.broker.clone()).collect()
    };
    for b in brokers {
        b.refresh_upstream_proxy_cache().await;
    }

    Ok(Json(global_proxy_response_payload(final_cfg.as_ref())))
}

#[derive(Deserialize)]
pub(super) struct TestUpstreamProxyReq {
    #[serde(default)]
    config: Option<UpstreamProxyConfig>,
    #[serde(default)]
    test_url: Option<String>,
    #[serde(default)]
    case_id: Option<String>,
}

fn is_disallowed_unscoped_probe_ip(ip: std::net::IpAddr) -> bool {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        other => other,
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 0b0100_0000)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_cloud_metadata_probe_ip(ip: std::net::IpAddr) -> bool {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        other => other,
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.octets() == [169, 254, 169, 254] || v4.octets() == [100, 100, 100, 200]
        }
        std::net::IpAddr::V6(v6) => v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254],
    }
}

pub(super) async fn test_upstream_proxy(
    State(state): State<AppState>,
    Json(req): Json<TestUpstreamProxyReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let case_state = req
        .case_id
        .as_deref()
        .and_then(|cid| state.case_dir(cid))
        .and_then(|dir| CaseStore::new(dir).read_arc().ok());

    let mut cfg = if let Some(c) = req.config {
        c
    } else if let Some(ref st) = case_state
        && let Some(c) = st.policy.effective_proxy_config()
    {
        c
    } else if let Some(c) = state.get_global_proxy_config() {
        c
    } else if let Ok(env_raw) = std::env::var("HOLMES_UPSTREAM_PROXY")
        && !env_raw.trim().is_empty()
    {
        UpstreamProxyConfig::parse_smart(&env_raw)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    } else {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "未配置可用的上游代理，请先填写代理主机与端口。",
        ));
    };

    if let Some(ref st) = case_state {
        if let Some(ref prev_case_cfg) = st.policy.upstream_proxy_config {
            cfg.restore_masked_secrets_from(prev_case_cfg);
        } else if let Some(prev_derived) = st.policy.effective_proxy_config() {
            cfg.restore_masked_secrets_from(&prev_derived);
        }
    }
    if let Some(prev_global) = state.get_global_proxy_config() {
        cfg.restore_masked_secrets_from(&prev_global);
    }

    if !cfg.enabled || cfg.clean_host().is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "请先启用代理并填写代理主机与端口后再执行连通性测试。",
        ));
    }
    if cfg.password.as_deref() == Some("***") || cfg.custom_auth_header.as_deref() == Some("***") {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "未找到已保存的代理密钥，请重新输入真实密码或认证头后再测试。",
        ));
    }
    cfg.validate()
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    let target_raw = req
        .test_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://example.com");
    let parsed_url = url::Url::parse(target_raw).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("测试目标 URL 格式无效: {e}"),
        )
    })?;
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "测试目标 URL 仅支持 http:// 或 https://",
        ));
    }
    let Some(target_host) = parsed_url.host_str() else {
        return Err(api_err(StatusCode::BAD_REQUEST, "测试目标 URL 缺少主机名"));
    };
    let target_port =
        parsed_url
            .port_or_known_default()
            .unwrap_or(if parsed_url.scheme() == "https" {
                443
            } else {
                80
            });
    let clean_target = target_host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cfg.should_bypass_host(&clean_target) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "目标主机 '{clean_target}' 命中了当前代理绕过列表 (NO_PROXY / 本地回环默认绕过)，不会经过上游代理；请更换外部或内网测试 URL。"
            ),
        ));
    }

    let in_case_scope = case_state
        .as_ref()
        .is_some_and(|st| st.is_network_in_scope(&clean_target, Some(target_port)));
    if let Ok(lit_ip) = clean_target.parse::<std::net::IpAddr>() {
        if is_cloud_metadata_probe_ip(lit_ip) {
            return Err(api_err(StatusCode::BAD_REQUEST, "禁止探测云厂商元数据地址"));
        }
        if !in_case_scope && is_disallowed_unscoped_probe_ip(lit_ip) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "未绑定授权案件范围时，禁止对本地回环或内网私有 IP 发起探测",
            ));
        }
    } else {
        if !in_case_scope
            && (clean_target == "localhost"
                || clean_target.ends_with(".localhost")
                || clean_target == "metadata.google.internal")
        {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "禁止探测本地回环或云元数据主机名",
            ));
        }
        let remote_proxy_dns = cfg.trust_proxy_dns || cfg.normalized_scheme().as_str() == "socks5h";
        if !in_case_scope
            && !remote_proxy_dns
            && let Ok(addrs) = tokio::net::lookup_host((clean_target.as_str(), target_port)).await
        {
            for sa in addrs {
                let ip = sa.ip();
                let is_fake_ip_v4 = matches!(
                    ip,
                    std::net::IpAddr::V4(v4) if v4.octets()[0] == 198 && matches!(v4.octets()[1], 18 | 19)
                );
                if is_fake_ip_v4 {
                    continue;
                }
                if is_cloud_metadata_probe_ip(ip) || is_disallowed_unscoped_probe_ip(ip) {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "测试域名 '{clean_target}' 解析到本地/私网地址 {}，未在授权案件范围内已拦截",
                            ip
                        ),
                    ));
                }
            }
        }
    }

    let result = RuntimeBroker::probe_upstream_proxy_connectivity(&cfg, &parsed_url)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(result))
}

pub(super) async fn list_mcp(State(state): State<AppState>) -> impl IntoResponse {
    let mut servers = state.mcp_configs.lock().await.clone();
    for live_cfg in state.mcp_registry.connected_configs().await {
        if !servers.iter().any(|s| s.name == live_cfg.name) {
            servers.insert(0, live_cfg);
        }
    }
    for srv in &mut servers {
        for (ek, ev) in &mut srv.env {
            if crate::report::is_sensitive_header_name(ek) && !ev.is_empty() {
                *ev = "<redacted>".into();
            }
        }
    }
    let tools = state.mcp_registry.all_tools().await;
    Json(json!({ "servers": servers, "tools": tools }))
}

pub(super) async fn add_mcp(
    State(state): State<AppState>,
    Json(mut cfg): Json<McpServerConfig>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut warning: Option<String> = None;
    let connected_tools = if cfg.is_active() {
        match state.mcp_registry.connect_server(&cfg).await {
            Ok(tools) => tools.len(),
            Err(e) if e.to_string().to_ascii_lowercase().contains("timed out") => {
                // Persist slow-initializing `npx`/`uvx` entries as `disabled: true` (`#82.2`)
                // so operators don't lose configuration after a cold package download timeout.
                cfg.disabled = true;
                warning = Some(format!(
                    "Initial MCP handshake timed out; saved server '{}' as disabled so you can retry: {e}",
                    cfg.name
                ));
                0
            }
            Err(e) => return Err(api_err(StatusCode::BAD_REQUEST, e.to_string())),
        }
    } else {
        let _ = state.mcp_registry.remove_server(&cfg.name).await;
        0
    };
    let mut list = state.mcp_configs.lock().await;
    if let Some(existing) = list.iter_mut().find(|c| c.name == cfg.name) {
        *existing = cfg;
    } else {
        list.push(cfg);
    }
    state
        .save_mcp_configs_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "connected_tools": connected_tools,
        "saved_disabled": warning.is_some(),
        "warning": warning,
    })))
}

pub(super) async fn delete_mcp(
    State(state): State<AppState>,
    Path(server_name): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let _ = state.mcp_registry.remove_server(&server_name).await;
    let mut list = state.mcp_configs.lock().await;
    let before = list.len();
    list.retain(|c| c.name != server_name);
    if list.len() == before {
        return Err(api_err(StatusCode::NOT_FOUND, "mcp server not found"));
    }
    state
        .save_mcp_configs_disk(&list)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "deleted": true })))
}
