import { useEffect, useState } from "react";
import { api } from "../api";
import type { Lang } from "../i18n";
import type {
  BoundaryPolicy,
  GlobalProxySettingsResponse,
  ProxyTestResponse,
  UpstreamProxyAuthMode,
  UpstreamProxyConfig,
} from "../types";
import {
  IconActivity,
  IconAlertTriangle,
  IconCheck,
  IconGlobe,
  IconLock,
  IconX,
  Switch,
} from "./Icons";

export const DEFAULT_UPSTREAM_PROXY_CONFIG: UpstreamProxyConfig = {
  enabled: false,
  scheme: "http",
  host: "127.0.0.1",
  port: 8080,
  auth_mode: "none",
  username: null,
  password: null,
  custom_auth_header: null,
  bypass_hosts: [],
  tls_insecure: true,
  trust_proxy_dns: false,
};

function safePercentDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * Smart parser supporting:
 * 1. `scheme://user:p@ss:123@host:port` (uses last `@` so unescaped `@` / `:` / `#` in password work)
 * 2. `host:port:user:pass` (commercial / residential proxy 4-tuple shorthand)
 * 3. `host:port` (defaults to `http://`)
 */
export function parseSmartProxyString(
  raw: string,
  base?: UpstreamProxyConfig | null
): UpstreamProxyConfig | null {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return null;

  const seed: UpstreamProxyConfig = base
    ? { ...DEFAULT_UPSTREAM_PROXY_CONFIG, ...base, enabled: true }
    : { ...DEFAULT_UPSTREAM_PROXY_CONFIG, enabled: true };

  // Shorthand `host:port:user:pass` (password may still contain `@` or `:`)
  if (!trimmed.includes("://") && !trimmed.startsWith("[")) {
    const firstColon = trimmed.indexOf(":");
    if (firstColon > 0) {
      const hostCand = trimmed.slice(0, firstColon).trim();
      const afterHost = trimmed.slice(firstColon + 1);
      const secondColon = afterHost.indexOf(":");
      if (
        secondColon > 0 &&
        !hostCand.includes("@") &&
        (hostCand.includes(".") || hostCand.toLowerCase() === "localhost")
      ) {
        const portNum = Number(afterHost.slice(0, secondColon).trim());
        const credRest = afterHost.slice(secondColon + 1);
        const thirdColon = credRest.indexOf(":");
        if (
          hostCand &&
          Number.isInteger(portNum) &&
          portNum >= 1 &&
          portNum <= 65535 &&
          thirdColon >= 0
        ) {
          const u = credRest.slice(0, thirdColon).trim();
          const p = credRest.slice(thirdColon + 1);
          const hasAuth = Boolean(u || p);
          return {
            ...seed,
            enabled: true,
            scheme: "http",
            host: hostCand,
            port: portNum,
            auth_mode: hasAuth ? "basic" : "none",
            username: u || null,
            password: p || null,
            custom_auth_header: null,
          };
        }
      }
    }
  }

  let scheme = "http";
  let rest = trimmed;
  const schIdx = trimmed.indexOf("://");
  if (schIdx > 0) {
    scheme = trimmed.slice(0, schIdx).trim().toLowerCase();
    rest = trimmed.slice(schIdx + 3);
  }
  if (!["http", "https", "socks5", "socks5h"].includes(scheme)) {
    return null;
  }

  const slashIdx = rest.indexOf("/");
  const authority = (slashIdx >= 0 ? rest.slice(0, slashIdx) : rest).trim();
  if (!authority) return null;

  const atIdx = authority.lastIndexOf("@");
  const userInfo = atIdx >= 0 ? authority.slice(0, atIdx) : null;
  const hostPort = (atIdx >= 0 ? authority.slice(atIdx + 1) : authority).trim();
  if (!hostPort) return null;

  const defaultPort = scheme === "https" ? 443 : scheme.startsWith("socks5") ? 1080 : 8080;
  let host = "";
  let port = defaultPort;

  if (hostPort.startsWith("[")) {
    const closeBracket = hostPort.indexOf("]");
    if (closeBracket <= 1) return null;
    host = hostPort.slice(1, closeBracket).trim();
    const afterV6 = hostPort.slice(closeBracket + 1).trim();
    if (afterV6.startsWith(":")) {
      const p = Number(afterV6.slice(1));
      if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
      port = p;
    } else if (afterV6.length > 0) {
      return null;
    }
  } else {
    const colonIdx = hostPort.lastIndexOf(":");
    if (colonIdx > 0 && !hostPort.slice(0, colonIdx).includes(":")) {
      host = hostPort.slice(0, colonIdx).trim();
      const p = Number(hostPort.slice(colonIdx + 1).trim());
      if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
      port = p;
    } else {
      host = hostPort;
    }
  }
  if (!host) return null;

  let auth_mode: UpstreamProxyAuthMode = "none";
  let username: string | null = null;
  let password: string | null = null;

  if (userInfo !== null) {
    if (userInfo === "[header-auth]") {
      auth_mode = "custom_header";
    } else {
      const cIdx = userInfo.indexOf(":");
      const rawU = cIdx >= 0 ? userInfo.slice(0, cIdx) : userInfo;
      const rawP = cIdx >= 0 ? userInfo.slice(cIdx + 1) : "";
      const decU = safePercentDecode(rawU);
      const decP = rawP ? safePercentDecode(rawP) : "";
      if (decU || decP) {
        auth_mode = "basic";
        username = decU || null;
        password = decP || null;
      }
    }
  }

  return {
    ...seed,
    enabled: true,
    scheme,
    host,
    port,
    auth_mode,
    username,
    password,
    custom_auth_header: auth_mode === "custom_header" ? seed.custom_auth_header ?? null : null,
    trust_proxy_dns: scheme === "socks5h" ? true : seed.trust_proxy_dns,
  };
}

export function formatMaskedProxyConfig(cfg?: UpstreamProxyConfig | null): string | null {
  if (!cfg || !cfg.enabled || !cfg.host.trim()) return null;
  const hostClean = cfg.host.trim().replace(/^\[|\]$/g, "");
  const hostDisp = hostClean.includes(":") ? `[${hostClean}]` : hostClean;
  const scheme = (cfg.scheme || "http").trim().toLowerCase();
  if (cfg.auth_mode === "basic") {
    const u = (cfg.username ?? "").trim();
    const hasP = Boolean(cfg.password);
    if (u && hasP) return `${scheme}://${u}:***@${hostDisp}:${cfg.port}`;
    if (u) return `${scheme}://${u}@${hostDisp}:${cfg.port}`;
    if (hasP) return `${scheme}://***@${hostDisp}:${cfg.port}`;
  } else if (cfg.auth_mode === "custom_header" && cfg.custom_auth_header) {
    return `${scheme}://[header-auth]@${hostDisp}:${cfg.port}`;
  }
  return `${scheme}://${hostDisp}:${cfg.port}`;
}

export function maskRawProxyUrl(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "";
  const parsed = parseSmartProxyString(trimmed);
  if (parsed) {
    return formatMaskedProxyConfig(parsed) ?? trimmed;
  }
  return trimmed.replace(/(:\/\/[^/@:]+):[^/@]+@/i, "$1:***@");
}

type CaseProxyMode = "inherit" | "custom" | "direct";

function deriveCaseProxyMode(policy: BoundaryPolicy): CaseProxyMode {
  if (policy.upstream_proxy_config) {
    return policy.upstream_proxy_config.enabled ? "custom" : "direct";
  }
  if ((policy.upstream_proxy ?? "").trim()) {
    return "custom";
  }
  return "inherit";
}

function deriveInitialConfigFromPolicy(policy: BoundaryPolicy): UpstreamProxyConfig {
  if (policy.upstream_proxy_config) {
    return {
      ...DEFAULT_UPSTREAM_PROXY_CONFIG,
      ...policy.upstream_proxy_config,
      bypass_hosts: policy.upstream_proxy_config.bypass_hosts ?? [],
    };
  }
  if ((policy.upstream_proxy ?? "").trim()) {
    const parsed = parseSmartProxyString(policy.upstream_proxy ?? "");
    if (parsed) return parsed;
  }
  return { ...DEFAULT_UPSTREAM_PROXY_CONFIG, enabled: true };
}

const PROXY_PRESETS: Array<{
  label: string;
  scheme: UpstreamProxyConfig["scheme"];
  host: string;
  port: number;
  tls_insecure: boolean;
  trust_proxy_dns: boolean;
}> = [
  {
    label: "Burp / Yakit (:8080)",
    scheme: "http",
    host: "127.0.0.1",
    port: 8080,
    tls_insecure: true,
    trust_proxy_dns: false,
  },
  {
    label: "mitmproxy (:8080)",
    scheme: "http",
    host: "127.0.0.1",
    port: 8080,
    tls_insecure: true,
    trust_proxy_dns: true,
  },
  {
    label: "Clash / V2Ray HTTP (:7890)",
    scheme: "http",
    host: "127.0.0.1",
    port: 7890,
    tls_insecure: false,
    trust_proxy_dns: true,
  },
  {
    label: "SOCKS5h 远程 DNS (:1080)",
    scheme: "socks5h",
    host: "127.0.0.1",
    port: 1080,
    tls_insecure: false,
    trust_proxy_dns: true,
  },
];

interface GlobalProxyEditorProps {
  mode: "global";
  lang: Lang;
  onError?: (msg: string) => void;
}

interface CaseProxyEditorProps {
  mode: "case";
  lang: Lang;
  caseId: string;
  policyDraft: BoundaryPolicy;
  effectiveGlobalProxyMasked?: string | null;
  defaultTestUrl?: string;
  onChangePolicy: (next: BoundaryPolicy) => void;
}

export type ProxyConfigEditorProps = GlobalProxyEditorProps | CaseProxyEditorProps;

export function ProxyConfigEditor(props: ProxyConfigEditorProps) {
  const { lang } = props;
  const zh = lang === "zh";

  // Global-mode state
  const [globalResp, setGlobalResp] = useState<GlobalProxySettingsResponse | null>(null);
  const [globalDraft, setGlobalDraft] = useState<UpstreamProxyConfig>({
    ...DEFAULT_UPSTREAM_PROXY_CONFIG,
  });
  const [globalSaving, setGlobalSaving] = useState(false);

  // Shared UI helpers
  const [smartPasteInput, setSmartPasteInput] = useState("");
  const [bypassText, setBypassText] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [testUrl, setTestUrl] = useState(
    props.mode === "case" && props.defaultTestUrl ? props.defaultTestUrl : "https://example.com"
  );
  const [testing, setTesting] = useState(false);
  const [statusBanner, setStatusBanner] = useState<{
    ok: boolean;
    text: string;
  } | null>(null);

  // Load Global Proxy settings when mounted in Global Mode
  useEffect(() => {
    if (props.mode !== "global") return;
    let cancelled = false;
    api
      .getGlobalProxy()
      .then((res) => {
        if (cancelled) return;
        setGlobalResp(res);
        const cfg = res.config
          ? {
              ...DEFAULT_UPSTREAM_PROXY_CONFIG,
              ...res.config,
              bypass_hosts: res.config.bypass_hosts ?? [],
            }
          : { ...DEFAULT_UPSTREAM_PROXY_CONFIG };
        setGlobalDraft(cfg);
        setBypassText((cfg.bypass_hosts ?? []).join(", "));
      })
      .catch((err) => {
        if (!cancelled) {
          props.onError?.((err as Error).message);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [props.mode]);

  // Sync bypassText in Case Mode whenever policyDraft's bypass_hosts change externally
  const caseConfig: UpstreamProxyConfig =
    props.mode === "case" ? deriveInitialConfigFromPolicy(props.policyDraft) : globalDraft;
  const caseMode: CaseProxyMode =
    props.mode === "case" ? deriveCaseProxyMode(props.policyDraft) : "custom";

  useEffect(() => {
    if (props.mode !== "case") return;
    const cfg = deriveInitialConfigFromPolicy(props.policyDraft);
    setBypassText((cfg.bypass_hosts ?? []).join(", "));
  }, [
    props.mode,
    props.mode === "case" ? props.caseId : "",
    props.mode === "case" ? (props.policyDraft.upstream_proxy_config?.bypass_hosts ?? []).join(",") : "",
  ]);

  useEffect(() => {
    if (props.mode === "case" && props.defaultTestUrl && testUrl === "https://example.com") {
      setTestUrl(props.defaultTestUrl);
    }
  }, [props.mode, props.mode === "case" ? props.defaultTestUrl : ""]);

  const activeCfg = props.mode === "global" ? globalDraft : caseConfig;

  function parseBypassList(text: string): string[] {
    return text
      .split(/[,，;\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function applyConfigChange(next: UpstreamProxyConfig) {
    const normalized: UpstreamProxyConfig = {
      ...next,
      // Custom HTTP Proxy-Authorization header only applies to http/https proxies
      auth_mode:
        next.scheme.startsWith("socks5") && next.auth_mode === "custom_header"
          ? "basic"
          : next.auth_mode,
      trust_proxy_dns: next.scheme === "socks5h" ? true : next.trust_proxy_dns,
    };
    if (props.mode === "global") {
      setGlobalDraft(normalized);
    } else {
      props.onChangePolicy({
        ...props.policyDraft,
        upstream_proxy_config: normalized,
        upstream_proxy: formatMaskedProxyConfig(normalized),
      });
    }
  }

  function handleSelectCaseMode(nextMode: CaseProxyMode) {
    if (props.mode !== "case") return;
    setStatusBanner(null);
    if (nextMode === "inherit") {
      props.onChangePolicy({
        ...props.policyDraft,
        upstream_proxy_config: null,
        upstream_proxy: null,
      });
    } else if (nextMode === "direct") {
      const base = deriveInitialConfigFromPolicy(props.policyDraft);
      props.onChangePolicy({
        ...props.policyDraft,
        upstream_proxy_config: {
          ...base,
          enabled: false,
        },
        upstream_proxy: null,
      });
    } else {
      const base = deriveInitialConfigFromPolicy(props.policyDraft);
      const next: UpstreamProxyConfig = {
        ...base,
        enabled: true,
        host: base.host.trim() || "127.0.0.1",
        port: base.port || 8080,
      };
      props.onChangePolicy({
        ...props.policyDraft,
        upstream_proxy_config: next,
        upstream_proxy: formatMaskedProxyConfig(next),
      });
    }
  }

  function handleSmartPasteApply() {
    const parsed = parseSmartProxyString(smartPasteInput, activeCfg);
    if (!parsed) {
      setStatusBanner({
        ok: false,
        text: zh
          ? "无法解析该代理串，请使用 http(s)/socks5(h)://[user:pass@]host:port 或 host:port:user:pass 格式"
          : "Invalid proxy string; expected scheme://[user:pass@]host:port or host:port:user:pass",
      });
      return;
    }
    parsed.bypass_hosts = parseBypassList(bypassText);
    applyConfigChange(parsed);
    setSmartPasteInput("");
    setStatusBanner({
      ok: true,
      text: zh
        ? `已智能拆解填入：${formatMaskedProxyConfig(parsed)}`
        : `Parsed proxy configuration: ${formatMaskedProxyConfig(parsed)}`,
    });
  }

  async function handleSaveGlobal() {
    if (props.mode !== "global") return;
    setGlobalSaving(true);
    setStatusBanner(null);
    try {
      const toSave: UpstreamProxyConfig = {
        ...globalDraft,
        host: globalDraft.host.trim(),
        bypass_hosts: parseBypassList(bypassText),
      };
      const res = await api.saveGlobalProxy(toSave);
      setGlobalResp(res);
      if (res.config) {
        setGlobalDraft({
          ...DEFAULT_UPSTREAM_PROXY_CONFIG,
          ...res.config,
          bypass_hosts: res.config.bypass_hosts ?? [],
        });
        setBypassText((res.config.bypass_hosts ?? []).join(", "));
      }
      setStatusBanner({
        ok: true,
        text: toSave.enabled && toSave.host
          ? zh
            ? `全局默认代理已保存并实时热更新：${res.masked_url ?? formatMaskedProxyConfig(toSave)}`
            : `Global upstream proxy saved: ${res.masked_url ?? formatMaskedProxyConfig(toSave)}`
          : zh
            ? "全局默认代理已关闭（默认直连出网）"
            : "Global upstream proxy disabled (direct egress by default)",
      });
    } catch (err) {
      setStatusBanner({
        ok: false,
        text: (err as Error).message,
      });
    } finally {
      setGlobalSaving(false);
    }
  }

  async function handleClearGlobal() {
    if (props.mode !== "global") return;
    setGlobalSaving(true);
    setStatusBanner(null);
    try {
      const res = await api.saveGlobalProxy(null);
      setGlobalResp(res);
      setGlobalDraft({ ...DEFAULT_UPSTREAM_PROXY_CONFIG });
      setBypassText("");
      setStatusBanner({
        ok: true,
        text: zh ? "已清空全局上游代理配置" : "Cleared global upstream proxy configuration",
      });
    } catch (err) {
      setStatusBanner({
        ok: false,
        text: (err as Error).message,
      });
    } finally {
      setGlobalSaving(false);
    }
  }

  async function handleTestConnectivity() {
    setTesting(true);
    setStatusBanner(null);
    try {
      let cfgPayload: UpstreamProxyConfig | null | undefined;
      if (props.mode === "case" && caseMode === "inherit") {
        cfgPayload = undefined;
      } else {
        cfgPayload = {
          ...activeCfg,
          enabled: true,
          host: activeCfg.host.trim(),
          bypass_hosts: parseBypassList(bypassText),
        };
      }
      const res: ProxyTestResponse = await api.testProxy({
        config: cfgPayload,
        test_url: testUrl.trim() || undefined,
        case_id: props.mode === "case" ? props.caseId : undefined,
      });
      setStatusBanner({
        ok: res.ok,
        text: res.message,
      });
    } catch (err) {
      setStatusBanner({
        ok: false,
        text: (err as Error).message,
      });
    } finally {
      setTesting(false);
    }
  }

  const hasMaskedPassword = activeCfg.password === "***";
  const hasMaskedHeader = activeCfg.custom_auth_header === "***";
  const showDetailFields =
    props.mode === "global" ? globalDraft.enabled : caseMode === "custom";

  const formContent = (
    <>
      {statusBanner && (
        <div
          className={`alert-strip alert-strip-inline ${
            statusBanner.ok ? "alert-ok" : "alert-error"
          }`}
          style={{ marginTop: 10, marginBottom: 10 }}
        >
          <span className="row" style={{ gap: 6 }}>
            {statusBanner.ok ? <IconCheck size={14} /> : <IconAlertTriangle size={14} />}
            <span>{statusBanner.text}</span>
          </span>
          <button
            type="button"
            className="btn-ghost-xs"
            onClick={() => setStatusBanner(null)}
            aria-label="Close"
          >
            <IconX size={13} />
          </button>
        </div>
      )}

      {props.mode === "global" ? (
        <div
          className="row"
          style={{
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 10,
            marginBottom: showDetailFields ? 12 : 6,
          }}
        >
          <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
            <Switch
              checked={globalDraft.enabled}
              onChange={(checked) => {
                setStatusBanner(null);
                setGlobalDraft({
                  ...globalDraft,
                  enabled: checked,
                  host: globalDraft.host.trim() || "127.0.0.1",
                  port: globalDraft.port || 8080,
                });
              }}
              label={
                zh
                  ? "启用系统全局默认上游代理（所有继承默认策略的案件自动生效）"
                  : "Enable global default upstream proxy for all Cases"
              }
            />
            {globalResp?.masked_url ? (
              <span className="badge b-cyan mono">
                {zh ? "当前生效" : "Active"}: {globalResp.masked_url}
              </span>
            ) : globalResp?.env_fallback_masked ? (
              <span className="badge mono">
                ENV: {globalResp.env_fallback_masked}
              </span>
            ) : (
              <span className="badge">
                {zh ? "当前默认直连" : "Direct Egress"}
              </span>
            )}
          </div>
        </div>
      ) : (
        <div style={{ marginTop: 6, marginBottom: showDetailFields ? 12 : 6 }}>
          <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
            <label style={{ fontWeight: 600, fontSize: 12 }}>
              {zh
                ? "上游出网代理策略 (HTTP / HTTPS / SOCKS5 / 账号认证)"
                : "Upstream Egress Proxy Policy (HTTP / HTTPS / SOCKS5 + Auth)"}
            </label>
            <div className="seg-control seg-control-sm" role="group">
              <button
                type="button"
                className={`seg-btn ${caseMode === "inherit" ? "active" : ""}`}
                onClick={() => handleSelectCaseMode("inherit")}
              >
                {zh ? "继承全局默认" : "Inherit Global"}
              </button>
              <button
                type="button"
                className={`seg-btn ${caseMode === "custom" ? "active" : ""}`}
                onClick={() => handleSelectCaseMode("custom")}
              >
                {zh ? "本案件独立代理" : "Case Custom Proxy"}
              </button>
              <button
                type="button"
                className={`seg-btn ${caseMode === "direct" ? "active" : ""}`}
                onClick={() => handleSelectCaseMode("direct")}
              >
                {zh ? "本案件强制直连" : "Force Direct"}
              </button>
            </div>
          </div>

          {caseMode === "inherit" && (
            <div
              className="row"
              style={{
                marginTop: 8,
                gap: 8,
                flexWrap: "wrap",
                fontSize: 12,
              }}
            >
              <span className="text-secondary">
                {props.effectiveGlobalProxyMasked
                  ? zh
                    ? `当前继承系统全局上游代理：`
                    : `Currently inheriting global proxy:`
                  : zh
                    ? "当前未配置系统全局上游代理，本案件将直接出网（可在「系统设置 -> 全局上游代理」配置全局默认，或切换为「本案件独立代理」）。"
                    : "No global default proxy configured; this Case connects directly."}
              </span>
              {props.effectiveGlobalProxyMasked && (
                <span className="badge b-cyan mono">{props.effectiveGlobalProxyMasked}</span>
              )}
            </div>
          )}

          {caseMode === "direct" && (
            <div className="muted" style={{ marginTop: 8, fontSize: 12 }}>
              {zh
                ? "已强制本案件直连出网（忽略系统全局默认代理与 HOLMES_UPSTREAM_PROXY 环境变量）。修改后请点击上方「保存策略」生效。"
                : "Forced direct egress for this Case (bypasses global default proxy). Click Save Policy above to apply."}
            </div>
          )}
        </div>
      )}

      {showDetailFields && (
        <div
          className="panel panel-elevated"
          style={{
            padding: 12,
            marginBottom: props.mode === "global" ? 12 : 4,
          }}
        >
          {/* Quick Presets + Smart URL/4-tuple Paste */}
          <div
            className="row"
            style={{
              gap: 6,
              flexWrap: "wrap",
              marginBottom: 10,
            }}
          >
            <span className="text-secondary" style={{ fontSize: 12 }}>
              {zh ? "快捷预设:" : "Presets:"}
            </span>
            {PROXY_PRESETS.map((pre) => (
              <button
                key={pre.label}
                type="button"
                className="filter-chip"
                onClick={() =>
                  applyConfigChange({
                    ...activeCfg,
                    enabled: true,
                    scheme: pre.scheme,
                    host: pre.host,
                    port: pre.port,
                    tls_insecure: pre.tls_insecure,
                    trust_proxy_dns: pre.trust_proxy_dns,
                  })
                }
              >
                {pre.label}
              </button>
            ))}
          </div>

          <div className="row" style={{ gap: 6, marginBottom: 12, flexWrap: "wrap" }}>
            <input
              className="input input-compact mono"
              style={{ flex: "1 1 320px" }}
              value={smartPasteInput}
              onChange={(e) => setSmartPasteInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  handleSmartPasteApply();
                }
              }}
              placeholder={
                zh
                  ? "一键粘贴智能拆解：如 socks5h://user:p@ss@10.0.0.2:1080 或 host:port:user:pass"
                  : "Smart paste: socks5h://user:p@ss@host:1080 or host:port:user:pass"
              }
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={!smartPasteInput.trim()}
              onClick={handleSmartPasteApply}
            >
              {zh ? "智能拆解填入" : "Parse & Fill"}
            </button>
          </div>

          {/* Protocol + Host + Port + Auth Mode */}
          <div className="grid-auto">
            <div className="form-field">
              <label>{zh ? "代理协议 (Protocol)" : "Protocol"}</label>
              <select
                className="select mono"
                value={activeCfg.scheme}
                onChange={(e) =>
                  applyConfigChange({
                    ...activeCfg,
                    scheme: e.target.value,
                    port:
                      activeCfg.port === 8080 && e.target.value.startsWith("socks5")
                        ? 1080
                        : activeCfg.port === 1080 && e.target.value === "http"
                          ? 8080
                          : activeCfg.port,
                  })
                }
              >
                <option value="http">HTTP (HTTP / CONNECT)</option>
                <option value="https">HTTPS (TLS 加密代理网关)</option>
                <option value="socks5">SOCKS5 (本地解析 DNS)</option>
                <option value="socks5h">SOCKS5h (远程代理端解析 DNS)</option>
              </select>
            </div>

            <div className="form-field">
              <label>{zh ? "代理主机 / IP (Host)" : "Proxy Host / IP"}</label>
              <input
                className="input mono"
                type="text"
                value={activeCfg.host}
                placeholder="127.0.0.1 or proxy.corp.internal"
                onChange={(e) =>
                  applyConfigChange({
                    ...activeCfg,
                    host: e.target.value,
                  })
                }
              />
            </div>

            <div className="form-field">
              <label>{zh ? "端口 (Port)" : "Port"}</label>
              <input
                className="input mono"
                type="number"
                min={1}
                max={65535}
                value={activeCfg.port}
                onChange={(e) => {
                  const n = Number(e.target.value);
                  applyConfigChange({
                    ...activeCfg,
                    port: Number.isFinite(n) ? Math.max(1, Math.min(65535, Math.trunc(n))) : 8080,
                  });
                }}
              />
            </div>

            <div className="form-field">
              <label>{zh ? "身份认证方式 (Authentication)" : "Authentication"}</label>
              <select
                className="select"
                value={activeCfg.auth_mode}
                onChange={(e) =>
                  applyConfigChange({
                    ...activeCfg,
                    auth_mode: e.target.value as UpstreamProxyAuthMode,
                  })
                }
              >
                <option value="none">{zh ? "无认证 (No Auth)" : "None"}</option>
                <option value="basic">
                  {zh
                    ? "账号密码认证 (Basic / SOCKS5 RFC 1929)"
                    : "Username & Password (Basic / SOCKS5)"}
                </option>
                {!activeCfg.scheme.startsWith("socks5") && (
                  <option value="custom_header">
                    {zh
                      ? "自定义 Proxy-Authorization 头 (企业网关)"
                      : "Custom Proxy-Authorization Header"}
                  </option>
                )}
              </select>
            </div>
          </div>

          {/* Auth Credentials Fields */}
          {activeCfg.auth_mode === "basic" && (
            <div className="grid-auto" style={{ marginTop: 4 }}>
              <div className="form-field">
                <label>{zh ? "代理用户名 (Username)" : "Proxy Username"}</label>
                <input
                  className="input mono"
                  type="text"
                  autoComplete="off"
                  value={activeCfg.username ?? ""}
                  placeholder={zh ? "输入代理账号（支持特殊字符）" : "Proxy username"}
                  onChange={(e) =>
                    applyConfigChange({
                      ...activeCfg,
                      username: e.target.value ? e.target.value : null,
                    })
                  }
                />
              </div>

              <div className="form-field">
                <label className="row" style={{ justifyContent: "space-between", gap: 6 }}>
                  <span>{zh ? "代理密码 (Password)" : "Proxy Password"}</span>
                  {hasMaskedPassword && (
                    <span className="badge b-green mono" style={{ fontSize: 10 }}>
                      <IconLock size={10} />
                      {zh ? "已加密保存（输入新值可覆盖）" : "Saved (type to replace)"}
                    </span>
                  )}
                </label>
                <div className="row" style={{ gap: 6 }}>
                  <input
                    className="input mono"
                    style={{ flex: 1 }}
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    value={hasMaskedPassword ? "" : (activeCfg.password ?? "")}
                    placeholder={
                      hasMaskedPassword
                        ? zh
                          ? "••••••••（已保存密钥，留空保持不变）"
                          : "•••••••• (saved; leave blank to keep)"
                        : zh
                          ? "输入代理密码（完整支持 @ : # % / 等特殊字符）"
                          : "Proxy password (@ : # % / supported)"
                    }
                    onChange={(e) =>
                      applyConfigChange({
                        ...activeCfg,
                        password: e.target.value ? e.target.value : hasMaskedPassword ? "" : null,
                      })
                    }
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    {showPassword ? (zh ? "隐藏" : "Hide") : zh ? "显示" : "Show"}
                  </button>
                  {hasMaskedPassword && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        applyConfigChange({
                          ...activeCfg,
                          password: null,
                        })
                      }
                    >
                      {zh ? "清除" : "Clear"}
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          {activeCfg.auth_mode === "custom_header" && (
            <div className="form-field" style={{ marginTop: 4 }}>
              <label className="row" style={{ justifyContent: "space-between", gap: 6 }}>
                <span>
                  {zh
                    ? "自定义 Proxy-Authorization 请求头值 (HTTP / HTTPS 代理网关)"
                    : "Custom Proxy-Authorization Header Value"}
                </span>
                {hasMaskedHeader && (
                  <span className="badge b-green mono" style={{ fontSize: 10 }}>
                    <IconLock size={10} />
                    {zh ? "已加密保存（输入新值可覆盖）" : "Saved (type to replace)"}
                  </span>
                )}
              </label>
              <div className="row" style={{ gap: 6 }}>
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  value={hasMaskedHeader ? "" : (activeCfg.custom_auth_header ?? "")}
                  placeholder={
                    hasMaskedHeader
                      ? zh
                        ? "••••••••（已保存认证头，留空保持不变）"
                        : "•••••••• (saved; leave blank to keep)"
                      : "Bearer eyJhbGciOi... or Basic dXNlcjpwYXNz"
                  }
                  onChange={(e) => {
                    const cleaned = e.target.value.replace(/^proxy-authorization\s*:\s*/i, "");
                    applyConfigChange({
                      ...activeCfg,
                      custom_auth_header: cleaned ? cleaned : hasMaskedHeader ? "" : null,
                    });
                  }}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setShowPassword((v) => !v)}
                >
                  {showPassword ? (zh ? "隐藏" : "Hide") : zh ? "显示" : "Show"}
                </button>
              </div>
            </div>
          )}

          {/* Fine-grained TLS + Remote DNS + NO_PROXY */}
          <div
            className="row"
            style={{
              gap: 18,
              flexWrap: "wrap",
              marginTop: 8,
              marginBottom: 10,
            }}
          >
            <Switch
              size="sm"
              checked={activeCfg.tls_insecure}
              onChange={(checked) =>
                applyConfigChange({
                  ...activeCfg,
                  tls_insecure: checked,
                })
              }
              label={
                zh
                  ? "信任上游 MITM 自签名证书 (Burp / mitmproxy / Yakit)"
                  : "Trust upstream MITM self-signed TLS certs"
              }
              title={
                zh
                  ? "开启后 HTTP 探测引擎、本地代理网关及沙箱 curl/Python/Node/Git 均自动兼容抓包软件自签名证书"
                  : "Propagates self-signed MITM TLS tolerance to reqwest, EgressProxy, and sandbox tools"
              }
            />

            <Switch
              size="sm"
              checked={activeCfg.scheme === "socks5h" || activeCfg.trust_proxy_dns}
              onChange={(checked) =>
                applyConfigChange({
                  ...activeCfg,
                  trust_proxy_dns: activeCfg.scheme === "socks5h" ? true : checked,
                })
              }
              label={
                zh
                  ? "由代理端解析目标 DNS（兼容纯内网域名 / Clash Fake-IP）"
                  : "Remote proxy DNS (intranet domains & Fake-IP)"
              }
              title={
                zh
                  ? "允许本机无法解析的内网域名或 198.18.0.0/15 Fake-IP 交由上游代理解析，同时继续严格阻断本机回环与云元数据 SSRF"
                  : "Delegates target DNS resolution to upstream proxy while keeping loopback & cloud metadata blocked"
              }
            />
          </div>

          <div className="form-field" style={{ marginBottom: 0 }}>
            <label>
              {zh
                ? "代理绕过列表 (NO_PROXY / Bypass Hosts，逗号分隔，本地 127.0.0.1 / localhost 默认自动绕过)"
                : "Proxy Bypass Hosts (NO_PROXY, comma-separated; loopback bypassed by default)"}
            </label>
            <input
              className="input input-compact mono"
              type="text"
              value={bypassText}
              placeholder="*.corp.local, 192.168.10.0/24, direct-api.example.com"
              onChange={(e) => {
                const val = e.target.value;
                setBypassText(val);
                applyConfigChange({
                  ...activeCfg,
                  bypass_hosts: parseBypassList(val),
                });
              }}
            />
          </div>
        </div>
      )}

      {/* Live Connectivity & Auth Test Row + Global Save Buttons */}
      {(showDetailFields ||
        (props.mode === "case" &&
          caseMode === "inherit" &&
          Boolean(props.effectiveGlobalProxyMasked))) && (
        <div
          className="row"
          style={{
            gap: 8,
            flexWrap: "wrap",
            marginTop: 8,
          }}
        >
          <div className="row" style={{ gap: 6, flex: "1 1 340px", flexWrap: "wrap" }}>
            <IconGlobe size={14} className="text-secondary" />
            <input
              className="input input-compact mono"
              style={{ flex: "1 1 220px", maxWidth: 360 }}
              type="text"
              value={testUrl}
              onChange={(e) => setTestUrl(e.target.value)}
              placeholder="https://example.com"
              title={zh ? "用于验证代理连通性与账号认证的目标 URL" : "Target URL for proxy probe"}
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={testing || (showDetailFields && !activeCfg.host.trim())}
              onClick={() => void handleTestConnectivity()}
            >
              <IconActivity size={13} />
              {testing
                ? zh
                  ? "正在探测代理..."
                  : "Probing..."
                : zh
                  ? "测试代理连通性"
                  : "Test Proxy"}
            </button>
          </div>
        </div>
      )}

      {props.mode === "global" && (
        <div className="row" style={{ gap: 8, marginTop: 12 }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={globalSaving}
            onClick={() => void handleSaveGlobal()}
          >
            <IconCheck size={14} />
            {globalSaving
              ? zh
                ? "正在保存..."
                : "Saving..."
              : zh
                ? "保存全局代理配置"
                : "Save Global Proxy"}
          </button>
          {(globalResp?.config || globalDraft.enabled) && (
            <button
              type="button"
              className="btn"
              disabled={globalSaving}
              onClick={() => void handleClearGlobal()}
            >
              {zh ? "恢复默认直连" : "Reset to Direct"}
            </button>
          )}
        </div>
      )}
    </>
  );

  if (props.mode === "global") {
    return (
      <div className="panel">
        <h3>
          <span>
            {zh
              ? "全局默认上游代理 / 抓包网关 (Global Upstream Proxy)"
              : "Global Default Upstream Proxy"}
          </span>
        </h3>
        <div className="muted" style={{ fontSize: 12, marginBottom: 10 }}>
          {zh
            ? "统一配置 HTTP / HTTPS / SOCKS5 / SOCKS5h 上游出网代理、账号密码认证（RFC 1929 / Basic）或企业网关认证头。开启后，所有处于「继承全局默认」策略的案件在执行 HTTP 探测、漏洞复现验证、沙箱脚本（curl / Python / Node）及浏览器自动化时将自动经由此代理出网，凭证全链路脱敏落盘（0600）。"
            : "Configure global HTTP/HTTPS/SOCKS5/SOCKS5h upstream proxy with Basic/SOCKS5 or custom header authentication. Automatically inherited by Cases unless overridden."}
        </div>
        {formContent}
      </div>
    );
  }

  return <div style={{ marginTop: 12 }}>{formContent}</div>;
}
