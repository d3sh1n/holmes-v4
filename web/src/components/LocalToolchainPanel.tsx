import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import type { Lang } from "../i18n";
import type {
  AssetGateAction,
  AssetGateConfig,
  AssetGateRuleKind,
  DeclaredShellTool,
  DeclaredShellToolStatus,
  ExternalDiscoverySourcesView,
  LocalToolchainStatus,
  ManagedToolStatus,
  ScopeSentryStatusView,
  ToolInstallTask,
  ToolchainDoctorReport,
  WordlistTier,
} from "../types";
import { Switch } from "./Icons";

type SubTab = "toolchain" | "declared" | "gate" | "sources";

const DECLARED_PRESETS: Array<{ key: string; binary: string; description: string }> = [
  { key: "nmap", binary: "nmap", description: "Port scan & service version fingerprinting" },
  { key: "ffuf", binary: "ffuf", description: "Fast HTTP directory & vhost fuzzing" },
  { key: "amass", binary: "amass", description: "Passive ASN & subdomain OSINT mapping" },
  { key: "nuclei", binary: "nuclei", description: "Template-based passive/read-only tech & exposure scan" },
];

function toolStateBadge(t: ManagedToolStatus, zh: boolean): { cls: string; label: string } {
  switch (t.state) {
    case "managed":
      return { cls: "badge b-green", label: zh ? "托管就绪" : "Managed" };
    case "system_path":
      return { cls: "badge b-cyan", label: zh ? "系统 PATH" : "System PATH" };
    case "path_conflict":
      return { cls: "badge b-red", label: zh ? "同名冲突" : "PATH Conflict" };
    case "binary_crashed":
      return { cls: "badge b-red", label: zh ? "系统版崩溃" : "Binary Crashed" };
    default:
      return { cls: "badge b-amber", label: zh ? "未安装" : "Missing" };
  }
}

export function LocalToolchainPanel({
  lang,
  onError,
}: {
  lang: Lang;
  onError?: (msg: string) => void;
}) {
  const zh = lang === "zh";

  // ALL hooks declared unconditionally at top-level.
  const [tab, setTab] = useState<SubTab>("toolchain");
  const [notice, setNotice] = useState<string | null>(null);
  const [localErr, setLocalErr] = useState<string | null>(null);

  // Toolchain & wordlists
  const [status, setStatus] = useState<LocalToolchainStatus | null>(null);
  const [doctor, setDoctor] = useState<ToolchainDoctorReport | null>(null);
  const [busyDoctor, setBusyDoctor] = useState(false);
  const [githubMirror, setGithubMirror] = useState("");
  const [activeTask, setActiveTask] = useState<ToolInstallTask | null>(null);

  // Declared shell tools
  const [declaredTools, setDeclaredTools] = useState<DeclaredShellTool[]>([]);
  const [declaredStatuses, setDeclaredStatuses] = useState<DeclaredShellToolStatus[]>([]);
  const [newCliKey, setNewCliKey] = useState("");
  const [newCliBin, setNewCliBin] = useState("");
  const [newCliDesc, setNewCliDesc] = useState("");
  const [busyDeclared, setBusyDeclared] = useState(false);

  // Asset Intercept Gate
  const [gateCfg, setGateCfg] = useState<AssetGateConfig | null>(null);
  const [newRuleAction, setNewRuleAction] = useState<AssetGateAction>("block");
  const [newRuleKind, setNewRuleKind] = useState<AssetGateRuleKind>("fuzzy_domain");
  const [newRulePattern, setNewRulePattern] = useState("");
  const [newRuleNote, setNewRuleNote] = useState("");
  const [busyGate, setBusyGate] = useState(false);

  // External discovery sources (ScopeSentry / FOFA / Hunter)
  const [sourcesView, setSourcesView] = useState<ExternalDiscoverySourcesView | null>(null);
  const [ssEnabled, setSsEnabled] = useState(false);
  const [ssUrl, setSsUrl] = useState("");
  const [ssApiKey, setSsApiKey] = useState("");
  const [ssInsecureTls, setSsInsecureTls] = useState(false);
  const [ssStatus, setSsStatus] = useState<ScopeSentryStatusView | null>(null);
  const [busySsTest, setBusySsTest] = useState(false);

  const [fofaEnabled, setFofaEnabled] = useState(false);
  const [fofaEmail, setFofaEmail] = useState("");
  const [fofaApiKey, setFofaApiKey] = useState("");
  const [fofaBaseUrl, setFofaBaseUrl] = useState("https://fofa.info");
  const [fofaMaxResults, setFofaMaxResults] = useState(100);

  const [hunterEnabled, setHunterEnabled] = useState(false);
  const [hunterApiKey, setHunterApiKey] = useState("");
  const [hunterBaseUrl, setHunterBaseUrl] = useState("https://hunter.qianxin.com");
  const [hunterMaxResults, setHunterMaxResults] = useState(100);
  const [busySources, setBusySources] = useState(false);

  const reportErr = useCallback(
    (msg: string) => {
      setLocalErr(msg);
      onError?.(msg);
    },
    [onError]
  );

  const refreshAll = useCallback(async () => {
    try {
      const [st, decl, gate, src] = await Promise.all([
        api.getLocalToolsStatus(),
        api.getDeclaredShellTools(),
        api.getAssetGate(),
        api.getDiscoverySources(),
      ]);
      setStatus(st);
      setDeclaredTools(decl.config.tools || []);
      setDeclaredStatuses(decl.statuses || []);
      setGateCfg(gate);
      setSourcesView(src);
      setSsEnabled(src.scopesentry_enabled);
      setSsUrl(src.scopesentry_url || "");
      setSsInsecureTls(src.scopesentry_insecure_tls);
      setFofaEnabled(src.fofa_enabled);
      setFofaEmail(src.fofa_email || "");
      setFofaBaseUrl(src.fofa_base_url || "https://fofa.info");
      setFofaMaxResults(src.fofa_max_results || 100);
      setHunterEnabled(src.hunter_enabled);
      setHunterBaseUrl(src.hunter_base_url || "https://hunter.qianxin.com");
      setHunterMaxResults(src.hunter_max_results || 100);
      setLocalErr(null);
    } catch (e) {
      reportErr((e as Error).message);
    }
  }, [reportErr]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Poll active install / wordlist sync task
  const activeTaskId = activeTask && activeTask.status === "running" ? activeTask.task_id : null;
  useEffect(() => {
    if (!activeTaskId) return;
    const timer = window.setInterval(() => {
      void api
        .getToolTask(activeTaskId)
        .then((t) => {
          setActiveTask(t);
          if (t.status !== "running") {
            void api.getLocalToolsStatus().then(setStatus).catch(() => undefined);
          }
        })
        .catch(() => undefined);
    }, 1200);
    return () => window.clearInterval(timer);
  }, [activeTaskId]);

  const handleInstallTools = async (tools: string[]) => {
    setLocalErr(null);
    setNotice(null);
    try {
      const res = await api.installLocalTools({
        tools,
        github_mirror: githubMirror.trim() || undefined,
      });
      setActiveTask(res.task);
      setNotice(
        zh
          ? `已启动本地工具下载与 SHA-256 校验任务 (${res.task_id})`
          : `Started managed tool install task (${res.task_id})`
      );
    } catch (e) {
      reportErr((e as Error).message);
    }
  };

  const handleSyncWordlists = async (tiers: WordlistTier[]) => {
    setLocalErr(null);
    setNotice(null);
    try {
      const res = await api.syncLocalWordlists({ tiers });
      setActiveTask(res.task);
      setNotice(
        zh
          ? `已启动 DNS 字典同步与清洗任务 (${res.task_id})`
          : `Started DNS wordlist sync task (${res.task_id})`
      );
    } catch (e) {
      reportErr((e as Error).message);
    }
  };

  const handleRunDoctor = async () => {
    setBusyDoctor(true);
    setLocalErr(null);
    try {
      const rep = await api.runLocalToolsDoctor();
      setDoctor(rep);
      setStatus(rep.status);
    } catch (e) {
      reportErr((e as Error).message);
    } finally {
      setBusyDoctor(false);
    }
  };

  const saveDeclaredList = async (next: DeclaredShellTool[]) => {
    setBusyDeclared(true);
    setLocalErr(null);
    try {
      const res = await api.putDeclaredShellTools(next);
      setDeclaredTools(res.config.tools || []);
      setDeclaredStatuses(res.statuses || []);
      setNotice(zh ? "本地 CLI 声明已保存" : "Declared local CLI tools saved");
    } catch (e) {
      reportErr((e as Error).message);
    } finally {
      setBusyDeclared(false);
    }
  };

  const handleAddDeclared = async () => {
    const key = newCliKey.trim().toLowerCase();
    const binary = newCliBin.trim();
    const description = newCliDesc.trim();
    if (!key || !binary || !description) {
      setLocalErr(zh ? "请填写工具标识、二进制名称与用途说明" : "Key, binary, and description are required");
      return;
    }
    const filtered = declaredTools.filter((t) => t.key !== key);
    await saveDeclaredList([...filtered, { key, binary, description, enabled: true }]);
    setNewCliKey("");
    setNewCliBin("");
    setNewCliDesc("");
  };

  const saveGateConfig = async (next: AssetGateConfig) => {
    setBusyGate(true);
    setLocalErr(null);
    try {
      const saved = await api.putAssetGate(next);
      setGateCfg(saved);
      setNotice(zh ? "资产拦截门控规则已更新" : "Asset Intercept Gate rules updated");
    } catch (e) {
      reportErr((e as Error).message);
    } finally {
      setBusyGate(false);
    }
  };

  const handleAddGateRule = async () => {
    if (!gateCfg) return;
    const pat = newRulePattern.trim();
    if (!pat) {
      setLocalErr(zh ? "请输入匹配模式（域名 / IP / CIDR / URL）" : "Pattern is required");
      return;
    }
    const next: AssetGateConfig = {
      ...gateCfg,
      rules: [
        ...gateCfg.rules,
        {
          id: "",
          enabled: true,
          action: newRuleAction,
          kind: newRuleKind,
          pattern: pat,
          note: newRuleNote.trim(),
          builtin: false,
        },
      ],
    };
    await saveGateConfig(next);
    setNewRulePattern("");
    setNewRuleNote("");
  };

  const handleSaveSources = async (clearFlags?: {
    clear_scopesentry_api_key?: boolean;
    clear_fofa_api_key?: boolean;
    clear_hunter_api_key?: boolean;
  }) => {
    setBusySources(true);
    setLocalErr(null);
    try {
      const saved = await api.putDiscoverySources({
        scopesentry_enabled: ssEnabled,
        scopesentry_url: ssUrl.trim(),
        ...(ssApiKey.trim() ? { scopesentry_api_key: ssApiKey.trim() } : {}),
        scopesentry_insecure_tls: ssInsecureTls,
        fofa_enabled: fofaEnabled,
        fofa_email: fofaEmail.trim(),
        ...(fofaApiKey.trim() ? { fofa_api_key: fofaApiKey.trim() } : {}),
        fofa_base_url: fofaBaseUrl.trim() || "https://fofa.info",
        fofa_max_results: fofaMaxResults,
        hunter_enabled: hunterEnabled,
        ...(hunterApiKey.trim() ? { hunter_api_key: hunterApiKey.trim() } : {}),
        hunter_base_url: hunterBaseUrl.trim() || "https://hunter.qianxin.com",
        hunter_max_results: hunterMaxResults,
        ...clearFlags,
      });
      setSourcesView(saved);
      setSsApiKey("");
      setFofaApiKey("");
      setHunterApiKey("");
      setNotice(zh ? "外部资产与情报源配置已加密保存（0600）" : "External discovery sources saved (0600)");
    } catch (e) {
      reportErr((e as Error).message);
    } finally {
      setBusySources(false);
    }
  };

  const handleTestScopeSentry = async () => {
    setBusySsTest(true);
    setLocalErr(null);
    try {
      const st = await api.getScopeSentryStatus();
      setSsStatus(st);
    } catch (e) {
      reportErr((e as Error).message);
    } finally {
      setBusySsTest(false);
    }
  };

  const coreTools = (status?.tools || []).filter((t) => t.tier === "core");
  const extTools = (status?.tools || []).filter((t) => t.tier !== "core");

  return (
    <div className="panel">
      <h3>
        <span>
          {zh
            ? "资产发现引擎 · 本地工具链、拦截门控与外部情报源 (v4.6.7)"
            : "Asset Discovery Engine · Local Toolchain, Asset Gate & External Intel"}
        </span>
        <span className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          <button
            type="button"
            className={`btn btn-sm ${tab === "toolchain" ? "btn-primary" : ""}`}
            onClick={() => setTab("toolchain")}
          >
            {zh ? "托管工具 & 字典" : "Tools & Wordlists"}
          </button>
          <button
            type="button"
            className={`btn btn-sm ${tab === "declared" ? "btn-primary" : ""}`}
            onClick={() => setTab("declared")}
          >
            {zh ? `本地 CLI (${declaredTools.length})` : `Local CLIs (${declaredTools.length})`}
          </button>
          <button
            type="button"
            className={`btn btn-sm ${tab === "gate" ? "btn-primary" : ""}`}
            onClick={() => setTab("gate")}
          >
            {zh
              ? `资产拦截门控 (${gateCfg?.rules.length ?? 0})`
              : `Asset Gate (${gateCfg?.rules.length ?? 0})`}
          </button>
          <button
            type="button"
            className={`btn btn-sm ${tab === "sources" ? "btn-primary" : ""}`}
            onClick={() => setTab("sources")}
          >
            {zh ? "ScopeSentry / FOFA / Hunter" : "External Sources"}
          </button>
        </span>
      </h3>

      {localErr && <div className="alert-strip alert-error">{localErr}</div>}
      {notice && <div className="alert-strip alert-ok">{notice}</div>}

      {/* TAB 1: MANAGED RECON TOOLS & WORDLISTS */}
      {tab === "toolchain" && (
        <div>
          <p className="panel-subnote">
            {zh
              ? "纯本地执行：核心 5 工具（subfinder / dnsx / alterx / tlsx / httpx）与扩展 3 工具（naabu / katana / gau）均绑定官方 Release SHA-256 校验与二进制指纹验证，自动规避 Python httpx 同名冲突。未安装时自动回退内置纯 Rust OSINT 引擎。"
              : "Pure-local execution: P0 core 5 + P1 extended 3 tools are installed with compile-time pinned SHA-256 verification and binary fingerprinting (auto-detecting Python httpx PATH conflicts)."}
          </p>

          <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
            <input
              className="input input-compact mono"
              style={{ width: 260 }}
              placeholder={
                zh
                  ? "可选 GitHub 镜像前缀（留空直连）"
                  : "Optional GitHub mirror base URL"
              }
              value={githubMirror}
              onChange={(e) => setGithubMirror(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={activeTask?.status === "running"}
              onClick={() => void handleInstallTools(["core"])}
            >
              {zh ? "一键安装核心 5 工具" : "Install Core 5"}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={activeTask?.status === "running"}
              onClick={() => void handleInstallTools(["all"])}
            >
              {zh ? "一键安装全部 8 工具" : "Install All 8"}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busyDoctor}
              onClick={() => void handleRunDoctor()}
            >
              {busyDoctor
                ? zh
                  ? "体检中…"
                  : "Running doctor…"
                : zh
                  ? "Doctor 体检"
                  : "Run Doctor"}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void refreshAll()}>
              {zh ? "刷新" : "Refresh"}
            </button>
          </div>

          {activeTask && (
            <div
              style={{
                border: "1px solid var(--border-subtle, rgba(255,255,255,0.1))",
                borderRadius: 6,
                padding: 10,
                marginBottom: 12,
                background: "rgba(255,255,255,0.03)",
              }}
            >
              <div className="row-between" style={{ marginBottom: 6 }}>
                <span className="mono">
                  {activeTask.kind} · {activeTask.task_id}
                </span>
                <span
                  className={
                    activeTask.status === "completed"
                      ? "badge b-green"
                      : activeTask.status === "failed"
                        ? "badge b-red"
                        : "badge b-cyan"
                  }
                >
                  {activeTask.status}
                </span>
              </div>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                {activeTask.items.map((it) => (
                  <span key={it.name} className="badge mono" title={it.detail || ""}>
                    {it.name}: {it.status}
                    {it.detail ? ` (${it.detail.slice(0, 40)})` : ""}
                  </span>
                ))}
              </div>
              {activeTask.error && (
                <div className="panel-subnote" style={{ color: "var(--red, #f87171)", marginTop: 6 }}>
                  {activeTask.error}
                </div>
              )}
            </div>
          )}

          {status && (
            <>
              <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
                <span className="badge mono">platform: {status.platform}</span>
                <span className="badge mono">
                  resolvers: {status.resolvers_ready ? `${status.resolvers_count} ready` : "auto-seed"}
                </span>
                <span className="panel-subnote mono">{status.tools_dir}</span>
              </div>

              <h4>{zh ? "P0 核心侦察工具（5）" : "P0 Core Recon Tools (5)"}</h4>
              <div className="table-wrap" style={{ marginBottom: 14 }}>
                <table className="compact-table">
                  <thead>
                    <tr>
                      <th>{zh ? "工具" : "Tool"}</th>
                      <th>{zh ? "锁定版本" : "Pinned"}</th>
                      <th>{zh ? "状态" : "State"}</th>
                      <th>{zh ? "路径 / 指纹 / 冲突详情" : "Path / Detail"}</th>
                      <th>{zh ? "操作" : "Action"}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {coreTools.map((tool) => {
                      const b = toolStateBadge(tool, zh);
                      return (
                        <tr key={tool.name}>
                          <td className="mono td-nowrap">
                            <strong>{tool.name}</strong>
                          </td>
                          <td className="mono td-nowrap">v{tool.pinned_version}</td>
                          <td className="td-nowrap">
                            <span className={b.cls}>{b.label}</span>
                            {tool.sha256_verified && (
                              <span className="badge b-green" style={{ marginLeft: 4 }}>
                                SHA256
                              </span>
                            )}
                          </td>
                          <td className="mono">
                            {tool.conflict_detail ? (
                              <span style={{ color: "var(--red, #f87171)" }}>
                                {tool.conflict_detail}
                              </span>
                            ) : (
                              <span>
                                {tool.binary_path || "-"}
                                {tool.detected_version ? ` (${tool.detected_version})` : ""}
                              </span>
                            )}
                          </td>
                          <td className="td-nowrap">
                            <button
                              type="button"
                              className="btn-ghost-xs"
                              disabled={activeTask?.status === "running"}
                              onClick={() => void handleInstallTools([tool.name])}
                            >
                              {tool.state === "managed"
                                ? zh
                                  ? "重装"
                                  : "Reinstall"
                                : zh
                                  ? "安装托管版"
                                  : "Install"}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <h4>
                {zh
                  ? "P1 扩展工具（3 · 端口 / 爬虫 / 历史 URL）"
                  : "P1 Extended Tools (3 · Ports / Crawler / Historical URLs)"}
              </h4>
              <div className="table-wrap" style={{ marginBottom: 14 }}>
                <table className="compact-table">
                  <thead>
                    <tr>
                      <th>{zh ? "工具" : "Tool"}</th>
                      <th>{zh ? "锁定版本" : "Pinned"}</th>
                      <th>{zh ? "状态" : "State"}</th>
                      <th>{zh ? "路径 / 详情" : "Path / Detail"}</th>
                      <th>{zh ? "操作" : "Action"}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {extTools.map((tool) => {
                      const b = toolStateBadge(tool, zh);
                      return (
                        <tr key={tool.name}>
                          <td className="mono td-nowrap">
                            <strong>{tool.name}</strong>
                          </td>
                          <td className="mono td-nowrap">v{tool.pinned_version}</td>
                          <td className="td-nowrap">
                            <span className={b.cls}>{b.label}</span>
                            {tool.sha256_verified && (
                              <span className="badge b-green" style={{ marginLeft: 4 }}>
                                SHA256
                              </span>
                            )}
                          </td>
                          <td className="mono">
                            {tool.conflict_detail || tool.binary_path || "-"}
                          </td>
                          <td className="td-nowrap">
                            <button
                              type="button"
                              className="btn-ghost-xs"
                              disabled={activeTask?.status === "running"}
                              onClick={() => void handleInstallTools([tool.name])}
                            >
                              {tool.state === "managed"
                                ? zh
                                  ? "重装"
                                  : "Reinstall"
                                : zh
                                  ? "安装"
                                  : "Install"}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="row-between" style={{ marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
                <h4 style={{ margin: 0 }}>{zh ? "分层 DNS 爆破字典" : "Tiered DNS Wordlists"}</h4>
                <span className="row" style={{ gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={activeTask?.status === "running"}
                    onClick={() => void handleSyncWordlists(["quick", "standard"])}
                  >
                    {zh ? "同步 Quick + Standard 字典" : "Sync Quick + Standard"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={activeTask?.status === "running"}
                    onClick={() => void handleSyncWordlists(["deep"])}
                  >
                    {zh ? "同步 Deep (Assetnote) 字典" : "Sync Deep Wordlist"}
                  </button>
                </span>
              </div>
              <div className="table-wrap" style={{ marginBottom: 12 }}>
                <table className="compact-table">
                  <thead>
                    <tr>
                      <th>{zh ? "档位" : "Tier"}</th>
                      <th>{zh ? "文件名" : "Filename"}</th>
                      <th>{zh ? "状态" : "Ready"}</th>
                      <th>{zh ? "词条数" : "Labels"}</th>
                      <th>{zh ? "来源" : "Source"}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.wordlists.map((w) => (
                      <tr key={w.tier}>
                        <td className="mono td-nowrap">{w.tier}</td>
                        <td className="mono td-nowrap">{w.filename}</td>
                        <td className="td-nowrap">
                          <span className={w.ready ? "badge b-green" : "badge b-amber"}>
                            {w.ready ? (zh ? "就绪" : "Ready") : zh ? "未下载" : "Not synced"}
                          </span>
                        </td>
                        <td className="mono td-nowrap">{w.line_count.toLocaleString()}</td>
                        <td className="mono panel-subnote">{w.source_url || "built-in / local"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {doctor && (
            <div
              style={{
                border: "1px solid var(--border-subtle, rgba(255,255,255,0.1))",
                borderRadius: 6,
                padding: 10,
                background: "rgba(0,0,0,0.18)",
              }}
            >
              <div className="row-between" style={{ marginBottom: 6 }}>
                <strong>{zh ? "Doctor 诊断结果" : "Doctor Report"}</strong>
                <span className={doctor.ok ? "badge b-green" : "badge b-amber"}>
                  {doctor.ok ? "OK" : zh ? "存在缺失/冲突项" : "Warnings"}
                </span>
              </div>
              {doctor.checks.map((c) => (
                <div key={c.name} className="row" style={{ gap: 8, marginBottom: 4 }}>
                  <span className={c.ok ? "badge b-green" : "badge b-red"}>
                    {c.ok ? "PASS" : "WARN"}
                  </span>
                  <span className="mono">{c.name}</span>
                  <span className="panel-subnote mono">{c.detail}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: DECLARED LOCAL SHELL CLI TOOLS */}
      {tab === "declared" && (
        <div>
          <p className="panel-subnote">
            {zh
              ? "声明本机已安装的其他侦察 CLI（如 nmap / ffuf / amass）。Holmes 会自动探测 PATH 就绪状态，并以精简文本注入 Discovery Agent 提示词，不膨胀 LLM 工具 Schema。"
              : "Declare additional operator-installed CLIs (nmap, ffuf, amass, etc.). Holmes probes PATH readiness and injects a compact capability block into the Discovery Agent without bloating tool schemas."}
          </p>

          <div className="row" style={{ gap: 6, flexWrap: "wrap", marginBottom: 10 }}>
            <span className="panel-subnote">{zh ? "快捷预设：" : "Quick add:"}</span>
            {DECLARED_PRESETS.map((pre) => (
              <button
                key={pre.key}
                type="button"
                className="filter-chip mono"
                onClick={() => {
                  setNewCliKey(pre.key);
                  setNewCliBin(pre.binary);
                  setNewCliDesc(pre.description);
                }}
              >
                + {pre.key}
              </button>
            ))}
          </div>

          <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
            <input
              className="input input-compact mono"
              style={{ width: 130 }}
              placeholder="key (e.g. nmap)"
              value={newCliKey}
              onChange={(e) => setNewCliKey(e.target.value)}
            />
            <input
              className="input input-compact mono"
              style={{ width: 150 }}
              placeholder={zh ? "可执行文件名/路径" : "binary name or path"}
              value={newCliBin}
              onChange={(e) => setNewCliBin(e.target.value)}
            />
            <input
              className="input input-compact"
              style={{ flex: 1, minWidth: 220 }}
              placeholder={zh ? "用途说明（注入给 Agent）" : "Purpose hint for Agent"}
              value={newCliDesc}
              onChange={(e) => setNewCliDesc(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busyDeclared}
              onClick={() => void handleAddDeclared()}
            >
              {zh ? "添加声明" : "Add CLI"}
            </button>
          </div>

          {declaredStatuses.length === 0 ? (
            <p className="panel-subnote">{zh ? "暂未声明额外本地 CLI 工具。" : "No declared local CLI tools yet."}</p>
          ) : (
            <table className="compact-table">
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Binary</th>
                  <th>{zh ? "PATH 状态" : "PATH Status"}</th>
                  <th>{zh ? "用途说明" : "Description"}</th>
                  <th>{zh ? "操作" : "Action"}</th>
                </tr>
              </thead>
              <tbody>
                {declaredStatuses.map((st) => (
                  <tr key={st.tool.key}>
                    <td className="mono td-nowrap">{st.tool.key}</td>
                    <td className="mono td-nowrap">{st.tool.binary}</td>
                    <td className="td-nowrap">
                      <span className={st.ready ? "badge b-green" : "badge b-amber"}>
                        {st.ready ? (zh ? "已就绪" : "Ready") : zh ? "未找到" : "Not found"}
                      </span>
                      {st.resolved_path && (
                        <div className="panel-subnote mono">{st.resolved_path}</div>
                      )}
                    </td>
                    <td>{st.tool.description}</td>
                    <td className="td-nowrap">
                      <span className="row" style={{ gap: 6 }}>
                        <Switch
                          checked={st.tool.enabled}
                          onChange={(checked) => {
                            const next = declaredTools.map((t) =>
                              t.key === st.tool.key ? { ...t, enabled: checked } : t
                            );
                            void saveDeclaredList(next);
                          }}
                          label=""
                        />
                        <button
                          type="button"
                          className="btn-ghost-xs"
                          disabled={busyDeclared}
                          onClick={() => {
                            const next = declaredTools.filter((t) => t.key !== st.tool.key);
                            void saveDeclaredList(next);
                          }}
                        >
                          {zh ? "删除" : "Delete"}
                        </button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* TAB 3: ASSET INTERCEPT GATE */}
      {tab === "gate" && (
        <div>
          <p className="panel-subnote">
            {zh
              ? "黑名单优先 + 可选白名单：对所有发现链路（本地流水线、Agent 写入、ScopeSentry 同步、FOFA/Hunter 导入）生效。默认拦截 .gov / .gov.cn / .edu / .edu.cn。"
              : "Block-first with optional allow-list enforced across all discovery pipelines, Agent upserts, ScopeSentry sync, and FOFA/Hunter imports. Built-in guards block .gov / .gov.cn / .edu / .edu.cn by default."}
          </p>

          <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
            <select
              className="select"
              style={{ width: 110 }}
              value={newRuleAction}
              onChange={(e) => setNewRuleAction(e.target.value as AssetGateAction)}
            >
              <option value="block">{zh ? "拦截 (block)" : "block"}</option>
              <option value="allow">{zh ? "白名单 (allow)" : "allow"}</option>
            </select>
            <select
              className="select"
              style={{ width: 145 }}
              value={newRuleKind}
              onChange={(e) => setNewRuleKind(e.target.value as AssetGateRuleKind)}
            >
              <option value="fuzzy_domain">fuzzy_domain</option>
              <option value="exact_domain">exact_domain</option>
              <option value="exact_ip">exact_ip</option>
              <option value="fuzzy_ip">fuzzy_ip</option>
              <option value="cidr">cidr</option>
              <option value="fuzzy_url">fuzzy_url</option>
              <option value="exact_url">exact_url</option>
            </select>
            <input
              className="input input-compact mono"
              style={{ width: 200 }}
              placeholder={zh ? "模式，如 .mil.cn 或 10.0.0.0/8" : "Pattern, e.g. .mil or 10.0.0.0/8"}
              value={newRulePattern}
              onChange={(e) => setNewRulePattern(e.target.value)}
            />
            <input
              className="input input-compact"
              style={{ flex: 1, minWidth: 160 }}
              placeholder={zh ? "备注（可选）" : "Note (optional)"}
              value={newRuleNote}
              onChange={(e) => setNewRuleNote(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busyGate || !gateCfg}
              onClick={() => void handleAddGateRule()}
            >
              {zh ? "添加规则" : "Add Rule"}
            </button>
          </div>

          {gateCfg && (
            <table className="compact-table">
              <thead>
                <tr>
                  <th>{zh ? "动作" : "Action"}</th>
                  <th>{zh ? "类型" : "Kind"}</th>
                  <th>{zh ? "匹配模式" : "Pattern"}</th>
                  <th>{zh ? "备注" : "Note"}</th>
                  <th>{zh ? "启用 / 删除" : "Controls"}</th>
                </tr>
              </thead>
              <tbody>
                {gateCfg.rules.map((r) => (
                  <tr key={r.id}>
                    <td className="td-nowrap">
                      <span className={r.action === "block" ? "badge b-red" : "badge b-green"}>
                        {r.action}
                      </span>
                      {r.builtin && (
                        <span className="badge b-muted" style={{ marginLeft: 4 }}>
                          builtin
                        </span>
                      )}
                    </td>
                    <td className="mono td-nowrap">{r.kind}</td>
                    <td className="mono td-nowrap">{r.pattern}</td>
                    <td className="panel-subnote">{r.note || "-"}</td>
                    <td className="td-nowrap">
                      <span className="row" style={{ gap: 6 }}>
                        <Switch
                          checked={r.enabled}
                          onChange={(checked) => {
                            const next: AssetGateConfig = {
                              ...gateCfg,
                              rules: gateCfg.rules.map((item) =>
                                item.id === r.id ? { ...item, enabled: checked } : item
                              ),
                            };
                            void saveGateConfig(next);
                          }}
                          label=""
                        />
                        {!r.builtin && (
                          <button
                            type="button"
                            className="btn-ghost-xs"
                            disabled={busyGate}
                            onClick={() => {
                              const next: AssetGateConfig = {
                                ...gateCfg,
                                rules: gateCfg.rules.filter((item) => item.id !== r.id),
                              };
                              void saveGateConfig(next);
                            }}
                          >
                            {zh ? "删除" : "Delete"}
                          </button>
                        )}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* TAB 4: EXTERNAL DISCOVERY SOURCES (SCOPESENTRY / FOFA / HUNTER) */}
      {tab === "sources" && (
        <div>
          <p className="panel-subnote">
            {zh
              ? "凭据仅以 0600 权限保存在本机平台目录，API 仅返回脱敏状态。配置后可在项目「资产发现台账」中一键同步 ScopeSentry 资产或导入 FOFA/Hunter 空间检索结果。"
              : "Credentials are persisted locally with 0600 permissions; API responses never return raw keys. Once configured, sync ScopeSentry projects/tasks or import FOFA/Hunter queries directly from Program Discovery."}
          </p>

          {/* ScopeSentry MCP */}
          <div
            style={{
              border: "1px solid var(--border-subtle, rgba(255,255,255,0.08))",
              borderRadius: 6,
              padding: 12,
              marginBottom: 12,
            }}
          >
            <div className="row-between" style={{ marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
              <strong>ScopeSentry MCP (Streamable HTTP)</strong>
              <span className="row" style={{ gap: 8 }}>
                {sourcesView?.scopesentry_has_api_key && (
                  <span className="badge b-green">{zh ? "API Key 已保存" : "API key saved"}</span>
                )}
                <Switch
                  checked={ssEnabled}
                  onChange={setSsEnabled}
                  label={zh ? "启用" : "Enabled"}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busySsTest}
                  onClick={() => void handleTestScopeSentry()}
                >
                  {busySsTest ? (zh ? "测试中…" : "Testing…") : zh ? "测试连接" : "Test MCP"}
                </button>
              </span>
            </div>
            <div className="grid-auto">
              <div className="form-field">
                <label>MCP Endpoint URL</label>
                <input
                  className="input mono"
                  placeholder="https://scopesentry.local/mcp"
                  value={ssUrl}
                  onChange={(e) => setSsUrl(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label>API Key</label>
                <input
                  className="input mono"
                  type="password"
                  placeholder={
                    sourcesView?.scopesentry_has_api_key
                      ? zh
                        ? "留空保留现有密钥"
                        : "Leave blank to keep saved key"
                      : "X-API-Key"
                  }
                  value={ssApiKey}
                  onChange={(e) => setSsApiKey(e.target.value)}
                />
              </div>
            </div>
            <div className="row" style={{ gap: 12 }}>
              <Switch
                checked={ssInsecureTls}
                onChange={setSsInsecureTls}
                label={zh ? "跳过自签名 TLS 证书校验（仅内网自建实例）" : "Skip TLS verification (self-signed internal)"}
              />
              {sourcesView?.scopesentry_has_api_key && (
                <button
                  type="button"
                  className="btn-ghost-xs"
                  onClick={() => void handleSaveSources({ clear_scopesentry_api_key: true })}
                >
                  {zh ? "清除密钥" : "Clear key"}
                </button>
              )}
            </div>
            {ssStatus && (
              <div className="panel-subnote mono" style={{ marginTop: 8 }}>
                <span className={ssStatus.reachable ? "badge b-green" : "badge b-red"}>
                  {ssStatus.reachable ? "REACHABLE" : "UNREACHABLE"}
                </span>{" "}
                {ssStatus.error
                  ? ssStatus.error
                  : `tools (${ssStatus.tools.length}): ${ssStatus.tools.slice(0, 8).join(", ")}`}
              </div>
            )}
          </div>

          {/* FOFA */}
          <div
            style={{
              border: "1px solid var(--border-subtle, rgba(255,255,255,0.08))",
              borderRadius: 6,
              padding: 12,
              marginBottom: 12,
            }}
          >
            <div className="row-between" style={{ marginBottom: 8 }}>
              <strong>FOFA 空间测绘</strong>
              <span className="row" style={{ gap: 8 }}>
                {sourcesView?.fofa_has_api_key && (
                  <span className="badge b-green">{zh ? "API Key 已保存" : "API key saved"}</span>
                )}
                <Switch checked={fofaEnabled} onChange={setFofaEnabled} label={zh ? "启用" : "Enabled"} />
              </span>
            </div>
            <div className="grid-auto">
              <div className="form-field">
                <label>Email</label>
                <input
                  className="input mono"
                  value={fofaEmail}
                  onChange={(e) => setFofaEmail(e.target.value)}
                  placeholder="user@example.com"
                />
              </div>
              <div className="form-field">
                <label>API Key</label>
                <input
                  className="input mono"
                  type="password"
                  value={fofaApiKey}
                  onChange={(e) => setFofaApiKey(e.target.value)}
                  placeholder={sourcesView?.fofa_has_api_key ? "*** (keep saved)" : "FOFA API key"}
                />
              </div>
              <div className="form-field">
                <label>Base URL</label>
                <input
                  className="input mono"
                  value={fofaBaseUrl}
                  onChange={(e) => setFofaBaseUrl(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label>{zh ? "单次上限" : "Max results"}</label>
                <input
                  type="number"
                  className="input mono"
                  min={1}
                  max={1000}
                  value={fofaMaxResults}
                  onChange={(e) => setFofaMaxResults(Number(e.target.value) || 100)}
                />
              </div>
            </div>
            {sourcesView?.fofa_has_api_key && (
              <button
                type="button"
                className="btn-ghost-xs"
                onClick={() => void handleSaveSources({ clear_fofa_api_key: true })}
              >
                {zh ? "清除 FOFA 密钥" : "Clear FOFA key"}
              </button>
            )}
          </div>

          {/* Hunter */}
          <div
            style={{
              border: "1px solid var(--border-subtle, rgba(255,255,255,0.08))",
              borderRadius: 6,
              padding: 12,
              marginBottom: 12,
            }}
          >
            <div className="row-between" style={{ marginBottom: 8 }}>
              <strong>Hunter (鹰图) 空间测绘</strong>
              <span className="row" style={{ gap: 8 }}>
                {sourcesView?.hunter_has_api_key && (
                  <span className="badge b-green">{zh ? "API Key 已保存" : "API key saved"}</span>
                )}
                <Switch checked={hunterEnabled} onChange={setHunterEnabled} label={zh ? "启用" : "Enabled"} />
              </span>
            </div>
            <div className="grid-auto">
              <div className="form-field">
                <label>API Key</label>
                <input
                  className="input mono"
                  type="password"
                  value={hunterApiKey}
                  onChange={(e) => setHunterApiKey(e.target.value)}
                  placeholder={sourcesView?.hunter_has_api_key ? "*** (keep saved)" : "Hunter API key"}
                />
              </div>
              <div className="form-field">
                <label>Base URL</label>
                <input
                  className="input mono"
                  value={hunterBaseUrl}
                  onChange={(e) => setHunterBaseUrl(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label>{zh ? "单次上限" : "Max results"}</label>
                <input
                  type="number"
                  className="input mono"
                  min={1}
                  max={1000}
                  value={hunterMaxResults}
                  onChange={(e) => setHunterMaxResults(Number(e.target.value) || 100)}
                />
              </div>
            </div>
            {sourcesView?.hunter_has_api_key && (
              <button
                type="button"
                className="btn-ghost-xs"
                onClick={() => void handleSaveSources({ clear_hunter_api_key: true })}
              >
                {zh ? "清除 Hunter 密钥" : "Clear Hunter key"}
              </button>
            )}
          </div>

          <button
            type="button"
            className="btn btn-primary"
            disabled={busySources}
            onClick={() => void handleSaveSources()}
          >
            {busySources
              ? zh
                ? "保存中…"
                : "Saving…"
              : zh
                ? "保存外部数据源配置"
                : "Save External Sources"}
          </button>
        </div>
      )}
    </div>
  );
}
