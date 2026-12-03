import { useCallback, useEffect, useMemo, useState } from "react";
import { api, getStoredToken, setStoredToken } from "./api";
import { CaseWorkbench, type WorkbenchTab } from "./components/CaseWorkbench";
import { ProgramWorkbench, type ProgramTab } from "./components/ProgramWorkbench";
import { getStoredLang, setStoredLang, t, type Lang } from "./i18n";
import { formatTargetLabel, parseMcpArgs, parseTargetSpec } from "./targetUtils";
import type {
  AssetProgramOverview,
  CaseOverview,
  Finding,
  GlobalOverview,
  McpServerConfig,
  MindPalaceHit,
  ProviderConfig,
  TargetSpec,
  WebIntelBackendKind,
} from "./types";

type NavPage = "dashboard" | "cases" | "findings" | "mind_palace" | "settings";

const VALID_NAV_PAGES: NavPage[] = ["dashboard", "cases", "findings", "mind_palace", "settings"];
const VALID_WB_TABS: WorkbenchTab[] = [
  "exec",
  "traffic",
  "trace",
  "workspace",
  "cognition",
  "graph",
  "endpoints",
  "findings",
  "approvals",
];

const VALID_PROG_TABS: ProgramTab[] = ["cases", "scope", "cognition", "vault"];

function safeDecodeUriComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function parseLocationHash(rawHash: string): {
  page: NavPage;
  programId: string | null;
  progTab: ProgramTab;
  caseId: string | null;
  tab: WorkbenchTab;
  findingId: string | null;
} {
  const cleaned = rawHash.replace(/^#\/?/, "").trim();
  if (!cleaned) {
    return {
      page: "dashboard",
      programId: null,
      progTab: "cases",
      caseId: null,
      tab: "exec",
      findingId: null,
    };
  }
  const parts = cleaned.split("/").filter(Boolean);
  if (parts[0] === "case" && parts[1]) {
    const decodedCase = safeDecodeUriComponent(parts[1]);
    const maybeTab = parts[2] as WorkbenchTab | undefined;
    const validTab = maybeTab && VALID_WB_TABS.includes(maybeTab) ? maybeTab : "exec";
    const maybeFinding =
      validTab === "findings" && parts[3] ? safeDecodeUriComponent(parts[3]) : null;
    return {
      page: "dashboard",
      programId: null,
      progTab: "cases",
      caseId: decodedCase,
      tab: validTab,
      findingId: maybeFinding,
    };
  }
  if (parts[0] === "program" && parts[1]) {
    const decodedProg = safeDecodeUriComponent(parts[1]);
    const maybePTab = parts[2] as ProgramTab | undefined;
    const validPTab = maybePTab && VALID_PROG_TABS.includes(maybePTab) ? maybePTab : "cases";
    return {
      page: "dashboard",
      programId: decodedProg,
      progTab: validPTab,
      caseId: null,
      tab: "exec",
      findingId: null,
    };
  }
  if (VALID_NAV_PAGES.includes(parts[0] as NavPage)) {
    return {
      page: parts[0] as NavPage,
      programId: null,
      progTab: "cases",
      caseId: null,
      tab: "exec",
      findingId: null,
    };
  }
  return {
    page: "dashboard",
    programId: null,
    progTab: "cases",
    caseId: null,
    tab: "exec",
    findingId: null,
  };
}

function buildLocationHash(
  page: NavPage,
  programId: string | null,
  progTab: ProgramTab,
  caseId: string | null,
  tab: WorkbenchTab,
  findingId: string | null
): string {
  if (caseId) {
    if (tab === "findings" && findingId) {
      return `#/case/${encodeURIComponent(caseId)}/findings/${encodeURIComponent(findingId)}`;
    }
    return `#/case/${encodeURIComponent(caseId)}/${tab}`;
  }
  if (programId) {
    return `#/program/${encodeURIComponent(programId)}/${progTab}`;
  }
  return `#/${page}`;
}

const PROVIDER_PRESETS: Array<{
  label: string;
  name: string;
  kind: ProviderConfig["kind"];
  base_url: string;
  default_model: string;
  fast_model: string;
  web_intel?: WebIntelBackendKind | null;
}> = [
  {
    label: "BigModel GLM (Coding Plan)",
    name: "BigModel GLM Coding",
    kind: "open_ai_compatible",
    base_url: "https://open.bigmodel.cn/api/coding/paas/v4",
    default_model: "glm-5.3",
    fast_model: "glm-5.3-flash",
  },
  {
    label: "DeepSeek",
    name: "DeepSeek",
    kind: "open_ai_compatible",
    base_url: "https://api.deepseek.com/v1",
    default_model: "deepseek-reasoner",
    fast_model: "deepseek-chat",
  },
  {
    label: "OpenAI",
    name: "OpenAI",
    kind: "open_ai_compatible",
    base_url: "https://api.openai.com/v1",
    default_model: "gpt-4.1",
    fast_model: "gpt-4.1-mini",
  },
  {
    label: "xAI Grok",
    name: "xAI Grok",
    kind: "open_ai_compatible",
    base_url: "https://api.x.ai/v1",
    default_model: "grok-4.7",
    fast_model: "grok-4.7",
    web_intel: "xai_responses",
  },
  {
    label: "Anthropic",
    name: "Anthropic Claude",
    kind: "anthropic",
    base_url: "https://api.anthropic.com",
    default_model: "claude-sonnet-4-20250514",
    fast_model: "claude-3-5-haiku-latest",
  },
  {
    label: "Google Gemini",
    name: "Google Gemini",
    kind: "gemini",
    base_url: "https://generativelanguage.googleapis.com/v1beta",
    default_model: "gemini-2.5-pro",
    fast_model: "gemini-2.5-flash",
  },
];

export function App() {
  const [lang, setLang] = useState<Lang>(() => getStoredLang());
  const [authed, setAuthed] = useState<boolean>(Boolean(getStoredToken()));
  const [tokenInput, setTokenInput] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [loginBusy, setLoginBusy] = useState(false);

  const initialRoute = useMemo(() => parseLocationHash(window.location.hash), []);
  const [page, setPage] = useState<NavPage>(initialRoute.page);
  const [activeProgramId, setActiveProgramId] = useState<string | null>(initialRoute.programId);
  const [activeProgramTab, setActiveProgramTab] = useState<ProgramTab>(initialRoute.progTab);
  const [activeCaseId, setActiveCaseId] = useState<string | null>(initialRoute.caseId);
  const [activeCaseTab, setActiveCaseTab] = useState<WorkbenchTab>(initialRoute.tab);
  const [focusFindingId, setFocusFindingId] = useState<string | null>(initialRoute.findingId);
  const [fromFindingsPage, setFromFindingsPage] = useState<boolean>(false);
  const [overview, setOverview] = useState<GlobalOverview | null>(null);
  const [overviewLoading, setOverviewLoading] = useState<boolean>(() => Boolean(getStoredToken()));
  const [caseQuery, setCaseQuery] = useState("");
  const [allFindings, setAllFindings] = useState<Array<{ case_id: string; finding: Finding }>>([]);
  const [findingQuery, setFindingQuery] = useState("");
  const [findingSev, setFindingSev] = useState<string>("all");

  // Mind Palace state
  const [mpHits, setMpHits] = useState<MindPalaceHit[]>([]);
  const [mpSearch, setMpSearch] = useState("");
  const [showMpForm, setShowMpForm] = useState(false);
  const [mpTitle, setMpTitle] = useState("");
  const [mpClass, setMpClass] = useState("business_logic_flaw");
  const [mpMechanism, setMpMechanism] = useState("");
  const [mpInvariant, setMpInvariant] = useState("");
  const [mpHint, setMpHint] = useState("");
  const [mpTags, setMpTags] = useState("");

  // Settings state
  const [providers, setProviders] = useState<ProviderConfig[]>([]);
  const [mcpServers, setMcpServers] = useState<McpServerConfig[]>([]);
  const [mcpTools, setMcpTools] = useState<
    Array<{ server: string; name: string; description: string }>
  >([]);

  // New Asset Program wizard state
  const [progFormId, setProgFormId] = useState("");
  const [progFormName, setProgFormName] = useState("");
  const [progFormDesc, setProgFormDesc] = useState("");
  const [newTargetKind, setNewTargetKind] = useState<TargetSpec["kind"]>("organization");
  const [newTargetVal, setNewTargetVal] = useState("");
  const [newTargetId, setNewTargetId] = useState("target-1");
  const [newOrgAliases, setNewOrgAliases] = useState("");
  const [newOrgIcp, setNewOrgIcp] = useState("");
  const [newWildcardExcl, setNewWildcardExcl] = useState("");
  const [stagedTargets, setStagedTargets] = useState<TargetSpec[]>([]);
  const [newAutoPromote, setNewAutoPromote] = useState(true);
  const [formMsg, setFormMsg] = useState<string | null>(null);

  // Provider form state
  const [editingProvId, setEditingProvId] = useState<string | null>(null);
  const [provName, setProvName] = useState("BigModel GLM Coding");
  const [provKind, setProvKind] = useState<ProviderConfig["kind"]>("open_ai_compatible");
  const [provUrl, setProvUrl] = useState("https://open.bigmodel.cn/api/coding/paas/v4");
  const [provKey, setProvKey] = useState("");
  const [provModel, setProvModel] = useState("glm-5.3");
  const [provFast, setProvFast] = useState("glm-5.3-flash");
  const [provWebIntel, setProvWebIntel] = useState<WebIntelBackendKind | "">("");
  const [provTestingId, setProvTestingId] = useState<string | null>(null);
  const [provTestResult, setProvTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  // MCP form state
  const [mcpName, setMcpName] = useState("");
  const [mcpCmd, setMcpCmd] = useState("");
  const [mcpArgs, setMcpArgs] = useState("");

  function toggleLang() {
    const next: Lang = lang === "zh" ? "en" : "zh";
    setLang(next);
    setStoredLang(next);
  }

  async function loadAll(fromLogin = false) {
    setOverviewLoading(true);
    try {
      const [ov, provs] = await Promise.all([api.overview(), api.listProviders()]);
      setOverview(ov);
      setProviders(provs.providers);
      setAuthed(true);
      setAuthError(null);
    } catch (e) {
      const msg = (e as Error).message || "Failed to connect to Holmes server";
      if (msg === "UNAUTHORIZED") {
        setAuthed(false);
        setAuthError(t(lang, "loginAuthErr"));
      } else {
        const readable =
          msg === "Failed to fetch"
            ? lang === "zh"
              ? "无法连接 Holmes 服务（请确认 `holmes serve` 正在运行且使用 127.0.0.1 / localhost 访问）"
              : "Cannot reach Holmes server (ensure `holmes serve` is running on loopback)"
            : msg;
        if (fromLogin || !authed) {
          setAuthed(false);
          setAuthError(readable);
        } else {
          setFormMsg(readable);
        }
      }
    } finally {
      setOverviewLoading(false);
    }
  }

  useEffect(() => {
    const onUnauth = () => {
      setAuthed(false);
      setOverview(null);
      setProviders([]);
      setAllFindings([]);
      setMpHits([]);
      setMcpServers([]);
      setMcpTools([]);
      setFormMsg(null);
      setAuthError(t(lang, "loginAuthErr"));
    };
    window.addEventListener("holmes:unauthorized", onUnauth);
    return () => window.removeEventListener("holmes:unauthorized", onUnauth);
  }, [lang]);

  useEffect(() => {
    const onHashChange = () => {
      const parsed = parseLocationHash(window.location.hash);
      setPage(parsed.page);
      setActiveProgramId(parsed.programId);
      setActiveProgramTab(parsed.progTab);
      setActiveCaseId(parsed.caseId);
      setActiveCaseTab(parsed.tab);
      setFocusFindingId(parsed.findingId);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    if (!authed) return;
    const targetHash = buildLocationHash(
      page,
      activeProgramId,
      activeProgramTab,
      activeCaseId,
      activeCaseTab,
      focusFindingId
    );
    if (window.location.hash !== targetHash) {
      window.history.replaceState(null, "", targetHash);
    }
  }, [authed, page, activeProgramId, activeProgramTab, activeCaseId, activeCaseTab, focusFindingId]);

  useEffect(() => {
    if (authed) {
      void loadAll();
    }
  }, [authed]);

  useEffect(() => {
    if (!authed) return;
    const onErr = (err: Error) => {
      if (err.message !== "UNAUTHORIZED") {
        setFormMsg(err.message);
      }
    };
    if (page === "findings") {
      api.allFindings().then(setAllFindings).catch(onErr);
    } else if (page === "mind_palace") {
      api.listMindPalace(mpSearch || undefined).then((r) => setMpHits(r.hits)).catch(onErr);
    } else if (page === "settings") {
      api.listProviders().then((r) => setProviders(r.providers)).catch(onErr);
      api
        .listMcp()
        .then((r) => {
          setMcpServers(r.servers);
          setMcpTools(r.tools);
        })
        .catch(onErr);
    }
  }, [page, authed]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    if (loginBusy) return;
    const candidate = tokenInput.trim();
    if (!candidate) return;
    setLoginBusy(true);
    setAuthError(null);
    const prevToken = getStoredToken();
    try {
      setStoredToken(candidate);
      const [ov, provs] = await Promise.all([api.overview(), api.listProviders()]);
      setOverview(ov);
      setProviders(provs.providers);
      setAuthed(true);
    } catch (err) {
      setStoredToken(prevToken && prevToken !== candidate ? prevToken : "");
      setAuthed(false);
      const msg = (err as Error).message || "Failed to connect to Holmes server";
      setAuthError(msg === "UNAUTHORIZED" ? t(lang, "loginAuthErr") : msg);
    } finally {
      setLoginBusy(false);
    }
  }

  function handleAddStagedTarget() {
    setFormMsg(null);
    const parsed = parseTargetSpec(newTargetKind, newTargetVal, newTargetId, {
      aliasesRaw: newOrgAliases,
      icpOrAsn: newOrgIcp,
      excludeHostsRaw: newWildcardExcl,
    });
    if (parsed.error || !parsed.target) {
      setFormMsg(parsed.error || "Invalid target.");
      return;
    }
    setStagedTargets((prev) => [...prev, parsed.target!]);
    setNewTargetVal("");
    setNewOrgAliases("");
    setNewOrgIcp("");
    setNewWildcardExcl("");
    setNewTargetId(`target-${stagedTargets.length + 2}`);
  }

  async function handleCreateProgram(e: React.FormEvent) {
    e.preventDefault();
    setFormMsg(null);
    const targets = [...stagedTargets];
    if (newTargetVal.trim()) {
      const parsed = parseTargetSpec(newTargetKind, newTargetVal, newTargetId, {
        aliasesRaw: newOrgAliases,
        icpOrAsn: newOrgIcp,
        excludeHostsRaw: newWildcardExcl,
      });
      if (parsed.error || !parsed.target) {
        setFormMsg(parsed.error || "Invalid target.");
        return;
      }
      targets.push(parsed.target);
    }
    if (targets.length === 0) {
      setFormMsg(
        lang === "zh"
          ? "请至少添加一个授权目标（如公司/资产名、泛域名 *.corp.com 或具体 Web 源站）。"
          : "At least one authorized target is required."
      );
      return;
    }
    const derivedName =
      progFormName.trim() || formatTargetLabel(targets[0]);
    try {
      const created = await api.createProgram({
        id: progFormId.trim() || undefined,
        name: derivedName,
        description: progFormDesc.trim(),
        targets,
        auto_promote_high_confidence_assets: newAutoPromote,
      });
      setProgFormId("");
      setProgFormName("");
      setProgFormDesc("");
      setNewTargetVal("");
      setNewOrgAliases("");
      setNewOrgIcp("");
      setNewWildcardExcl("");
      setStagedTargets([]);
      await loadAll();
      setActiveCaseId(null);
      setActiveProgramTab("cases");
      setActiveProgramId(created.id);
    } catch (err) {
      setFormMsg((err as Error).message);
    }
  }

  async function handleDeleteCase(e: React.MouseEvent, targetCaseId: string) {
    e.stopPropagation();
    if (!window.confirm(`${t(lang, "deleteCaseConfirm")}\n\nCase: ${targetCaseId}`)) return;
    try {
      await api.deleteCase(targetCaseId);
      if (activeCaseId === targetCaseId) {
        setActiveCaseId(null);
      }
      await loadAll();
    } catch (err) {
      setFormMsg((err as Error).message);
      throw err;
    }
  }

  async function handleTestProviderRow(p: ProviderConfig) {
    setProvTestingId(p.id);
    setProvTestResult(null);
    try {
      const res = await api.testProvider({
        id: p.id,
        name: p.name,
        kind: p.kind,
        base_url: p.base_url,
        api_key: "",
        default_model: p.default_model,
        fast_model: p.fast_model,
      });
      if (res.ok) {
        setProvTestResult({
          ok: true,
          msg: `${p.name}: ${t(lang, "connSuccess")} (${res.latency_ms}ms · ${res.model}${
            res.reply_preview ? ` · "${res.reply_preview}"` : ""
          })`,
        });
      } else {
        setProvTestResult({
          ok: false,
          msg: `${p.name}: ${t(lang, "connFailed")} (${res.latency_ms}ms) — ${res.error || "Unknown error"}`,
        });
      }
    } catch (err) {
      setProvTestResult({ ok: false, msg: `${p.name}: ${(err as Error).message}` });
    } finally {
      setProvTestingId(null);
    }
  }

  async function handleTestProviderForm() {
    setProvTestingId("__form__");
    setProvTestResult(null);
    try {
      const res = await api.testProvider({
        id: editingProvId || undefined,
        name: provName,
        kind: provKind,
        base_url: provUrl,
        api_key: provKey,
        default_model: provModel,
        fast_model: provFast || undefined,
      });
      if (res.ok) {
        setProvTestResult({
          ok: true,
          msg: `${provName}: ${t(lang, "connSuccess")} (${res.latency_ms}ms · ${res.model}${
            res.reply_preview ? ` · "${res.reply_preview}"` : ""
          })`,
        });
      } else {
        setProvTestResult({
          ok: false,
          msg: `${provName}: ${t(lang, "connFailed")} (${res.latency_ms}ms) — ${res.error || "Unknown error"}`,
        });
      }
    } catch (err) {
      setProvTestResult({ ok: false, msg: (err as Error).message });
    } finally {
      setProvTestingId(null);
    }
  }

  function handleEditProvider(p: ProviderConfig) {
    setEditingProvId(p.id);
    setProvName(p.name);
    setProvKind(p.kind);
    setProvUrl(p.base_url);
    setProvKey("");
    setProvModel(p.default_model);
    setProvFast(p.fast_model || "");
    setProvWebIntel(p.web_intel ?? "");
  }

  async function handleSaveProvider(e: React.FormEvent) {
    e.preventDefault();
    setFormMsg(null);
    try {
      const slug = provName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "");
      const providerId = editingProvId || (slug || `provider-${Date.now().toString(36)}`);
      if (!editingProvId && providers.some((p) => p.id === providerId)) {
        setFormMsg(
          lang === "zh"
            ? `Provider ID "${providerId}" 已存在；请修改名称避免覆盖现有配置，或点击该行的「编辑」。`
            : `Provider ID "${providerId}" already exists; choose a distinct name or click Edit on the existing row.`
        );
        return;
      }
      await api.saveProvider(
        {
          id: providerId,
          name: provName,
          kind: provKind,
          base_url: provUrl,
          api_key: provKey,
          default_model: provModel,
          fast_model: provFast || undefined,
          web_intel: provWebIntel || null,
        },
        !editingProvId
      );
      setEditingProvId(null);
      setProvKey("");
      setProvWebIntel("");
      const r = await api.listProviders();
      setProviders(r.providers);
      await loadAll();
    } catch (err) {
      setFormMsg((err as Error).message);
    }
  }

  async function handleDeleteProvider(id: string) {
    const confirmMsg =
      lang === "zh"
        ? `确定删除 LLM Provider "${id}" 吗？（已保存的 API Key 将被永久移除）`
        : `Delete LLM Provider "${id}"? (Its saved API key will be permanently removed)`;
    if (!window.confirm(confirmMsg)) return;
    try {
      await api.deleteProvider(id);
      if (editingProvId === id) {
        setEditingProvId(null);
        setProvKey("");
      }
      const r = await api.listProviders();
      setProviders(r.providers);
      await loadAll();
    } catch (err) {
      setFormMsg((err as Error).message);
    }
  }

  async function handleAddMcp(e: React.FormEvent) {
    e.preventDefault();
    setFormMsg(null);
    if (!mcpName.trim() || !mcpCmd.trim()) return;
    const parsedArgs = parseMcpArgs(mcpArgs);
    if (parsedArgs.error) {
      setFormMsg(parsedArgs.error);
      return;
    }
    try {
      await api.addMcp({
        name: mcpName.trim(),
        command: mcpCmd.trim(),
        args: parsedArgs.args,
        enabled: true,
      });
      setMcpName("");
      setMcpCmd("");
      setMcpArgs("");
      const r = await api.listMcp();
      setMcpServers(r.servers);
      setMcpTools(r.tools);
      await loadAll();
    } catch (err) {
      setFormMsg((err as Error).message);
    }
  }

  async function handleDeleteMcp(name: string) {
    const confirmMsg =
      lang === "zh"
        ? `确定移除 MCP 服务 "${name}" 吗？`
        : `Remove MCP server "${name}"?`;
    if (!window.confirm(confirmMsg)) return;
    try {
      await api.deleteMcp(name);
      const r = await api.listMcp();
      setMcpServers(r.servers);
      setMcpTools(r.tools);
      await loadAll();
    } catch (err) {
      setFormMsg((err as Error).message);
    }
  }

  async function handlePublishMindPalace(e: React.FormEvent) {
    e.preventDefault();
    setFormMsg(null);
    if (!mpTitle.trim() || !mpMechanism.trim() || !mpInvariant.trim()) {
      setFormMsg(lang === "zh" ? "请填写标题、机理与不变量模式。" : "Title, mechanism, and invariant are required.");
      return;
    }
    try {
      const slug = mpTitle
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "");
      await api.publishMindPalace({
        id: `mp-${slug || "card"}-${Date.now().toString(36).slice(-4)}`,
        title: mpTitle.trim(),
        class: mpClass,
        mechanism: mpMechanism.trim(),
        invariant_pattern: mpInvariant.trim(),
        verification_hint: mpHint.trim() || "Reproduce via deterministic PoC",
        tags: mpTags
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        source_case_id: "operator-manual",
        ttl_days: 180,
      });
      setMpTitle("");
      setMpMechanism("");
      setMpInvariant("");
      setMpHint("");
      setMpTags("");
      setShowMpForm(false);
      const r = await api.listMindPalace(mpSearch || undefined);
      setMpHits(r.hits);
    } catch (err) {
      setFormMsg((err as Error).message);
    }
  }

  const handleCaseSync = useCallback((updated: CaseOverview, missionRunning: boolean) => {
    setOverview((prev) => {
      if (!prev) return prev;
      const idx = prev.cases.findIndex((c) => c.case_id === updated.case_id);
      const nextCases =
        idx >= 0
          ? prev.cases.map((c, i) => (i === idx ? updated : c))
          : [updated, ...prev.cases];
      const missions = new Set(prev.active_missions);
      if (missionRunning) {
        missions.add(updated.case_id);
      } else {
        missions.delete(updated.case_id);
      }
      return {
        ...prev,
        cases: nextCases,
        active_missions: Array.from(missions),
      };
    });
  }, []);

  const filteredFindings = useMemo(() => {
    const q = findingQuery.trim().toLowerCase();
    return allFindings.filter(({ case_id, finding }) => {
      if (findingSev !== "all" && finding.severity_candidate !== findingSev) return false;
      if (!q) return true;
      return (
        case_id.toLowerCase().includes(q) ||
        finding.title.toLowerCase().includes(q) ||
        finding.target.toLowerCase().includes(q) ||
        finding.class.toLowerCase().includes(q)
      );
    });
  }, [allFindings, findingQuery, findingSev]);

  const programs: AssetProgramOverview[] = overview?.programs || [];
  const cases = overview?.cases || [];
  const activeMissionSet = new Set(overview?.active_missions || []);
  const totalFindings = cases.reduce((s, c) => s + c.findings_total, 0);
  const totalVerified = cases.reduce((s, c) => s + c.findings_verified, 0);
  const totalPrims =
    programs.length > 0
      ? programs.reduce((s, p) => s + p.primitives_count, 0)
      : cases.reduce((s, c) => s + c.primitives_count, 0);

  const groupedPrograms = useMemo(() => {
    const q = caseQuery.trim().toLowerCase();
    return programs
      .map((prog) => {
        const mounted = cases.filter((c) => c.program_id === prog.id);
        const progMatches =
          !q ||
          prog.id.toLowerCase().includes(q) ||
          prog.name.toLowerCase().includes(q) ||
          prog.target_labels.some((l) => l.toLowerCase().includes(q));
        const matchingCases = progMatches
          ? mounted
          : mounted.filter(
              (c) =>
                c.case_id.toLowerCase().includes(q) ||
                c.objective.toLowerCase().includes(q) ||
                (c.focus_targets || []).some((f) => f.toLowerCase().includes(q))
            );
        return { prog, cases: matchingCases, visible: progMatches || matchingCases.length > 0 };
      })
      .filter((g) => g.visible);
  }, [programs, cases, caseQuery]);

  if (!authed) {
    return (
      <div className="login-wrap">
        <form className="login-card" onSubmit={handleLogin}>
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 16 }}>
            <div className="brand" style={{ padding: 0 }}>
              <div className="brand-mark">H4</div>
              <div>
                <div className="brand-title">{t(lang, "loginTitle")}</div>
                <div className="brand-sub">{t(lang, "brandSub")}</div>
              </div>
            </div>
            <button type="button" className="btn btn-sm" onClick={toggleLang}>
              {lang === "zh" ? "EN" : "中文"}
            </button>
          </div>
          {authError && (
            <p style={{ color: "#fca5a5", fontSize: 12, marginTop: 0 }}>{authError}</p>
          )}
          <div className="form-field">
            <label>{t(lang, "loginTokenLabel")}</label>
            <input
              className="input mono"
              type="password"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder={t(lang, "loginPlaceholder")}
              autoFocus
            />
          </div>
          <button
            className="btn btn-primary"
            style={{ width: "100%" }}
            type="submit"
            disabled={loginBusy}
          >
            {loginBusy ? t(lang, "loadingPlatform") : t(lang, "loginConnect")}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">H4</div>
          <div>
            <div className="brand-title">Holmes v4</div>
            <div className="brand-sub">{t(lang, "brandSub")}</div>
          </div>
        </div>

        <div className="nav-section">
          <div className="nav-label">{t(lang, "navCommand")}</div>
          {(
            [
              ["dashboard", t(lang, "navDashboard"), null],
              ["cases", t(lang, "navCases"), programs.length],
              ["findings", t(lang, "navFindings"), totalFindings],
              ["mind_palace", t(lang, "navMindPalace"), null],
              ["settings", t(lang, "navSettings"), null],
            ] as Array<[NavPage, string, number | null]>
          ).map(([id, label, count]) => (
            <button
              key={id}
              className={`nav-btn ${!activeCaseId && !activeProgramId && page === id ? "active" : ""}`}
              onClick={() => {
                setActiveCaseId(null);
                setActiveProgramId(null);
                setFocusFindingId(null);
                setFromFindingsPage(false);
                setFormMsg(null);
                setPage(id);
              }}
            >
              <span>{label}</span>
              {count !== null && <span className="badge b-muted">{count}</span>}
            </button>
          ))}
        </div>

        {programs.length > 0 && (
          <div className="nav-section" style={{ flex: 1, overflowY: "auto" }}>
            <div className="nav-label">{t(lang, "navActiveCases")}</div>
            {programs.map((prog) => {
              const mounted = cases.filter((c) => c.program_id === prog.id);
              const isProgActive = !activeCaseId && activeProgramId === prog.id;
              return (
                <div key={prog.id} style={{ marginBottom: 4 }}>
                  <button
                    type="button"
                    className={`nav-tree-prog ${isProgActive ? "active" : ""}`}
                    onClick={() => {
                      setActiveCaseId(null);
                      setFocusFindingId(null);
                      setFromFindingsPage(false);
                      setActiveProgramTab("cases");
                      setActiveProgramId(prog.id);
                    }}
                  >
                    <span
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                      title={`${prog.name} (${prog.id})`}
                    >
                      🏢 {prog.name}
                    </span>
                    <span className="badge b-cyan">{mounted.length}</span>
                  </button>
                  {mounted.map((c) => {
                    const running = activeMissionSet.has(c.case_id);
                    return (
                      <button
                        key={c.case_id}
                        className={`nav-btn nav-tree-case ${
                          activeCaseId === c.case_id ? "active" : ""
                        }`}
                        onClick={() => {
                          if (activeCaseId !== c.case_id) {
                            setActiveCaseTab("exec");
                          }
                          setActiveProgramId(null);
                          setActiveCaseId(c.case_id);
                        }}
                      >
                        <span className="row" style={{ gap: 5, minWidth: 0, flexWrap: "nowrap" }}>
                          <span style={{ color: "var(--text-muted)" }}>↳</span>
                          <span className={`pulse-dot ${running ? "live" : ""}`} />
                          <span
                            className="mono"
                            title={c.case_id}
                            style={{
                              fontSize: 11.8,
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {c.case_id}
                          </span>
                        </span>
                        {c.pending_approvals_count > 0 ? (
                          <span className="badge b-amber">⚠ {c.pending_approvals_count}</span>
                        ) : (
                          <span className="badge b-muted">r{c.revision}</span>
                        )}
                      </button>
                    );
                  })}
                </div>
              );
            })}
          </div>
        )}

        <div className="sidebar-footer">
          <div className="row" style={{ gap: 6 }}>
            <button className="btn btn-sm" style={{ flex: 1 }} onClick={toggleLang}>
              {lang === "zh" ? "🌐 EN" : "🌐 中文"}
            </button>
            <button
              className="btn btn-sm"
              style={{ flex: 1 }}
              onClick={() => {
                setStoredToken("");
                setTokenInput("");
                setOverview(null);
                setProviders([]);
                setAllFindings([]);
                setMpHits([]);
                setActiveCaseId(null);
                setActiveProgramId(null);
                setAuthError(null);
                setFormMsg(null);
                setAuthed(false);
              }}
            >
              {t(lang, "signOut")}
            </button>
          </div>
        </div>
      </aside>

      <main className="main-area">
        {activeCaseId ? (
          <CaseWorkbench
            key={activeCaseId}
            caseId={activeCaseId}
            providers={providers}
            programs={programs}
            lang={lang}
            initialTab={activeCaseTab}
            focusFindingId={focusFindingId}
            returnToLabel={
              fromFindingsPage ? (lang === "zh" ? "漏洞库" : "Findings Library") : null
            }
            onFocusFindingChange={setFocusFindingId}
            onTabChange={(nextTab) => {
              setActiveCaseTab(nextTab);
              if (nextTab !== "findings") {
                setFocusFindingId(null);
              }
            }}
            onCaseSync={handleCaseSync}
            onOpenProgram={(pid) => {
              setActiveCaseId(null);
              setFocusFindingId(null);
              setFromFindingsPage(false);
              setActiveProgramTab("cases");
              setActiveProgramId(pid);
              void loadAll();
            }}
            onOpenSettings={() => {
              setActiveCaseId(null);
              setActiveProgramId(null);
              setFocusFindingId(null);
              setFromFindingsPage(false);
              setPage("settings");
            }}
            onBack={() => {
              const currentCase = cases.find((c) => c.case_id === activeCaseId);
              setActiveCaseId(null);
              setFocusFindingId(null);
              if (fromFindingsPage) {
                setFromFindingsPage(false);
                setPage("findings");
                api.allFindings().then(setAllFindings).catch(() => {});
                return;
              }
              if (currentCase?.program_id) {
                setActiveProgramTab("cases");
                setActiveProgramId(currentCase.program_id);
              }
              void loadAll();
            }}
          />
        ) : activeProgramId ? (
          <ProgramWorkbench
            key={activeProgramId}
            programId={activeProgramId}
            lang={lang}
            initialTab={activeProgramTab}
            activeMissions={activeMissionSet}
            onTabChange={setActiveProgramTab}
            onOpenCase={(cid, targetTab, fid) => {
              setFromFindingsPage(false);
              setActiveProgramId(null);
              setActiveCaseTab(targetTab || "exec");
              setFocusFindingId(fid || null);
              setActiveCaseId(cid);
            }}
            onDeleteCase={handleDeleteCase}
            onProgramMutated={loadAll}
            onBack={() => {
              setActiveProgramId(null);
              void loadAll();
            }}
          />
        ) : (
          <>
            <div className="topbar">
              <div className="topbar-title">
                <h1>
                  {page === "dashboard"
                    ? t(lang, "titleDashboard")
                    : page === "cases"
                      ? t(lang, "titleCases")
                      : page === "findings"
                        ? t(lang, "titleFindings")
                        : page === "mind_palace"
                          ? t(lang, "titleMindPalace")
                          : t(lang, "titleSettings")}
                </h1>
              </div>
              <div className="row">
                {overviewLoading && !overview ? (
                  <span className="badge b-muted">{t(lang, "loadingPlatform")}</span>
                ) : (
                  <>
                    <span className={`badge ${overview?.docker_available ? "b-green" : "b-muted"}`}>
                      {overview?.docker_available ? t(lang, "dockerReady") : t(lang, "dockerUnavailable")}
                    </span>
                    <span className="badge b-cyan">
                      {t(lang, "providersCount")}: {overview?.providers_configured ?? 0}
                    </span>
                    <span className="badge b-violet">
                      {t(lang, "mcpCount")}: {overview?.mcp_servers_connected ?? 0}
                    </span>
                  </>
                )}
                <button className="btn btn-sm" onClick={() => void loadAll()}>
                  ↻ {t(lang, "refresh")}
                </button>
              </div>
            </div>

            <div className="content">
              {formMsg && (
                <div className="alert-strip alert-error" style={{ marginBottom: 14, borderRadius: 8 }}>
                  <span>{formMsg}</span>
                  <button className="btn-ghost-xs" onClick={() => setFormMsg(null)}>
                    ✕
                  </button>
                </div>
              )}

              {(overview?.corrupt_cases?.length ?? 0) > 0 && (
                <div className="alert-strip alert-error" style={{ marginBottom: 14, borderRadius: 8 }}>
                  <span>
                    ⚠{" "}
                    {lang === "zh"
                      ? `发现 ${overview!.corrupt_cases!.length} 个账本校验异常案件：`
                      : `${overview!.corrupt_cases!.length} case ledger(s) failed verification: `}
                    <span className="mono">
                      {overview!.corrupt_cases!.map((c) => `${c.case_id} (${c.error})`).join("; ")}
                    </span>
                  </span>
                </div>
              )}

              {/* DASHBOARD: GROUPED BY ASSET PROGRAM -> MOUNTED CASES */}
              {page === "dashboard" && (
                <>
                  {cases.some((c) => c.pending_approvals_count > 0) && (
                    <div className="approval-banner" style={{ marginBottom: 14 }}>
                      <div>
                        <strong>
                          ⚠{" "}
                          {lang === "zh"
                            ? `有 ${cases.reduce((s, c) => s + c.pending_approvals_count, 0)} 项高风险操作正在等待人工审批`
                            : `${cases.reduce((s, c) => s + c.pending_approvals_count, 0)} high-risk action(s) awaiting operator approval`}
                        </strong>
                      </div>
                      <div className="row" style={{ gap: 6 }}>
                        {cases
                          .filter((c) => c.pending_approvals_count > 0)
                          .slice(0, 3)
                          .map((c) => (
                            <button
                              key={c.case_id}
                              type="button"
                              className="btn btn-sm btn-amber"
                              onClick={() => {
                                setActiveCaseTab("approvals");
                                setActiveCaseId(c.case_id);
                              }}
                            >
                              {c.case_id} ({c.pending_approvals_count})
                            </button>
                          ))}
                      </div>
                    </div>
                  )}
                  <div className="cards-grid cards-grid-5">
                    <div className="stat-card accent-cyan">
                      <div className="stat-label">{t(lang, "statPrograms")}</div>
                      <div className="stat-value" style={{ color: "var(--cyan)" }}>
                        {overviewLoading && !overview ? "…" : programs.length}
                      </div>
                    </div>
                    <div className="stat-card accent-slate">
                      <div className="stat-label">{t(lang, "statCases")}</div>
                      <div className="stat-value">{overviewLoading && !overview ? "…" : cases.length}</div>
                    </div>
                    <div className="stat-card accent-amber">
                      <div className="stat-label">{t(lang, "statActiveMissions")}</div>
                      <div className="stat-value" style={{ color: "var(--amber)" }}>
                        {overviewLoading && !overview ? "…" : (overview?.active_missions.length ?? 0)}
                      </div>
                    </div>
                    <div className="stat-card accent-green">
                      <div className="stat-label">{t(lang, "statVerifiedFindings")}</div>
                      <div className="stat-value" style={{ color: "var(--green)" }}>
                        {overviewLoading && !overview ? "…" : `${totalVerified} / ${totalFindings}`}
                      </div>
                    </div>
                    <div className="stat-card accent-violet">
                      <div className="stat-label">{t(lang, "statPrimitives")}</div>
                      <div className="stat-value" style={{ color: "var(--violet)" }}>
                        {overviewLoading && !overview ? "…" : totalPrims}
                      </div>
                    </div>
                  </div>

                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
                    <input
                      className="input input-compact"
                      style={{ width: 280 }}
                      placeholder={t(lang, "filterCasesPlaceholder")}
                      value={caseQuery}
                      onChange={(e) => setCaseQuery(e.target.value)}
                    />
                    <button className="btn btn-primary btn-sm" onClick={() => setPage("cases")}>
                      {t(lang, "openNewProgram")}
                    </button>
                  </div>

                  {overviewLoading && !overview ? (
                    <div className="panel">
                      <div className="empty">{t(lang, "loadingPlatform")}</div>
                    </div>
                  ) : groupedPrograms.length === 0 ? (
                    <div className="panel">
                      <div className="empty">{t(lang, "noCasesYet")}</div>
                    </div>
                  ) : (
                    groupedPrograms.map(({ prog, cases: mounted }) => (
                      <div key={prog.id} className="panel">
                        <h3>
                          <span
                            className="row"
                            style={{ gap: 8, cursor: "pointer" }}
                            onClick={() => {
                              setActiveProgramTab("cases");
                              setActiveProgramId(prog.id);
                            }}
                          >
                            <span style={{ color: "var(--cyan)", fontSize: 15 }}>🏢 {prog.name}</span>
                            <span className="badge b-muted mono">{prog.id}</span>
                            <span className="badge b-cyan">{mounted.length} Cases</span>
                            <span className="badge b-violet">
                              {prog.product_models_count}M · {prog.primitives_count}P · {prog.dead_ends_count}D
                            </span>
                          </span>
                          <div className="row" style={{ gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => {
                                setActiveProgramTab("scope");
                                setActiveProgramId(prog.id);
                              }}
                            >
                              {t(lang, "progTabScope")} ({prog.targets_count})
                            </button>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              onClick={() => {
                                setActiveProgramTab("cases");
                                setActiveProgramId(prog.id);
                              }}
                            >
                              {t(lang, "spawnCaseBtn")}
                            </button>
                          </div>
                        </h3>
                        <div
                          className="mono"
                          style={{ fontSize: 11.8, color: "var(--text-muted)", marginBottom: 10 }}
                        >
                          Scope: {prog.target_labels.join(" · ")}
                        </div>

                        {mounted.length > 0 && (
                          <div className="table-wrap">
                            <table className="compact-table">
                              <thead>
                                <tr>
                                  <th>{t(lang, "colCase")}</th>
                                  <th>{t(lang, "colFocus")}</th>
                                  <th>{t(lang, "colObjective")}</th>
                                  <th>{t(lang, "colPrimsGaps")}</th>
                                  <th>{t(lang, "colFindings")}</th>
                                  <th>{t(lang, "colAction")}</th>
                                </tr>
                              </thead>
                              <tbody>
                                {mounted.map((c) => {
                                  const running = activeMissionSet.has(c.case_id);
                                  const focusSummary =
                                    c.focus_targets && c.focus_targets.length > 0
                                      ? c.focus_targets.join(", ")
                                      : prog.target_labels.join(", ");
                                  return (
                                    <tr
                                      key={c.case_id}
                                      style={{ cursor: "pointer" }}
                                      onClick={() => {
                                        setActiveCaseTab("exec");
                                        setActiveCaseId(c.case_id);
                                      }}
                                    >
                                      <td className="td-nowrap">
                                        <span
                                          className="row mono"
                                          style={{ gap: 6, flexWrap: "nowrap", color: "var(--cyan)" }}
                                        >
                                          <span className={`pulse-dot ${running ? "live" : ""}`} />
                                          {c.case_id}
                                        </span>
                                      </td>
                                      <td className="mono td-cmd" style={{ maxWidth: 210 }}>
                                        {focusSummary}
                                      </td>
                                      <td className="td-cmd">{c.objective}</td>
                                      <td className="mono td-nowrap">
                                        {c.primitives_count}P / {c.open_gaps_count}G
                                      </td>
                                      <td className="td-nowrap">
                                        <span className="badge b-green">
                                          {c.findings_verified}/{c.findings_total}
                                        </span>
                                      </td>
                                      <td className="td-nowrap">
                                        <button
                                          type="button"
                                          className="btn btn-sm btn-danger"
                                          onClick={(e) => void handleDeleteCase(e, c.case_id)}
                                        >
                                          {t(lang, "delete")}
                                        </button>
                                      </td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </>
              )}

              {/* ASSETS & PROGRAMS HUB (CREATE ASSET PROGRAM + MANAGE EXISTING) */}
              {page === "cases" && (
                <>
                  <div className="panel">
                    <h3>{t(lang, "createProgramTitle")}</h3>
                    <form onSubmit={handleCreateProgram}>
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "210px 1fr 1fr",
                          gap: 10,
                        }}
                      >
                        <div className="form-field">
                          <label>{t(lang, "programIdOptional")}</label>
                          <input
                            className="input mono"
                            value={progFormId}
                            onChange={(e) => setProgFormId(e.target.value)}
                            placeholder="lixiang"
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "programNameLabel")}</label>
                          <input
                            className="input"
                            value={progFormName}
                            onChange={(e) => setProgFormName(e.target.value)}
                            placeholder={lang === "zh" ? "如：理想汽车 SRC / XX集团" : "e.g. Li Auto SRC"}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "programDescLabel")}</label>
                          <input
                            className="input"
                            value={progFormDesc}
                            onChange={(e) => setProgFormDesc(e.target.value)}
                            placeholder={lang === "zh" ? "测试范围、禁测注意事项…" : "Scope rules & notes…"}
                          />
                        </div>
                      </div>

                      <div className="target-add-row" style={{ alignItems: "flex-end", marginBottom: 10 }}>
                        <div className="form-field" style={{ flex: "0 0 235px", marginBottom: 0 }}>
                          <label>{t(lang, "targetDomain")}</label>
                          <select
                            className="select"
                            value={newTargetKind}
                            onChange={(e) => setNewTargetKind(e.target.value as TargetSpec["kind"])}
                          >
                            <option value="organization">{t(lang, "kindOrganization")}</option>
                            <option value="domain_wildcard">{t(lang, "kindDomainWildcard")}</option>
                            <option value="web_origin">{t(lang, "kindWebOrigin")}</option>
                            <option value="host_port">{t(lang, "kindHostPort")}</option>
                            <option value="cidr">{t(lang, "kindCidr")}</option>
                            <option value="repo_path">{t(lang, "kindRepoPath")}</option>
                            <option value="binary_file">{t(lang, "kindBinaryFile")}</option>
                            <option value="container_lab">{t(lang, "kindContainerLab")}</option>
                          </select>
                        </div>
                        {(newTargetKind === "repo_path" ||
                          newTargetKind === "binary_file" ||
                          newTargetKind === "container_lab") && (
                          <div className="form-field" style={{ flex: "0 0 140px", marginBottom: 0 }}>
                            <label>{t(lang, "targetId")}</label>
                            <input
                              className="input mono"
                              value={newTargetId}
                              onChange={(e) => setNewTargetId(e.target.value)}
                            />
                          </div>
                        )}
                        <div className="form-field" style={{ flex: "1 1 240px", minWidth: 200, marginBottom: 0 }}>
                          <label>{t(lang, "targetValue")}</label>
                          <input
                            className="input mono"
                            value={newTargetVal}
                            onChange={(e) => setNewTargetVal(e.target.value)}
                            placeholder={
                              newTargetKind === "organization"
                                ? lang === "zh"
                                  ? "如：理想汽车 / 某某科技有限公司"
                                  : "e.g. Li Auto / Acme Corp"
                                : newTargetKind === "domain_wildcard"
                                  ? "*.lixiangoa.com"
                                  : "https://user-center-api.lixiangoa.com"
                            }
                          />
                        </div>
                        <div className="form-field" style={{ flex: "0 0 auto", marginBottom: 0 }}>
                          <button
                            type="button"
                            className="btn td-nowrap"
                            style={{ height: 34 }}
                            onClick={handleAddStagedTarget}
                          >
                            {t(lang, "addTargetToList")}
                          </button>
                        </div>
                      </div>

                      {newTargetKind === "organization" && (
                        <div
                          style={{
                            display: "grid",
                            gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                            gap: 10,
                            marginBottom: 10,
                          }}
                        >
                          <div className="form-field" style={{ marginBottom: 0 }}>
                            <label>{t(lang, "orgAliasesLabel")}</label>
                            <input
                              className="input"
                              value={newOrgAliases}
                              onChange={(e) => setNewOrgAliases(e.target.value)}
                              placeholder="lixiang, lixiangoa"
                            />
                          </div>
                          <div className="form-field" style={{ marginBottom: 0 }}>
                            <label>{t(lang, "orgIcpLabel")}</label>
                            <input
                              className="input mono"
                              value={newOrgIcp}
                              onChange={(e) => setNewOrgIcp(e.target.value)}
                              placeholder="京ICP备..."
                            />
                          </div>
                        </div>
                      )}

                      {newTargetKind === "domain_wildcard" && (
                        <div className="form-field" style={{ marginBottom: 10 }}>
                          <label>{t(lang, "wildcardExcludeLabel")}</label>
                          <input
                            className="input mono"
                            value={newWildcardExcl}
                            onChange={(e) => setNewWildcardExcl(e.target.value)}
                            placeholder="pay.example.com"
                          />
                        </div>
                      )}

                      <div className="staged-box">
                        <div className="stat-label" style={{ marginBottom: 6 }}>
                          {t(lang, "stagedTargets")} ({stagedTargets.length})
                        </div>
                        {stagedTargets.length === 0 ? (
                          <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                            {t(lang, "noTargetsStaged")}
                          </div>
                        ) : (
                          <div className="row" style={{ gap: 6 }}>
                            {stagedTargets.map((st, idx) => (
                              <span key={idx} className="target-pill mono">
                                <span className="badge b-cyan">{st.kind}</span>
                                <span>{formatTargetLabel(st)}</span>
                                <button
                                  type="button"
                                  className="btn-ghost-xs"
                                  onClick={() =>
                                    setStagedTargets((prev) => prev.filter((_, i) => i !== idx))
                                  }
                                >
                                  ✕
                                </button>
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="row" style={{ marginTop: 12, marginBottom: 12 }}>
                        <label className={`toggle-chip ${newAutoPromote ? "on" : ""}`}>
                          <input
                            type="checkbox"
                            checked={newAutoPromote}
                            onChange={(e) => setNewAutoPromote(e.target.checked)}
                          />
                          {t(lang, "autoPromoteAssetsLabel")}
                        </label>
                      </div>

                      <button className="btn btn-primary" type="submit">
                        {t(lang, "createAndOpenProgram")}
                      </button>
                    </form>
                  </div>

                  {programs.length > 0 && (
                    <div className="panel">
                      <h3>
                        {t(lang, "navCases")} ({programs.length})
                      </h3>
                      <div className="table-wrap">
                        <table className="compact-table">
                          <thead>
                            <tr>
                              <th>{t(lang, "navCases")}</th>
                              <th>{t(lang, "colTargets")}</th>
                              <th>{t(lang, "statCases")}</th>
                              <th>{lang === "zh" ? "共享认知" : "Shared Cognition"}</th>
                              <th>{t(lang, "colFindings")}</th>
                              <th>{t(lang, "colAction")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {programs.map((p) => (
                              <tr
                                key={p.id}
                                style={{ cursor: "pointer" }}
                                onClick={() => {
                                  setActiveProgramTab("cases");
                                  setActiveProgramId(p.id);
                                }}
                              >
                                <td className="td-nowrap">
                                  <strong style={{ color: "var(--cyan)" }}>🏢 {p.name}</strong>
                                  <span className="mono cell-sub" style={{ marginLeft: 6 }}>
                                    ({p.id})
                                  </span>
                                </td>
                                <td className="mono td-cmd">{p.target_labels.join(", ")}</td>
                                <td className="mono td-nowrap">{p.cases_count}</td>
                                <td className="mono td-nowrap">
                                  {p.product_models_count}M · {p.primitives_count}P · {p.dead_ends_count}D
                                </td>
                                <td className="td-nowrap">
                                  <span className="badge b-green">
                                    {p.findings_verified}/{p.findings_total}
                                  </span>
                                </td>
                                <td className="td-nowrap">
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-primary"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setActiveProgramTab("cases");
                                      setActiveProgramId(p.id);
                                    }}
                                  >
                                    {t(lang, "spawnCaseBtn")}
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </>
              )}

              {/* CROSS-CASE FINDINGS */}
              {page === "findings" && (
                <div className="panel">
                  <h3>
                    {t(lang, "titleFindings")} ({filteredFindings.length} / {allFindings.length})
                    <div className="row" style={{ gap: 6 }}>
                      <input
                        className="input input-compact"
                        style={{ width: 220 }}
                        placeholder={`${t(lang, "search")}…`}
                        value={findingQuery}
                        onChange={(e) => setFindingQuery(e.target.value)}
                      />
                      {["all", "critical", "high", "medium", "low", "info"].map((sev) => (
                        <button
                          key={sev}
                          type="button"
                          className={`filter-chip ${findingSev === sev ? "active" : ""}`}
                          onClick={() => setFindingSev(sev)}
                        >
                          {sev === "all" ? t(lang, "all") : sev}
                        </button>
                      ))}
                    </div>
                  </h3>
                  {filteredFindings.length === 0 ? (
                    <div className="empty">{t(lang, "noFindingsYet")}</div>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>{t(lang, "colCase")}</th>
                            <th>{t(lang, "colStatus")}</th>
                            <th>{t(lang, "colSeverity")}</th>
                            <th>{t(lang, "colClass")}</th>
                            <th>{t(lang, "colTitle")}</th>
                            <th>{t(lang, "colTarget")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredFindings.map(({ case_id, finding }) => (
                            <tr
                              key={`${case_id}:${finding.id}`}
                              style={{ cursor: "pointer" }}
                              onClick={() => {
                                setFromFindingsPage(true);
                                setActiveCaseTab("findings");
                                setFocusFindingId(finding.id);
                                setActiveCaseId(case_id);
                              }}
                            >
                              <td className="mono td-nowrap" style={{ color: "var(--cyan)" }}>
                                {case_id}
                              </td>
                              <td className="td-nowrap">
                                <span
                                  className={`badge ${
                                    finding.status === "signed"
                                      ? "b-green"
                                      : finding.status === "verified"
                                        ? "b-cyan"
                                        : "b-amber"
                                  }`}
                                >
                                  {finding.status}
                                </span>
                              </td>
                              <td className="td-nowrap">
                                <span className="badge b-red">{finding.severity_candidate}</span>
                              </td>
                              <td className="td-nowrap">
                                <span className="badge b-violet">{finding.class}</span>
                              </td>
                              <td>{finding.title}</td>
                              <td className="mono td-cmd">{finding.target}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* MIND PALACE (SEARCH + PUBLISH + REVOKE) */}
              {page === "mind_palace" && (
                <div className="panel">
                  <h3>
                    {t(lang, "palaceTitle")} ({mpHits.length})
                    <div className="row" style={{ gap: 6 }}>
                      <input
                        className="input input-compact"
                        style={{ width: 220 }}
                        placeholder={t(lang, "palaceSearchPlaceholder")}
                        value={mpSearch}
                        onChange={(e) => setMpSearch(e.target.value)}
                        onKeyDown={(e) => {
                          if (
                            e.key === "Enter" &&
                            !e.nativeEvent.isComposing &&
                            e.keyCode !== 229
                          ) {
                            api
                              .listMindPalace(mpSearch || undefined)
                              .then((r) => setMpHits(r.hits))
                              .catch((err) => setFormMsg((err as Error).message));
                          }
                        }}
                      />
                      <button
                        className="btn btn-sm"
                        onClick={() =>
                          api
                            .listMindPalace(mpSearch || undefined)
                            .then((r) => setMpHits(r.hits))
                            .catch((err) => setFormMsg((err as Error).message))
                        }
                      >
                        {t(lang, "search")}
                      </button>
                      <button
                        className="btn btn-primary btn-sm"
                        onClick={() => setShowMpForm((v) => !v)}
                      >
                        {showMpForm ? t(lang, "cancel") : t(lang, "palaceNewCard")}
                      </button>
                    </div>
                  </h3>

                  {showMpForm && (
                    <form
                      onSubmit={handlePublishMindPalace}
                      className="panel"
                      style={{ background: "var(--bg-elev)", marginBottom: 14 }}
                    >
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
                        <div className="form-field">
                          <label>{t(lang, "mpTitle")}</label>
                          <input
                            className="input"
                            value={mpTitle}
                            onChange={(e) => setMpTitle(e.target.value)}
                            placeholder="e.g. Async Refund Queue TOCTOU Double-Spend"
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "mpClass")}</label>
                          <select
                            className="select"
                            value={mpClass}
                            onChange={(e) => setMpClass(e.target.value)}
                          >
                            {[
                              "web_api",
                              "business_logic_flaw",
                              "broken_access_control",
                              "authentication_bypass",
                              "injection",
                              "cross_site_scripting",
                              "server_side_request_forgery",
                              "remote_code_execution",
                              "privilege_escalation",
                              "sensitive_data_exposure",
                              "crypto_protocol",
                              "code_supply_chain",
                              "cloud_infra_misconfig",
                              "mobile_firmware",
                              "memory_corruption",
                              "custom",
                            ].map((c) => (
                              <option key={c} value={c}>
                                {c}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>
                      <div className="form-field">
                        <label>{t(lang, "mpMechanism")}</label>
                        <textarea
                          className="textarea"
                          rows={2}
                          value={mpMechanism}
                          onChange={(e) => setMpMechanism(e.target.value)}
                        />
                      </div>
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))", gap: 10 }}>
                        <div className="form-field">
                          <label>{t(lang, "mpInvariant")}</label>
                          <input
                            className="input"
                            value={mpInvariant}
                            onChange={(e) => setMpInvariant(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "mpHint")}</label>
                          <input
                            className="input"
                            value={mpHint}
                            onChange={(e) => setMpHint(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "mpTags")}</label>
                          <input
                            className="input mono"
                            value={mpTags}
                            onChange={(e) => setMpTags(e.target.value)}
                            placeholder="race,jwt,idor"
                          />
                        </div>
                      </div>
                      <button className="btn btn-primary btn-sm" type="submit">
                        {t(lang, "save")}
                      </button>
                    </form>
                  )}

                  {mpHits.length === 0 ? (
                    <div className="empty">{t(lang, "palaceEmpty")}</div>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>{t(lang, "colCard")}</th>
                            <th>{t(lang, "colClass")}</th>
                            <th>{t(lang, "mpMechanism")}</th>
                            <th>{t(lang, "mpInvariant")}</th>
                            <th>{t(lang, "colTags")}</th>
                            <th>{t(lang, "colAction")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {mpHits.map((h) => (
                            <tr key={h.id}>
                              <td className="mono">{h.title}</td>
                              <td className="td-nowrap">
                                <span className="badge b-violet">{h.class}</span>
                              </td>
                              <td>{h.mechanism}</td>
                              <td>{h.invariant_pattern}</td>
                              <td>
                                {h.tags.map((tg) => (
                                  <span
                                    key={tg}
                                    className="badge b-muted"
                                    style={{ marginRight: 4, marginBottom: 2 }}
                                  >
                                    {tg}
                                  </span>
                                ))}
                              </td>
                              <td className="td-nowrap">
                                <button
                                  className="btn btn-sm btn-danger"
                                  onClick={async () => {
                                    try {
                                      await api.revokeMindPalace(h.id);
                                      const r = await api.listMindPalace(mpSearch || undefined);
                                      setMpHits(r.hits);
                                    } catch (err) {
                                      setFormMsg((err as Error).message);
                                    }
                                  }}
                                >
                                  {t(lang, "palaceRevoke")}
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* SYSTEM SETTINGS: PROVIDERS + MCP */}
              {page === "settings" && (
                <>
                  <div className="panel">
                    <h3>
                      {t(lang, "providersTitle")} ({providers.length})
                    </h3>
                    {provTestResult && (
                      <div
                        className={`alert-strip ${provTestResult.ok ? "alert-ok" : "alert-error"}`}
                        style={{ marginBottom: 12, borderRadius: 8 }}
                      >
                        <span>
                          {provTestResult.ok ? "✓ " : "✕ "}
                          {provTestResult.msg}
                        </span>
                        <button className="btn-ghost-xs" onClick={() => setProvTestResult(null)}>
                          ✕
                        </button>
                      </div>
                    )}
                    {providers.length > 0 && (
                      <div className="table-wrap" style={{ marginBottom: 14 }}>
                        <table className="compact-table">
                          <thead>
                            <tr>
                              <th>{t(lang, "colProviderEndpoint")}</th>
                              <th>{t(lang, "colModelsTier")}</th>
                              <th>{t(lang, "colApiKey")}</th>
                              <th>{t(lang, "colAction")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {providers.map((p) => (
                              <tr key={p.id}>
                                <td>
                                  <div className="cell-stack">
                                    <span className="row" style={{ gap: 6 }}>
                                      <strong>{p.name}</strong>
                                      <span className="badge b-cyan">{p.kind}</span>
                                      {p.web_intel && (
                                        <span className="badge b-green mono">{p.web_intel}</span>
                                      )}
                                    </span>
                                    <span
                                      className="mono cell-sub"
                                      title={p.base_url}
                                      style={{ maxWidth: 260 }}
                                    >
                                      {p.base_url}
                                    </span>
                                  </div>
                                </td>
                                <td className="mono td-nowrap">
                                  <div className="cell-stack">
                                    <span>T2: {p.default_model}</span>
                                    <span className="cell-sub">
                                      T1: {p.fast_model || "(same)"}
                                    </span>
                                  </div>
                                </td>
                                <td className="td-nowrap">
                                  <span className="badge b-muted mono">{p.api_key || "—"}</span>
                                </td>
                                <td className="td-nowrap">
                                  <div className="row" style={{ gap: 6, flexWrap: "nowrap" }}>
                                    <button
                                      className="btn btn-sm"
                                      type="button"
                                      disabled={provTestingId === p.id}
                                      onClick={() => void handleTestProviderRow(p)}
                                    >
                                      {provTestingId === p.id
                                        ? t(lang, "testingConn")
                                        : t(lang, "testConnBtn")}
                                    </button>
                                    <button
                                      className="btn btn-sm"
                                      type="button"
                                      onClick={() => handleEditProvider(p)}
                                    >
                                      {t(lang, "edit")}
                                    </button>
                                    <button
                                      className="btn btn-sm btn-danger"
                                      type="button"
                                      onClick={() => void handleDeleteProvider(p.id)}
                                    >
                                      {t(lang, "delete")}
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    <div className="row" style={{ marginBottom: 12, gap: 6 }}>
                      <span style={{ fontSize: 12, color: "var(--text-dim)" }}>
                        {t(lang, "quickPresets")}
                      </span>
                      {PROVIDER_PRESETS.map((pre) => (
                        <button
                          key={pre.label}
                          type="button"
                          className="filter-chip"
                          onClick={() => {
                            setEditingProvId(null);
                            setProvName(pre.name);
                            setProvKind(pre.kind);
                            setProvUrl(pre.base_url);
                            setProvKey("");
                            setProvModel(pre.default_model);
                            setProvFast(pre.fast_model);
                            setProvWebIntel(pre.web_intel ?? "");
                          }}
                        >
                          {pre.label}
                        </button>
                      ))}
                    </div>

                    <form onSubmit={handleSaveProvider}>
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                          gap: 10,
                        }}
                      >
                        <div className="form-field">
                          <label>{t(lang, "provNameLabel")}</label>
                          <input
                            className="input"
                            value={provName}
                            onChange={(e) => setProvName(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "provKindLabel")}</label>
                          <select
                            className="select"
                            value={provKind}
                            onChange={(e) => setProvKind(e.target.value as ProviderConfig["kind"])}
                          >
                            <option value="open_ai_compatible">OpenAI / GLM / DeepSeek</option>
                            <option value="anthropic">Anthropic Messages</option>
                            <option value="gemini">Google Gemini</option>
                          </select>
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "provBaseUrlLabel")}</label>
                          <input
                            className="input mono"
                            value={provUrl}
                            onChange={(e) => setProvUrl(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "provApiKeyLabel")}</label>
                          <input
                            className="input mono"
                            type="password"
                            value={provKey}
                            placeholder={
                              editingProvId ? t(lang, "provKeepKeyPlaceholder") : "sk-..."
                            }
                            onChange={(e) => setProvKey(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "provStrongModelLabel")}</label>
                          <input
                            className="input mono"
                            value={provModel}
                            onChange={(e) => setProvModel(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "provFastModelLabel")}</label>
                          <input
                            className="input mono"
                            value={provFast}
                            onChange={(e) => setProvFast(e.target.value)}
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "provWebIntelLabel")}</label>
                          <select
                            className="select mono"
                            value={provWebIntel}
                            onChange={(e) =>
                              setProvWebIntel(e.target.value as WebIntelBackendKind | "")
                            }
                          >
                            <option value="">{t(lang, "provWebIntelNone")}</option>
                            <option value="xai_responses">{t(lang, "provWebIntelXai")}</option>
                            <option value="openai_responses">
                              {t(lang, "provWebIntelOpenai")}
                            </option>
                          </select>
                        </div>
                      </div>
                      <div className="row">
                        <button className="btn btn-primary" type="submit">
                          {editingProvId
                            ? `${t(lang, "updateProvider")} (${editingProvId})`
                            : t(lang, "saveProvider")}
                        </button>
                        <button
                          className="btn"
                          type="button"
                          disabled={provTestingId === "__form__"}
                          onClick={() => void handleTestProviderForm()}
                        >
                          {provTestingId === "__form__"
                            ? t(lang, "testingConn")
                            : t(lang, "testConnBtn")}
                        </button>
                        {editingProvId && (
                          <button
                            className="btn"
                            type="button"
                            onClick={() => {
                              setEditingProvId(null);
                              setProvKey("");
                            }}
                          >
                            {t(lang, "cancel")}
                          </button>
                        )}
                      </div>
                    </form>
                  </div>

                  <div className="panel">
                    <h3>
                      {t(lang, "mcpTitle")} ({mcpServers.length} {t(lang, "mcpServersUnit")} ·{" "}
                      {mcpTools.length} {t(lang, "mcpToolsUnit")})
                    </h3>
                    {mcpServers.length > 0 && (
                      <div className="table-wrap" style={{ marginBottom: 12 }}>
                        <table>
                          <thead>
                            <tr>
                              <th>{t(lang, "colServer")}</th>
                              <th>{t(lang, "colCommand")}</th>
                              <th>{t(lang, "colArgs")}</th>
                              <th>{t(lang, "colAction")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {mcpServers.map((s) => (
                              <tr key={s.name}>
                                <td className="mono td-nowrap">{s.name}</td>
                                <td className="mono td-nowrap">{s.command}</td>
                                <td className="mono td-cmd">{s.args.join(" ")}</td>
                                <td className="td-nowrap">
                                  <button
                                    className="btn btn-sm btn-danger"
                                    type="button"
                                    onClick={() => void handleDeleteMcp(s.name)}
                                  >
                                    {t(lang, "remove")}
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                    {mcpTools.length > 0 && (
                      <div style={{ marginBottom: 12 }}>
                        {mcpTools.map((tool) => (
                          <span
                            key={`${tool.server}:${tool.name}`}
                            className="badge b-violet"
                            style={{ marginRight: 6, marginBottom: 4 }}
                          >
                            {tool.server}:{tool.name}
                          </span>
                        ))}
                      </div>
                    )}
                    <form onSubmit={handleAddMcp}>
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
                          gap: 10,
                        }}
                      >
                        <div className="form-field">
                          <label>{t(lang, "mcpServerNameLabel")}</label>
                          <input
                            className="input mono"
                            value={mcpName}
                            onChange={(e) => setMcpName(e.target.value)}
                            placeholder="e.g. droid-asc"
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "mcpCommandLabel")}</label>
                          <input
                            className="input mono"
                            value={mcpCmd}
                            onChange={(e) => setMcpCmd(e.target.value)}
                            placeholder="e.g. python3"
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "mcpArgsLabel")}</label>
                          <input
                            className="input mono"
                            value={mcpArgs}
                            onChange={(e) => setMcpArgs(e.target.value)}
                            placeholder="e.g. /path/to/mcp_server.py"
                          />
                        </div>
                      </div>
                      <button className="btn btn-primary" type="submit">
                        {t(lang, "connectMcp")}
                      </button>
                    </form>
                  </div>
                </>
              )}
            </div>
          </>
        )}
      </main>
    </div>
  );
}
