import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { MAX_REPO_ZIP_BYTES, api, formatByteSize, getStoredToken, setStoredToken } from "./api";
import { CaseWorkbench, type WorkbenchTab } from "./components/CaseWorkbench";
import { EvolutionPanel } from "./components/EvolutionPanel";
import { LocalToolchainPanel } from "./components/LocalToolchainPanel";
import {
  HolmesMark,
  IconActivity,
  IconAlertTriangle,
  IconBrainCircuit,
  IconCheck,
  IconChevronRight,
  IconDashboard,
  IconLayers,
  IconPlus,
  IconRefresh,
  IconSearch,
  IconShieldAlert,
  IconSliders,
  IconTrash,
  IconUpload,
  IconX,
  Switch,
} from "./components/Icons";
import { ProgramWorkbench, type ProgramTab } from "./components/ProgramWorkbench";
import { ProxyConfigEditor } from "./components/ProxyConfigEditor";
import { getStoredLang, setStoredLang, t, type Lang } from "./i18n";
import {
  formatTargetLabel,
  normalizeTargetInputPaste,
  parseMcpArgs,
  parseTargetSpecs,
} from "./targetUtils";
import type {
  AssetProgramOverview,
  CaseOverview,
  Finding,
  GlobalOverview,
  McpServerConfig,
  MindPalaceHit,
  ProviderConfig,
  RepoZipUploadProgress,
  TargetSpec,
  WebIntelBackendKind,
} from "./types";

type NavPage = "dashboard" | "cases" | "findings" | "mind_palace" | "settings";

const VALID_NAV_PAGES: NavPage[] = ["dashboard", "cases", "findings", "mind_palace", "settings"];
const VALID_WB_TABS: WorkbenchTab[] = [
  "exec",
  "browser",
  "traffic",
  "trace",
  "workspace",
  "cognition",
  "graph",
  "endpoints",
  "findings",
  "operator_actions",
  "approvals",
];

const VALID_PROG_TABS: ProgramTab[] = ["cases", "discovery", "scope", "cognition", "vault"];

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

function severityDotClass(sev?: string): string {
  const s = (sev || "").toLowerCase();
  if (s === "critical" || s === "high") return s;
  if (s === "medium") return "medium";
  if (s === "low") return "low";
  return "info";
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
    label: "OpenCode (Zen / Custom)",
    name: "OpenCode Zen",
    kind: "open_code",
    base_url: "https://opencode.ai/zen/v1",
    default_model: "glm-5",
    fast_model: "glm-4.7-flash",
  },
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

  // New Case / Asset Program dual-mode wizard state (`v4.4 A6`)
  const [createWizardMode, setCreateWizardMode] = useState<"single_case" | "program">("single_case");
  const [singleCaseId, setSingleCaseId] = useState("");
  const [singleCaseObj, setSingleCaseObj] = useState("");
  const [singleCaseWorkers, setSingleCaseWorkers] = useState(2);
  const [progFormId, setProgFormId] = useState("");
  const [progFormName, setProgFormName] = useState("");
  const [progFormDesc, setProgFormDesc] = useState("");
  const [newTargetKind, setNewTargetKind] = useState<TargetSpec["kind"]>("web_origin");
  const [newTargetVal, setNewTargetVal] = useState("");
  const [newTargetId, setNewTargetId] = useState("target-1");
  const [newOrgAliases, setNewOrgAliases] = useState("");
  const [newOrgIcp, setNewOrgIcp] = useState("");
  const [newWildcardExcl, setNewWildcardExcl] = useState("");
  const [stagedTargets, setStagedTargets] = useState<TargetSpec[]>([]);
  const [stagedZipFiles, setStagedZipFiles] = useState<Array<{ file: File; id?: string }>>([]);
  const [zipPassword, setZipPassword] = useState("");
  const [zipDragOver, setZipDragOver] = useState(false);
  const [zipCreating, setZipCreating] = useState(false);
  const [zipUploadProgress, setZipUploadProgress] = useState<RepoZipUploadProgress | null>(null);
  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const zipAbortRef = useRef<AbortController | null>(null);
  const [newAutoPromote, setNewAutoPromote] = useState(true);
  const [newAutoStartDiscovery, setNewAutoStartDiscovery] = useState(true);
  const [newDiscoveryAutoScan, setNewDiscoveryAutoScan] = useState(false);
  const [programDiscoveryHint, setProgramDiscoveryHint] = useState<string | null>(null);
  const [newIgnoreRisk, setNewIgnoreRisk] = useState(false);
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
  const [provHeadersText, setProvHeadersText] = useState("");
  const [provTestingId, setProvTestingId] = useState<string | null>(null);
  const [provTestResult, setProvTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  // MCP form state
  const [mcpName, setMcpName] = useState("");
  const [mcpCmd, setMcpCmd] = useState("");
  const [mcpArgs, setMcpArgs] = useState("");

  function selectLang(next: Lang) {
    if (next === lang) return;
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
    const parsed = parseTargetSpecs(newTargetKind, newTargetVal, newTargetId, {
      aliasesRaw: newOrgAliases,
      icpOrAsn: newOrgIcp,
      excludeHostsRaw: newWildcardExcl,
    });
    if (parsed.error || !parsed.targets?.length) {
      setFormMsg(parsed.error || "Invalid target.");
      return;
    }
    const addedCount = parsed.targets.length;
    setStagedTargets((prev) => [...prev, ...parsed.targets!]);
    setNewTargetVal("");
    setNewOrgAliases("");
    setNewOrgIcp("");
    setNewWildcardExcl("");
    setNewTargetId(`target-${stagedTargets.length + addedCount + 1}`);
  }

  function stageZipFiles(incoming: FileList | File[]) {
    setFormMsg(null);
    const list = Array.from(incoming);
    if (list.length === 0) return;
    const validIdRe = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
    const customIdCandidate = newTargetId.trim();
    const useCustomId =
      list.length === 1 && customIdCandidate.length > 0 && !/^target-\d+$/.test(customIdCandidate);
    if (useCustomId && !validIdRe.test(customIdCandidate)) {
      setFormMsg(
        lang === "zh"
          ? "仓库 ID 需为 1–64 位 ASCII 字母、数字、- 或 _，且不能以 - 开头。"
          : "Repo ID must be 1–64 ASCII letters, digits, '-' or '_', not starting with '-'."
      );
      return;
    }
    const existingCount = stagedZipFiles.length;
    if (existingCount + list.length > 16) {
      setFormMsg(
        lang === "zh"
          ? "单次创建最多上传 16 个 .zip 源码包。"
          : "At most 16 .zip archives can be uploaded when creating a Case."
      );
      return;
    }
    let totalBytes = stagedZipFiles.reduce((acc, item) => acc + item.file.size, 0);
    for (const f of list) {
      if (!f.name.toLowerCase().endsWith(".zip")) {
        setFormMsg(
          lang === "zh"
            ? `仅支持 .zip 格式压缩包（当前文件：${f.name}）。`
            : `Only .zip archives are supported (got: ${f.name}).`
        );
        return;
      }
      if (f.size <= 0) {
        setFormMsg(
          lang === "zh"
            ? `文件 ${f.name} 为空，无法上传。`
            : `File ${f.name} is empty.`
        );
        return;
      }
      totalBytes += f.size;
      if (totalBytes > MAX_REPO_ZIP_BYTES) {
        setFormMsg(
          lang === "zh"
            ? `所选 .zip 文件总大小超过 5 GiB 上限（当前 ${formatByteSize(totalBytes)}）。`
            : `Selected .zip files exceed the 5 GiB total limit (got ${formatByteSize(totalBytes)}).`
        );
        return;
      }
    }
    const nextItems = list.map((file, idx) => ({
      file,
      id: useCustomId && idx === 0 ? customIdCandidate : undefined,
    }));
    setStagedZipFiles((prev) => [...prev, ...nextItems]);
    if (useCustomId) {
      setNewTargetId(`target-${stagedTargets.length + existingCount + list.length + 1}`);
    }
  }

  async function handleCreateProgram(e: React.FormEvent) {
    e.preventDefault();
    if (zipCreating) return;
    setFormMsg(null);
    const targets = [...stagedTargets];
    if (newTargetVal.trim()) {
      const parsed = parseTargetSpecs(newTargetKind, newTargetVal, newTargetId, {
        aliasesRaw: newOrgAliases,
        icpOrAsn: newOrgIcp,
        excludeHostsRaw: newWildcardExcl,
      });
      if (parsed.error || !parsed.targets?.length) {
        setFormMsg(parsed.error || "Invalid target.");
        return;
      }
      targets.push(...parsed.targets);
    }
    const activeZips = createWizardMode === "single_case" ? stagedZipFiles : [];
    if (targets.length === 0 && activeZips.length === 0) {
      setFormMsg(
        lang === "zh"
          ? createWizardMode === "single_case"
            ? "请至少添加一个授权目标（或选择要上传的源码 .zip 压缩包）。"
            : "请至少添加一个授权目标（如公司/资产名、泛域名 *.corp.com 或具体 Web 源站）。"
          : createWizardMode === "single_case"
            ? "At least one authorized target or source .zip archive is required."
            : "At least one authorized target is required."
      );
      return;
    }
    if (createWizardMode === "single_case") {
      const targetLabels = targets.map(formatTargetLabel).join(", ");
      const zipLabels = activeZips.map((z) => z.file.name).join(", ");
      const objective =
        singleCaseObj.trim() ||
        (activeZips.length > 0 && targets.length === 0
          ? lang === "zh"
            ? `对上传的源码仓库 ${zipLabels} 开展白盒代码安全审计，覆盖敏感信息/硬编码凭证、认证鉴权缺陷、注入/命令执行/SSRF/反序列化/路径穿越及业务逻辑问题并逐一取证入库`
            : `White-box source code security audit of uploaded archive(s): ${zipLabels}`
          : activeZips.length > 0
            ? lang === "zh"
              ? `对 ${targetLabels}（结合上传源码 ${zipLabels}）开展灰盒独立 Scope 全量安全评估，覆盖敏感信息泄露、认证会话缺陷、注入/XSS/SSRF、越权及业务逻辑问题并逐一取证入库`
              : `Grey-box isolated-scope security assessment of ${targetLabels} with uploaded source ${zipLabels}`
            : lang === "zh"
              ? `对 ${targetLabels} 开展单点独立 Scope 全量安全评估与渗透测试，覆盖敏感信息/配置泄露、认证会话缺陷、CORS/重定向、注入/XSS/SSRF、越权及业务逻辑问题并逐一取证入库`
              : `Single-point isolated-scope full-spectrum security assessment of ${targetLabels}`);
      const basePayload = {
        case_id: singleCaseId.trim() || undefined,
        objective,
        targets,
        sandbox: { mode: "local_workspace" as const },
        max_concurrent_workers: Math.max(1, Math.min(8, singleCaseWorkers || 2)),
        isolate_case_scope: true,
        auto_promote_high_confidence_assets: false,
        ignore_risk_approvals: newIgnoreRisk,
      };
      try {
        let created: { case_id: string };
        if (activeZips.length > 0) {
          const ctrl = new AbortController();
          zipAbortRef.current = ctrl;
          setZipCreating(true);
          setZipUploadProgress({
            loaded: 0,
            total: activeZips.reduce((acc, z) => acc + z.file.size, 0),
            percent: 0,
            phase: "uploading",
          });
          created = await api.createCaseFromRepoZip({
            files: activeZips,
            password: zipPassword || undefined,
            metadata: basePayload,
            onProgress: setZipUploadProgress,
            signal: ctrl.signal,
          });
        } else {
          created = await api.createCase(basePayload);
        }
        setSingleCaseId("");
        setSingleCaseObj("");
        setNewTargetVal("");
        setNewOrgAliases("");
        setNewOrgIcp("");
        setNewWildcardExcl("");
        setStagedTargets([]);
        setStagedZipFiles([]);
        setZipPassword("");
        setZipUploadProgress(null);
        setNewIgnoreRisk(false);
        await loadAll();
        setActiveProgramId(null);
        setActiveCaseTab("exec");
        setActiveCaseId(created.case_id);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          setFormMsg(lang === "zh" ? "已取消上传。" : "Upload cancelled.");
        } else {
          setFormMsg((err as Error).message);
        }
      } finally {
        setZipCreating(false);
        zipAbortRef.current = null;
      }
      return;
    }

    const derivedName = progFormName.trim() || formatTargetLabel(targets[0]);
    const hasOsintSeed = targets.some(
      (item) => item.kind === "organization" || item.kind === "domain_wildcard"
    );
    const shouldAutoDiscover = hasOsintSeed && newAutoStartDiscovery;
    try {
      const created = await api.createProgram({
        id: progFormId.trim() || undefined,
        name: derivedName,
        description: progFormDesc.trim(),
        targets,
        auto_promote_high_confidence_assets: newAutoPromote,
        ignore_risk_approvals: newIgnoreRisk,
        auto_start_discovery: shouldAutoDiscover,
        discovery_auto_scan_verified_live: shouldAutoDiscover && newDiscoveryAutoScan,
      });
      setProgFormId("");
      setProgFormName("");
      setProgFormDesc("");
      setNewTargetVal("");
      setNewOrgAliases("");
      setNewOrgIcp("");
      setNewWildcardExcl("");
      setStagedTargets([]);
      setNewIgnoreRisk(false);
      if (shouldAutoDiscover && created.discovery_launch) {
        if (created.discovery_launch.started) {
          setProgramDiscoveryHint(
            lang === "zh"
              ? "已自动启动 OSINT 资产发现 Agent，正在后台编排多源枚举与归属核验。"
              : "OSINT Asset Discovery Agent started automatically."
          );
        } else if (created.discovery_launch.reason === "no_provider") {
          setProgramDiscoveryHint(
            lang === "zh"
              ? "项目已创建，但尚未配置 LLM Provider，无法自动启动发现；请先到「系统设置 → 模型服务商」配置后点击「启动资产发现」。"
              : "Program created, but no LLM provider is configured yet. Configure a provider in Settings, then click Start discovery."
          );
        } else {
          setProgramDiscoveryHint(
            `${created.discovery_launch.reason || "not_started"}${created.discovery_launch.detail ? ": " + created.discovery_launch.detail : ""}`
          );
        }
      } else {
        setProgramDiscoveryHint(null);
      }
      await loadAll();
      setActiveCaseId(null);
      setActiveProgramTab(shouldAutoDiscover ? "discovery" : "cases");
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

  function parseHeadersInput(raw: string): Record<string, string> {
    const trimmed = raw.trim();
    if (!trimmed) return {};
    if (trimmed.startsWith("{")) {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) {
        if (k.trim() && v !== undefined && v !== null && String(v).trim()) {
          out[k.trim()] = String(v).trim();
        }
      }
      return out;
    }
    const out: Record<string, string> = {};
    for (const line of trimmed.split(/\r?\n/)) {
      const l = line.trim();
      if (!l) continue;
      const idx = l.indexOf(":");
      if (idx <= 0) continue;
      const k = l.slice(0, idx).trim();
      const v = l.slice(idx + 1).trim();
      if (k && v) out[k] = v;
    }
    return out;
  }

  function formatHeadersInput(headers?: Record<string, string>): string {
    if (!headers) return "";
    return Object.entries(headers)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");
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
        headers: p.headers,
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
          msg: `${p.name}: ${t(lang, "connFailed")} (${res.latency_ms}ms) — ${
            res.error || "Unknown error"
          }`,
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
      const headers = parseHeadersInput(provHeadersText);
      const res = await api.testProvider({
        id: editingProvId || undefined,
        name: provName,
        kind: provKind,
        base_url: provUrl,
        api_key: provKey,
        default_model: provModel,
        fast_model: provFast || undefined,
        headers: Object.keys(headers).length > 0 ? headers : undefined,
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
          msg: `${provName}: ${t(lang, "connFailed")} (${res.latency_ms}ms) — ${
            res.error || "Unknown error"
          }`,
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
    setProvHeadersText(formatHeadersInput(p.headers));
  }

  async function handleSaveProvider(e: React.FormEvent) {
    e.preventDefault();
    setFormMsg(null);
    try {
      const slug = provName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "");
      const providerId = editingProvId || slug || `provider-${Date.now().toString(36)}`;
      if (!editingProvId && providers.some((p) => p.id === providerId)) {
        setFormMsg(
          lang === "zh"
            ? `Provider ID "${providerId}" 已存在；请修改名称避免覆盖现有配置，或点击该行的「编辑」。`
            : `Provider ID "${providerId}" already exists; choose a distinct name or click Edit on the existing row.`
        );
        return;
      }
      const headers = parseHeadersInput(provHeadersText);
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
          headers,
        },
        !editingProvId
      );
      setEditingProvId(null);
      setProvKey("");
      setProvWebIntel("");
      setProvHeadersText("");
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
      lang === "zh" ? `确定移除 MCP 服务 "${name}" 吗？` : `Remove MCP server "${name}"?`;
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
      setFormMsg(
        lang === "zh"
          ? "请填写标题、机理与不变量模式。"
          : "Title, mechanism, and invariant are required."
      );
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
  const sharedPrograms = useMemo(
    () => programs.filter((p) => !p.id.startsWith("solo-")),
    [programs]
  );
  const cases = overview?.cases || [];
  const activeMissionSet = new Set(overview?.active_missions || []);
  const totalFindings = cases.reduce((s, c) => s + c.findings_total, 0);
  const totalVerified = cases.reduce((s, c) => s + c.findings_verified, 0);
  const totalPendingApprovals = cases.reduce((s, c) => s + c.pending_approvals_count, 0);
  const totalPendingOperatorActions = cases.reduce(
    (s, c) => s + (c.pending_operator_actions_count ?? 0),
    0
  );
  const totalPrims =
    sharedPrograms.length > 0
      ? sharedPrograms.reduce((s, p) => s + p.primitives_count, 0) +
        cases
          .filter((c) => Boolean(c.program_id && c.program_id.startsWith("solo-")))
          .reduce((s, c) => s + c.primitives_count, 0)
      : cases.reduce((s, c) => s + c.primitives_count, 0);

  const soloCasesFiltered = useMemo(() => {
    const q = caseQuery.trim().toLowerCase();
    return cases.filter((c) => {
      const isSolo = Boolean(c.program_id && c.program_id.startsWith("solo-"));
      if (!isSolo) return false;
      if (!q) return true;
      return (
        c.case_id.toLowerCase().includes(q) ||
        c.objective.toLowerCase().includes(q) ||
        (c.target_labels || []).some((l) => l.toLowerCase().includes(q)) ||
        (c.focus_targets || []).some((f) => f.toLowerCase().includes(q))
      );
    });
  }, [cases, caseQuery]);

  const groupedPrograms = useMemo(() => {
    const q = caseQuery.trim().toLowerCase();
    return sharedPrograms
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
  }, [sharedPrograms, cases, caseQuery]);

  if (!authed) {
    return (
      <div className="login-wrap">
        <div className="login-lang-corner">
          <div className="seg-control" role="group" aria-label="Language">
            <button
              type="button"
              className={`seg-btn ${lang === "zh" ? "active" : ""}`}
              onClick={() => selectLang("zh")}
            >
              中文
            </button>
            <button
              type="button"
              className={`seg-btn ${lang === "en" ? "active" : ""}`}
              onClick={() => selectLang("en")}
            >
              EN
            </button>
          </div>
        </div>
        <form className="login-card" onSubmit={handleLogin}>
          <div className="login-brand-stack">
            <div className="login-brand-mark">
              <HolmesMark size={20} />
            </div>
            <div>
              <div className="brand-title" style={{ fontSize: 15 }}>
                {t(lang, "loginTitle")}
              </div>
              <div className="brand-sub" style={{ marginTop: 2 }}>
                {t(lang, "brandSub")}
              </div>
            </div>
          </div>
          {authError && (
            <div className="alert-strip alert-error alert-strip-inline">
              <span className="row" style={{ gap: 6 }}>
                <IconAlertTriangle size={14} />
                <span>{authError}</span>
              </span>
            </div>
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
            style={{ width: "100%", height: 34, marginTop: 4 }}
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
          <div className="brand-mark">
            <HolmesMark size={16} />
          </div>
          <div>
            <div className="brand-title">Holmes v4</div>
            <div className="brand-sub">{t(lang, "brandSub")}</div>
          </div>
        </div>

        <div className="nav-section">
          <div className="nav-label">{t(lang, "navCommand")}</div>
          <button
            type="button"
            aria-current={!activeCaseId && !activeProgramId && page === "dashboard" ? "page" : undefined}
            className={`nav-btn ${!activeCaseId && !activeProgramId && page === "dashboard" ? "active" : ""}`}
            onClick={() => {
              setActiveCaseId(null);
              setActiveProgramId(null);
              setFocusFindingId(null);
              setFromFindingsPage(false);
              setFormMsg(null);
              setPage("dashboard");
            }}
          >
            <span className="nav-btn-main">
              <IconDashboard size={15} />
              <span className="nav-btn-text">{t(lang, "navDashboard")}</span>
            </span>
            {totalPendingApprovals > 0 && (
              <span className="nav-count amber">{totalPendingApprovals}</span>
            )}
          </button>

          <button
            type="button"
            aria-current={!activeCaseId && !activeProgramId && page === "cases" ? "page" : undefined}
            className={`nav-btn ${!activeCaseId && !activeProgramId && page === "cases" ? "active" : ""}`}
            onClick={() => {
              setActiveCaseId(null);
              setActiveProgramId(null);
              setFocusFindingId(null);
              setFromFindingsPage(false);
              setFormMsg(null);
              setPage("cases");
            }}
          >
            <span className="nav-btn-main">
              <IconLayers size={15} />
              <span className="nav-btn-text">{t(lang, "navCases")}</span>
            </span>
            <span className="nav-count">{cases.length}</span>
          </button>

          <button
            type="button"
            aria-current={!activeCaseId && !activeProgramId && page === "findings" ? "page" : undefined}
            className={`nav-btn ${!activeCaseId && !activeProgramId && page === "findings" ? "active" : ""}`}
            onClick={() => {
              setActiveCaseId(null);
              setActiveProgramId(null);
              setFocusFindingId(null);
              setFromFindingsPage(false);
              setFormMsg(null);
              setPage("findings");
            }}
          >
            <span className="nav-btn-main">
              <IconShieldAlert size={15} />
              <span className="nav-btn-text">{t(lang, "navFindings")}</span>
            </span>
            <span className="nav-count">{totalFindings}</span>
          </button>

          <button
            type="button"
            aria-current={!activeCaseId && !activeProgramId && page === "mind_palace" ? "page" : undefined}
            className={`nav-btn ${!activeCaseId && !activeProgramId && page === "mind_palace" ? "active" : ""}`}
            onClick={() => {
              setActiveCaseId(null);
              setActiveProgramId(null);
              setFocusFindingId(null);
              setFromFindingsPage(false);
              setFormMsg(null);
              setPage("mind_palace");
            }}
          >
            <span className="nav-btn-main">
              <IconBrainCircuit size={15} />
              <span className="nav-btn-text">{t(lang, "navMindPalace")}</span>
            </span>
          </button>

          <button
            type="button"
            aria-current={!activeCaseId && !activeProgramId && page === "settings" ? "page" : undefined}
            className={`nav-btn ${!activeCaseId && !activeProgramId && page === "settings" ? "active" : ""}`}
            onClick={() => {
              setActiveCaseId(null);
              setActiveProgramId(null);
              setFocusFindingId(null);
              setFromFindingsPage(false);
              setFormMsg(null);
              setPage("settings");
            }}
          >
            <span className="nav-btn-main">
              <IconSliders size={15} />
              <span className="nav-btn-text">{t(lang, "navSettings")}</span>
            </span>
          </button>
        </div>

        {(sharedPrograms.length > 0 || cases.some((c) => c.program_id?.startsWith("solo-"))) && (
          <div className="nav-section nav-section-scroll">
            <div className="nav-label">{t(lang, "navActiveCases")}</div>
            {(() => {
              const soloList = cases.filter((c) => c.program_id?.startsWith("solo-"));
              if (soloList.length === 0) return null;
              return (
                <div className="nav-tree-group">
                  <div className="nav-tree-prog" style={{ cursor: "default" }}>
                    <span className="nav-btn-main">
                      <IconActivity size={13} className="muted" />
                      <span className="nav-btn-text">
                        {lang === "zh" ? "单点独立专项" : "Single-Point Cases"}
                      </span>
                    </span>
                    <span className="nav-count">{soloList.length}</span>
                  </div>
                  <div className="nav-tree-children">
                    {soloList.map((c) => {
                      const running = activeMissionSet.has(c.case_id);
                      return (
                        <button
                          key={c.case_id}
                          type="button"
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
                          <span className="nav-btn-main">
                            <span className={`pulse-dot ${running ? "live" : ""}`} />
                            <span className="mono nav-btn-text" title={c.case_id}>
                              {c.case_id}
                            </span>
                          </span>
                          {c.pending_approvals_count + (c.pending_operator_actions_count ?? 0) > 0 ? (
                            <span className="nav-count amber">
                              {c.pending_approvals_count + (c.pending_operator_actions_count ?? 0)}
                            </span>
                          ) : (
                            <span className="nav-count">r{c.revision}</span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })()}
            {sharedPrograms.map((prog) => {
              const mounted = cases.filter((c) => c.program_id === prog.id);
              const isProgActive = !activeCaseId && activeProgramId === prog.id;
              return (
                <div key={prog.id} className="nav-tree-group">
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
                    title={`${prog.name} (${prog.id})`}
                  >
                    <span className="nav-btn-main">
                      <IconLayers size={13} className="muted" />
                      <span className="nav-btn-text">{prog.name}</span>
                    </span>
                    <span className="nav-count">{mounted.length}</span>
                  </button>
                  {mounted.length > 0 && (
                    <div className="nav-tree-children">
                      {mounted.map((c) => {
                        const running = activeMissionSet.has(c.case_id);
                        return (
                          <button
                            key={c.case_id}
                            type="button"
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
                            <span className="nav-btn-main">
                              <span className={`pulse-dot ${running ? "live" : ""}`} />
                              <span className="mono nav-btn-text" title={c.case_id}>
                                {c.case_id}
                              </span>
                            </span>
                            {c.pending_approvals_count + (c.pending_operator_actions_count ?? 0) >
                            0 ? (
                              <span className="nav-count amber">
                                {c.pending_approvals_count +
                                  (c.pending_operator_actions_count ?? 0)}
                              </span>
                            ) : (
                              <span className="nav-count">r{c.revision}</span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        <div className="sidebar-footer">
          <div className="seg-control" role="group" aria-label="Language">
            <button
              type="button"
              className={`seg-btn ${lang === "zh" ? "active" : ""}`}
              onClick={() => selectLang("zh")}
            >
              中文
            </button>
            <button
              type="button"
              className={`seg-btn ${lang === "en" ? "active" : ""}`}
              onClick={() => selectLang("en")}
            >
              EN
            </button>
          </div>
          <button
            type="button"
            className="btn btn-sm"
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
      </aside>

      <main className="main-area">
        {activeCaseId ? (
          <CaseWorkbench
            key={activeCaseId}
            caseId={activeCaseId}
            providers={providers}
            programs={sharedPrograms}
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
              if (currentCase?.program_id && !currentCase.program_id.startsWith("solo-")) {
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
            initialDiscoveryHint={programDiscoveryHint}
            onClearDiscoveryHint={() => setProgramDiscoveryHint(null)}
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
            <header className="topbar">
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
              <div className="topbar-telemetry">
                {overviewLoading && !overview ? (
                  <span className="status-chip">{t(lang, "loadingPlatform")}</span>
                ) : (
                  <>
                    <span className="status-chip">
                      <span
                        className={`pulse-dot ${overview?.docker_available ? "live" : ""}`}
                      />
                      <span>
                        {overview?.docker_available
                          ? t(lang, "dockerReady")
                          : t(lang, "dockerUnavailable")}
                      </span>
                    </span>
                    <span className="status-chip mono">
                      {t(lang, "providersCount")} · {overview?.providers_configured ?? 0}
                    </span>
                    <span className="status-chip mono">
                      {t(lang, "mcpCount")} · {overview?.mcp_servers_connected ?? 0}
                    </span>
                  </>
                )}
                <button
                  type="button"
                  className="btn btn-sm btn-icon"
                  title={t(lang, "refresh")}
                  aria-label={t(lang, "refresh")}
                  onClick={() => void loadAll()}
                >
                  <IconRefresh size={14} />
                </button>
                <div className="seg-control" role="group" aria-label="Language">
                  <button
                    type="button"
                    className={`seg-btn ${lang === "zh" ? "active" : ""}`}
                    onClick={() => selectLang("zh")}
                  >
                    中文
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${lang === "en" ? "active" : ""}`}
                    onClick={() => selectLang("en")}
                  >
                    EN
                  </button>
                </div>
              </div>
            </header>

            <div className="content">
              {formMsg && (
                <div className="alert-strip alert-error alert-strip-inline">
                  <span className="row" style={{ gap: 6 }}>
                    <IconAlertTriangle size={14} />
                    <span>{formMsg}</span>
                  </span>
                  <button
                    type="button"
                    className="btn-ghost-xs"
                    aria-label={t(lang, "close")}
                    onClick={() => setFormMsg(null)}
                  >
                    <IconX size={13} />
                  </button>
                </div>
              )}

              {(overview?.corrupt_cases?.length ?? 0) > 0 && (
                <div className="alert-strip alert-error alert-strip-inline">
                  <span className="row" style={{ gap: 6 }}>
                    <IconAlertTriangle size={14} />
                    <span>
                      {lang === "zh"
                        ? `发现 ${overview!.corrupt_cases!.length} 个账本校验异常案件：`
                        : `${overview!.corrupt_cases!.length} case ledger(s) failed verification: `}
                      <span className="mono">
                        {overview!.corrupt_cases!.map((c) => `${c.case_id} (${c.error})`).join("; ")}
                      </span>
                    </span>
                  </span>
                </div>
              )}

              {/* DASHBOARD: 5-CELL HAIRLINE KPI STRIP + GROUPED ASSET PROGRAM CARDS */}
              {page === "dashboard" && (
                <>
                  {totalPendingApprovals > 0 && (
                    <div className="approval-banner">
                      <div className="row" style={{ gap: 8 }}>
                        <IconAlertTriangle size={15} style={{ color: "var(--sem-amber)" }} />
                        <strong>
                          {lang === "zh"
                            ? `有 ${totalPendingApprovals} 项高风险操作正在等待人工审批`
                            : `${totalPendingApprovals} high-risk action(s) awaiting operator approval`}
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
                              className="btn btn-sm btn-amber mono"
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

                  {totalPendingOperatorActions > 0 && (
                    <div className="approval-banner" style={{ marginBottom: 14 }}>
                      <div className="row" style={{ gap: 8 }}>
                        <IconAlertTriangle size={14} style={{ color: "var(--sem-amber)" }} />
                        <strong>
                          {lang === "zh"
                            ? `有 ${totalPendingOperatorActions} 项前置条件正在等待人工协助`
                            : `${totalPendingOperatorActions} prerequisite(s) awaiting operator assistance`}
                        </strong>
                      </div>
                      <div className="row" style={{ gap: 6 }}>
                        {cases
                          .filter((c) => (c.pending_operator_actions_count ?? 0) > 0)
                          .slice(0, 3)
                          .map((c) => (
                            <button
                              key={`opact-${c.case_id}`}
                              type="button"
                              className="btn btn-sm btn-amber mono"
                              onClick={() => {
                                setActiveCaseTab("operator_actions");
                                setActiveCaseId(c.case_id);
                              }}
                            >
                              {c.case_id} ({c.pending_operator_actions_count})
                            </button>
                          ))}
                      </div>
                    </div>
                  )}

                  <div className="kpi-strip kpi-strip-5">
                    <div className="kpi-cell">
                      <div className="kpi-label">{t(lang, "statPrograms")}</div>
                      <div className="kpi-value">
                        {overviewLoading && !overview ? "…" : sharedPrograms.length}
                      </div>
                    </div>
                    <div className="kpi-cell">
                      <div className="kpi-label">{t(lang, "statCases")}</div>
                      <div className="kpi-value">
                        {overviewLoading && !overview ? "…" : cases.length}
                      </div>
                    </div>
                    <div className="kpi-cell">
                      <div className="kpi-label">
                        {t(lang, "statActiveMissions")}
                        {(overview?.active_missions.length ?? 0) > 0 && (
                          <span className="pulse-dot live" />
                        )}
                      </div>
                      <div
                        className={`kpi-value ${
                          (overview?.active_missions.length ?? 0) > 0 ? "emerald" : ""
                        }`}
                      >
                        {overviewLoading && !overview ? "…" : (overview?.active_missions.length ?? 0)}
                      </div>
                    </div>
                    <div className="kpi-cell">
                      <div className="kpi-label">{t(lang, "statVerifiedFindings")}</div>
                      <div className={`kpi-value ${totalVerified > 0 ? "emerald" : ""}`}>
                        {overviewLoading && !overview
                          ? "…"
                          : `${totalVerified} / ${totalFindings}`}
                      </div>
                    </div>
                    <div className="kpi-cell">
                      <div className="kpi-label">{t(lang, "statPrimitives")}</div>
                      <div className="kpi-value">
                        {overviewLoading && !overview ? "…" : totalPrims}
                      </div>
                    </div>
                  </div>

                  <div className="row-between" style={{ marginBottom: 12 }}>
                    <div className="search-input-wrap" style={{ width: 280 }}>
                      <IconSearch size={13} />
                      <input
                        className="input input-compact"
                        placeholder={t(lang, "filterCasesPlaceholder")}
                        value={caseQuery}
                        onChange={(e) => setCaseQuery(e.target.value)}
                      />
                    </div>
                    <div className="row" style={{ gap: 6 }}>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => {
                          setCreateWizardMode("single_case");
                          setNewTargetKind("web_origin");
                          setPage("cases");
                        }}
                      >
                        <IconPlus size={14} />
                        {lang === "zh" ? "新建单点 Web 测试" : "New Single-Point Test"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setCreateWizardMode("program");
                          setNewTargetKind("organization");
                          setPage("cases");
                        }}
                      >
                        <IconLayers size={14} />
                        {t(lang, "openNewProgram")}
                      </button>
                    </div>
                  </div>

                  {overviewLoading && !overview ? (
                    <div className="panel">
                      <div className="empty">{t(lang, "loadingPlatform")}</div>
                    </div>
                  ) : soloCasesFiltered.length === 0 && groupedPrograms.length === 0 ? (
                    <div className="panel">
                      <div className="empty">{t(lang, "noCasesYet")}</div>
                    </div>
                  ) : (
                    <>
                      {soloCasesFiltered.length > 0 && (
                        <div className="prog-card">
                          <div className="prog-card-head">
                            <div className="prog-card-title-group">
                              <div className="prog-card-title" style={{ cursor: "default" }}>
                                <IconActivity size={15} className="text-secondary" />
                                <span>
                                  {lang === "zh"
                                    ? "单点 Web 专项测试（独立 Scope）"
                                    : "Single-Point Web Assessments (Isolated Scope)"}
                                </span>
                                <span className="badge b-cyan mono">
                                  {lang === "zh" ? "零跨案资产/凭证串入" : "Strict Scope Isolation"}
                                </span>
                                <span className="badge mono">{soloCasesFiltered.length} Cases</span>
                              </div>
                              <div className="prog-card-scope">
                                {lang === "zh"
                                  ? "每个单点案件拥有独立 Scope、独立凭证库与独立认知边界，互不混入其他案件资产"
                                  : "Each single-point Case runs with isolated Scope, Vault, and cognitive memory"}
                              </div>
                            </div>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              onClick={() => {
                                setCreateWizardMode("single_case");
                                setNewTargetKind("web_origin");
                                setPage("cases");
                              }}
                            >
                              <IconPlus size={13} />
                              {lang === "zh" ? "新建单点测试" : "New Single-Point Case"}
                            </button>
                          </div>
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
                                {soloCasesFiltered.map((c) => {
                                  const running = activeMissionSet.has(c.case_id);
                                  const targetText =
                                    (c.target_labels && c.target_labels.length > 0
                                      ? c.target_labels
                                      : c.target_keys
                                    ).join(", ");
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
                                        <span className="row mono" style={{ gap: 6, flexWrap: "nowrap" }}>
                                          <span className={`pulse-dot ${running ? "live" : ""}`} />
                                          <strong>{c.case_id}</strong>
                                          <span className="badge b-cyan" style={{ fontSize: 10.5 }}>
                                            {lang === "zh" ? "单点独立 Scope" : "Isolated Scope"}
                                          </span>
                                        </span>
                                      </td>
                                      <td className="mono td-cmd text-secondary" style={{ maxWidth: 220 }}>
                                        {targetText}
                                      </td>
                                      <td className="td-cmd">{c.objective}</td>
                                      <td className="mono td-nowrap text-secondary">
                                        {c.primitives_count}P / {c.open_gaps_count}G
                                      </td>
                                      <td className="td-nowrap">
                                        <span
                                          className={`badge ${
                                            c.findings_verified > 0 ? "b-green" : "b-muted"
                                          }`}
                                        >
                                          {c.findings_verified}/{c.findings_total}
                                        </span>
                                      </td>
                                      <td className="td-nowrap">
                                        <button
                                          type="button"
                                          className="btn btn-sm btn-danger"
                                          title={t(lang, "delete")}
                                          onClick={(e) => void handleDeleteCase(e, c.case_id)}
                                        >
                                          <IconTrash size={13} />
                                          {t(lang, "delete")}
                                        </button>
                                      </td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}
                      {groupedPrograms.map(({ prog, cases: mounted }) => (
                      <div key={prog.id} className="prog-card">
                        <div className="prog-card-head">
                          <div className="prog-card-title-group">
                            <div
                              className="prog-card-title"
                              onClick={() => {
                                setActiveProgramTab("cases");
                                setActiveProgramId(prog.id);
                              }}
                            >
                              <IconLayers size={15} className="text-secondary" />
                              <span>{prog.name}</span>
                              <span className="badge mono">{prog.id}</span>
                              <span className="badge mono">{mounted.length} Cases</span>
                              <span className="badge mono">
                                {prog.product_models_count}M · {prog.primitives_count}P ·{" "}
                                {prog.dead_ends_count}D
                              </span>
                            </div>
                            <div className="prog-card-scope">
                              Scope: {prog.target_labels.join(" · ")}
                            </div>
                          </div>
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
                              <IconPlus size={13} />
                              {t(lang, "spawnCaseBtn")}
                            </button>
                          </div>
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
                                        <span className="row mono" style={{ gap: 6, flexWrap: "nowrap" }}>
                                          <span className={`pulse-dot ${running ? "live" : ""}`} />
                                          <strong>{c.case_id}</strong>
                                          {c.isolate_case_scope && (
                                            <span className="badge b-cyan" style={{ fontSize: 10.5 }}>
                                              {lang === "zh" ? "单点独立 Scope" : "Isolated Scope"}
                                            </span>
                                          )}
                                        </span>
                                      </td>
                                      <td className="mono td-cmd text-secondary" style={{ maxWidth: 210 }}>
                                        {focusSummary}
                                      </td>
                                      <td className="td-cmd">{c.objective}</td>
                                      <td className="mono td-nowrap text-secondary">
                                        {c.primitives_count}P / {c.open_gaps_count}G
                                      </td>
                                      <td className="td-nowrap">
                                        <span
                                          className={`badge ${
                                            c.findings_verified > 0 ? "b-green" : "b-muted"
                                          }`}
                                        >
                                          {c.findings_verified}/{c.findings_total}
                                        </span>
                                      </td>
                                      <td className="td-nowrap">
                                        <button
                                          type="button"
                                          className="btn btn-sm btn-danger"
                                          title={t(lang, "delete")}
                                          onClick={(e) => void handleDeleteCase(e, c.case_id)}
                                        >
                                          <IconTrash size={13} />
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
                    ))}
                    </>
                  )}
                </>
              )}

              {/* ASSETS & PROGRAMS HUB */}
              {page === "cases" && (
                <>
                  <div className="panel">
                    <h3 className="row-between" style={{ flexWrap: "wrap", gap: 8 }}>
                      <span>
                        {createWizardMode === "single_case"
                          ? lang === "zh"
                            ? "新建单点 Web 专项测试（独立 Scope）"
                            : "New Single-Point Web Assessment (Isolated Scope)"
                          : t(lang, "createProgramTitle")}
                      </span>
                      <div className="seg-control" role="group">
                        <button
                          type="button"
                          className={`seg-btn ${createWizardMode === "single_case" ? "active" : ""}`}
                          onClick={() => {
                            setCreateWizardMode("single_case");
                            if (
                              newTargetKind === "organization" ||
                              newTargetKind === "domain_wildcard"
                            ) {
                              setNewTargetKind("web_origin");
                            }
                          }}
                        >
                          {lang === "zh"
                            ? "单点 Web 专项测试（独立 Scope）"
                            : "Single-Point Web Test (Isolated)"}
                        </button>
                        <button
                          type="button"
                          className={`seg-btn ${createWizardMode === "program" ? "active" : ""}`}
                          onClick={() => {
                            setCreateWizardMode("program");
                          }}
                        >
                          {lang === "zh"
                            ? "资产项目 / SRC 多目标模式"
                            : "Asset Program / Multi-Target SRC"}
                        </button>
                      </div>
                    </h3>
                    <form onSubmit={handleCreateProgram}>
                      {createWizardMode === "single_case" ? (
                        <div
                          style={{
                            display: "grid",
                            gridTemplateColumns: "210px 1fr 140px",
                            gap: 10,
                            marginBottom: 8,
                          }}
                        >
                          <div className="form-field">
                            <label>{lang === "zh" ? "案件 ID（可选）" : "Case ID (optional)"}</label>
                            <input
                              className="input mono"
                              value={singleCaseId}
                              onChange={(e) => setSingleCaseId(e.target.value)}
                              placeholder="web-app-audit-1"
                            />
                          </div>
                          <div className="form-field">
                            <label>{lang === "zh" ? "测试目标说明（可选）" : "Assessment Objective (optional)"}</label>
                            <input
                              className="input"
                              value={singleCaseObj}
                              onChange={(e) => setSingleCaseObj(e.target.value)}
                              placeholder={
                                lang === "zh"
                                  ? "留空自动生成单点独立 Scope 全量安全测试目标（绝不混入其他案件资产与凭证）…"
                                  : "Leave blank to auto-generate isolated single-point assessment objective…"
                              }
                            />
                          </div>
                          <div className="form-field">
                            <label>{lang === "zh" ? "并发 Worker" : "Workers"}</label>
                            <input
                              className="input mono"
                              type="number"
                              min={1}
                              max={8}
                              value={singleCaseWorkers}
                              onChange={(e) => setSingleCaseWorkers(Number(e.target.value) || 2)}
                            />
                          </div>
                        </div>
                      ) : (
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
                            placeholder={
                              lang === "zh" ? "如：理想汽车 SRC / XX集团" : "e.g. Li Auto SRC"
                            }
                          />
                        </div>
                        <div className="form-field">
                          <label>{t(lang, "programDescLabel")}</label>
                          <input
                            className="input"
                            value={progFormDesc}
                            onChange={(e) => setProgFormDesc(e.target.value)}
                            placeholder={
                              lang === "zh" ? "测试范围、禁测注意事项…" : "Scope rules & notes…"
                            }
                          />
                        </div>
                      </div>
                      )}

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
                        <div
                          className="form-field"
                          style={{ flex: "1 1 240px", minWidth: 200, marginBottom: 0 }}
                        >
                          <label>{t(lang, "targetValue")}</label>
                          <input
                            className="input mono"
                            value={newTargetVal}
                            onChange={(e) => setNewTargetVal(e.target.value)}
                            onPaste={(e) =>
                              normalizeTargetInputPaste(e, newTargetVal, setNewTargetVal)
                            }
                            placeholder={
                              newTargetKind === "organization"
                                ? lang === "zh"
                                  ? "如：理想汽车 / 某某科技有限公司"
                                  : "e.g. Li Auto / Acme Corp"
                                : newTargetKind === "domain_wildcard"
                                  ? "*.lixiangoa.com"
                                  : newTargetKind === "cidr"
                                    ? "192.168.1.10, 192.168.1.10-192.168.1.20, 10.0.0.0/24"
                                    : newTargetKind === "host_port"
                                      ? "10.0.0.5:8080"
                                      : newTargetKind === "repo_path"
                                        ? "/path/to/repo"
                                        : newTargetKind === "binary_file"
                                          ? "/path/to/binary"
                                          : "https://user-center-api.lixiangoa.com"
                            }
                          />
                        </div>
                        <div className="form-field" style={{ flex: "0 0 auto", marginBottom: 0 }}>
                          <button
                            type="button"
                            className="btn td-nowrap"
                            onClick={handleAddStagedTarget}
                          >
                            <IconPlus size={14} />
                            {t(lang, "addTargetToList")}
                          </button>
                        </div>
                      </div>

                      {newTargetKind === "organization" && (
                        <>
                          <div className="grid-auto" style={{ marginBottom: 10 }}>
                            <div className="form-field" style={{ marginBottom: 0 }}>
                              <label>{t(lang, "orgAliasesLabel")}</label>
                              <input
                                className="input"
                                value={newOrgAliases}
                                onChange={(e) => setNewOrgAliases(e.target.value)}
                                placeholder="Acme Corp, acme.example"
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
                          {createWizardMode === "program" &&
                            /[\u4e00-\u9fff]/.test(newTargetVal) &&
                            !newOrgAliases.trim() &&
                            !newOrgIcp.trim() &&
                            (overview?.mcp_servers_connected ?? 0) === 0 && (
                              <div className="muted" style={{ fontSize: 11.5, marginBottom: 10 }}>
                                {lang === "zh"
                                  ? "提示：当前仅输入中文简称且未连接外部测绘/ICP MCP，海外公开源较难仅凭中文反查根域。建议顺手补充英文/域名别名（如 Acme Corp, acme.example）或在「系统设置 → 资产发现引擎」配置 FOFA / Hunter / ScopeSentry 以显著提高召回率。"
                                  : "Tip: Chinese-only org names have lower recall on global public RDAP/CT without English/domain aliases or an external OSINT MCP (FOFA/Hunter/ICP). Adding aliases or connecting a read-only MCP in Settings improves recall."}
                              </div>
                            )}
                        </>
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

                      {(newTargetKind === "repo_path" || stagedZipFiles.length > 0) &&
                        createWizardMode === "single_case" && (
                        <div
                          className={`zip-dropzone${zipDragOver ? " is-dragover" : ""}${zipCreating ? " is-disabled" : ""}`}
                          onDragOver={(e) => {
                            e.preventDefault();
                            if (!zipCreating) setZipDragOver(true);
                          }}
                          onDragLeave={() => setZipDragOver(false)}
                          onDrop={(e) => {
                            e.preventDefault();
                            setZipDragOver(false);
                            if (!zipCreating && e.dataTransfer.files?.length) {
                              stageZipFiles(e.dataTransfer.files);
                            }
                          }}
                        >
                          <input
                            ref={zipInputRef}
                            type="file"
                            accept=".zip,application/zip"
                            multiple
                            style={{ display: "none" }}
                            disabled={zipCreating}
                            onChange={(e) => {
                              if (e.target.files?.length) {
                                stageZipFiles(e.target.files);
                              }
                              e.target.value = "";
                            }}
                          />
                          <div className="zip-dropzone-row">
                            <span style={{ fontSize: 12 }}>
                              {lang === "zh"
                                ? "或直接上传源码 .zip 压缩包（支持拖拽，单次合计 ≤ 5 GiB，自动安全解压并注册为 repo_path）"
                                : "Or upload source .zip archive(s) (drag & drop, ≤ 5 GiB total; safely extracted & registered as repo_path)"}
                            </span>
                            <button
                              type="button"
                              className="btn btn-sm td-nowrap"
                              disabled={zipCreating}
                              onClick={() => zipInputRef.current?.click()}
                            >
                              <IconUpload size={13} />
                              {lang === "zh" ? "选择 .zip 文件" : "Choose .zip"}
                            </button>
                          </div>
                          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                            <input
                              className="input input-compact mono"
                              type="password"
                              autoComplete="new-password"
                              style={{ flex: "0 1 300px" }}
                              value={zipPassword}
                              disabled={zipCreating}
                              onChange={(e) => setZipPassword(e.target.value)}
                              placeholder={
                                lang === "zh"
                                  ? "解压密码（加密 ZIP 必填，留空表示无密码）"
                                  : "ZIP password (optional; shared across batch)"
                              }
                            />
                            <span className="muted" style={{ fontSize: 11 }}>
                              {lang === "zh"
                                ? "支持 ZipCrypto / AES-256，默认剥离顶层单目录，跳过符号链接与 __MACOSX。"
                                : "Supports ZipCrypto & AES-256; unwraps single top-level folder and skips symlinks / __MACOSX."}
                            </span>
                          </div>
                        </div>
                      )}

                      {newTargetKind === "repo_path" && createWizardMode === "program" && (
                        <div className="muted" style={{ fontSize: 11, marginBottom: 10 }}>
                          {lang === "zh"
                            ? "提示：源码 .zip 可在「单点测试」模式、进入项目后的「在此资产下新建专项 Case」或 Case 的「源码 / 审批」页中上传。"
                            : "Tip: upload .zip archives in Single-Point mode, inside a Program's 'New Case' form, or in a Case's Files/Policy tab."}
                        </div>
                      )}

                      <div className="staged-box">
                        <div className="stat-label" style={{ marginBottom: 6 }}>
                          {t(lang, "stagedTargets")} (
                          {stagedTargets.length +
                            (createWizardMode === "single_case" ? stagedZipFiles.length : 0)}
                          )
                        </div>
                        {stagedTargets.length === 0 &&
                        (createWizardMode !== "single_case" || stagedZipFiles.length === 0) ? (
                          <div className="muted" style={{ fontSize: 12 }}>
                            {t(lang, "noTargetsStaged")}
                          </div>
                        ) : (
                          <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                            {stagedTargets.map((st, idx) => (
                              <span key={`t-${idx}`} className="target-pill mono">
                                <span className="badge">{st.kind}</span>
                                <span>{formatTargetLabel(st)}</span>
                                <button
                                  type="button"
                                  className="btn-ghost-xs"
                                  disabled={zipCreating}
                                  aria-label={t(lang, "remove")}
                                  onClick={() =>
                                    setStagedTargets((prev) => prev.filter((_, i) => i !== idx))
                                  }
                                >
                                  <IconX size={12} />
                                </button>
                              </span>
                            ))}
                            {createWizardMode === "single_case" &&
                              stagedZipFiles.map((zf, idx) => (
                                <span key={`z-${idx}`} className="target-pill mono">
                                  <span className="badge b-cyan">zip</span>
                                  <span>
                                    {zf.id ? `${zf.id} ← ` : ""}
                                    {zf.file.name} ({formatByteSize(zf.file.size)})
                                  </span>
                                  <button
                                    type="button"
                                    className="btn-ghost-xs"
                                    disabled={zipCreating}
                                    aria-label={t(lang, "remove")}
                                    onClick={() =>
                                      setStagedZipFiles((prev) => prev.filter((_, i) => i !== idx))
                                    }
                                  >
                                    <IconX size={12} />
                                  </button>
                                </span>
                              ))}
                          </div>
                        )}
                      </div>

                      <div className="row" style={{ marginTop: 12, marginBottom: 12, gap: 18, flexWrap: "wrap" }}>
                        {createWizardMode === "program" ? (
                          <>
                            <Switch
                              checked={newAutoPromote}
                              onChange={setNewAutoPromote}
                              label={t(lang, "autoPromoteAssetsLabel")}
                            />
                            {(newTargetKind === "organization" ||
                              newTargetKind === "domain_wildcard" ||
                              stagedTargets.some(
                                (item) =>
                                  item.kind === "organization" || item.kind === "domain_wildcard"
                              )) && (
                              <>
                                <Switch
                                  checked={newAutoStartDiscovery}
                                  onChange={setNewAutoStartDiscovery}
                                  label={
                                    lang === "zh"
                                      ? "创建后自动启动 OSINT 资产发现"
                                      : "Auto-start OSINT asset discovery"
                                  }
                                />
                                {newAutoStartDiscovery && (
                                  <Switch
                                    checked={newDiscoveryAutoScan}
                                    onChange={setNewDiscoveryAutoScan}
                                    label={
                                      lang === "zh"
                                        ? "核验存活后自动拉起扫描 Case（首批 ≤10 个）"
                                        : "Auto-launch scan Case for verified live assets (<=10)"
                                    }
                                  />
                                )}
                              </>
                            )}
                          </>
                        ) : (
                          <span className="badge b-cyan mono">
                            {lang === "zh"
                              ? "已启用单点独立 Scope（不合并其他 Case 目标 / 凭证 / 图谱，关闭 OSINT 自动扩域）"
                              : "Isolated Single-Point Scope enabled (no cross-Case Scope/Vault bleed)"}
                          </span>
                        )}
                        <Switch
                          checked={newIgnoreRisk}
                          onChange={setNewIgnoreRisk}
                          label={t(lang, "ignoreRiskLabel")}
                          title={t(lang, "ignoreRiskHint")}
                        />
                      </div>

                      {zipCreating && zipUploadProgress && (
                        <div className="zip-upload-status">
                          <div className="zip-dropzone-row">
                            <span className="mono" style={{ fontSize: 12 }}>
                              {zipUploadProgress.phase === "extracting"
                                ? lang === "zh"
                                  ? "上传完成，正在服务端安全解压并注册目标…"
                                  : "Upload complete — safely extracting & registering target…"
                                : lang === "zh"
                                  ? `正在上传 .zip：${zipUploadProgress.percent ?? 0}%（${formatByteSize(zipUploadProgress.loaded)} / ${formatByteSize(zipUploadProgress.total)}）`
                                  : `Uploading .zip: ${zipUploadProgress.percent ?? 0}% (${formatByteSize(zipUploadProgress.loaded)} / ${formatByteSize(zipUploadProgress.total)})`}
                            </span>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => zipAbortRef.current?.abort()}
                            >
                              {lang === "zh" ? "取消上传" : "Cancel"}
                            </button>
                          </div>
                          <div className="curator-progress-track">
                            <div
                              className="curator-progress-fill"
                              style={{ width: `${zipUploadProgress.percent ?? 100}%` }}
                            />
                          </div>
                        </div>
                      )}

                      <button className="btn btn-primary" type="submit" disabled={zipCreating}>
                        {zipCreating
                          ? lang === "zh"
                            ? "上传并创建中…"
                            : "Uploading & Creating…"
                          : createWizardMode === "single_case"
                            ? lang === "zh"
                              ? "创建并进入单点作战台"
                              : "Create & Enter Single-Point Workbench"
                            : t(lang, "createAndOpenProgram")}
                        <IconChevronRight size={14} />
                      </button>
                    </form>
                  </div>

                  {sharedPrograms.length > 0 && (
                    <div className="panel">
                      <h3>
                        <span>
                          {t(lang, "navCases")} ({sharedPrograms.length})
                        </span>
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
                            {sharedPrograms.map((p) => (
                              <tr
                                key={p.id}
                                style={{ cursor: "pointer" }}
                                onClick={() => {
                                  setActiveProgramTab("cases");
                                  setActiveProgramId(p.id);
                                }}
                              >
                                <td className="td-nowrap">
                                  <span className="row" style={{ gap: 6, flexWrap: "nowrap" }}>
                                    <IconLayers size={14} className="text-secondary" />
                                    <strong>{p.name}</strong>
                                    <span className="mono cell-sub">({p.id})</span>
                                  </span>
                                </td>
                                <td className="mono td-cmd text-secondary">
                                  {p.target_labels.join(", ")}
                                </td>
                                <td className="mono td-nowrap">{p.cases_count}</td>
                                <td className="mono td-nowrap text-secondary">
                                  {p.product_models_count}M · {p.primitives_count}P ·{" "}
                                  {p.dead_ends_count}D
                                </td>
                                <td className="td-nowrap">
                                  <span
                                    className={`badge ${
                                      p.findings_verified > 0 ? "b-green" : "b-muted"
                                    }`}
                                  >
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
                                    <IconPlus size={13} />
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

              {/* CROSS-CASE FINDINGS LIBRARY */}
              {page === "findings" && (
                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "titleFindings")} ({filteredFindings.length} / {allFindings.length})
                    </span>
                    <div className="row" style={{ gap: 6 }}>
                      <div className="search-input-wrap" style={{ width: 220 }}>
                        <IconSearch size={13} />
                        <input
                          className="input input-compact"
                          placeholder={`${t(lang, "search")}…`}
                          value={findingQuery}
                          onChange={(e) => setFindingQuery(e.target.value)}
                        />
                      </div>
                      {["all", "critical", "high", "medium", "low", "info"].map((sev) => (
                        <button
                          key={sev}
                          type="button"
                          className={`filter-chip ${findingSev === sev ? "active" : ""}`}
                          onClick={() => setFindingSev(sev)}
                        >
                          {sev !== "all" && <span className={`sev-dot ${severityDotClass(sev)}`} />}
                          {sev === "all" ? t(lang, "all") : sev}
                        </button>
                      ))}
                    </div>
                  </h3>
                  {filteredFindings.length === 0 ? (
                    <div className="empty">{t(lang, "noFindingsYet")}</div>
                  ) : (
                    <div className="table-wrap">
                      <table className="compact-table">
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
                              <td className="mono td-nowrap">
                                <strong>{case_id}</strong>
                              </td>
                              <td className="td-nowrap">
                                <span
                                  className={`badge ${
                                    finding.status === "signed" || finding.status === "verified"
                                      ? "b-green"
                                      : finding.status === "rejected"
                                        ? "b-red"
                                        : "b-amber"
                                  }`}
                                >
                                  {finding.status}
                                </span>
                              </td>
                              <td className="td-nowrap">
                                <span className="sev-indicator">
                                  <span
                                    className={`sev-dot ${severityDotClass(
                                      finding.severity_candidate
                                    )}`}
                                  />
                                  {finding.severity_candidate}
                                </span>
                              </td>
                              <td className="td-nowrap">
                                <span className="badge">{finding.class}</span>
                              </td>
                              <td>{finding.title}</td>
                              <td className="mono td-cmd text-secondary">{finding.target}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* MIND PALACE */}
              {page === "mind_palace" && (
                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "palaceTitle")} ({mpHits.length})
                    </span>
                    <div className="row" style={{ gap: 6 }}>
                      <div className="search-input-wrap" style={{ width: 220 }}>
                        <IconSearch size={13} />
                        <input
                          className="input input-compact"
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
                      </div>
                      <button
                        type="button"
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
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => setShowMpForm((v) => !v)}
                      >
                        {showMpForm ? (
                          t(lang, "cancel")
                        ) : (
                          <>
                            <IconPlus size={13} />
                            {t(lang, "palaceNewCard")}
                          </>
                        )}
                      </button>
                    </div>
                  </h3>

                  {showMpForm && (
                    <form onSubmit={handlePublishMindPalace} className="panel panel-elevated">
                      <div className="grid-auto">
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
                      <div className="grid-auto">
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
                        <IconCheck size={13} />
                        {t(lang, "save")}
                      </button>
                    </form>
                  )}

                  {mpHits.length === 0 ? (
                    <div className="empty">{t(lang, "palaceEmpty")}</div>
                  ) : (
                    <div className="table-wrap">
                      <table className="compact-table">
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
                              <td className="mono">
                                <strong>{h.title}</strong>
                              </td>
                              <td className="td-nowrap">
                                <span className="badge">{h.class}</span>
                              </td>
                              <td>{h.mechanism}</td>
                              <td className="text-secondary">{h.invariant_pattern}</td>
                              <td>
                                {h.tags.map((tg) => (
                                  <span
                                    key={tg}
                                    className="badge"
                                    style={{ marginRight: 4, marginBottom: 2 }}
                                  >
                                    {tg}
                                  </span>
                                ))}
                              </td>
                              <td className="td-nowrap">
                                <button
                                  type="button"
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
                      <span>
                        {t(lang, "providersTitle")} ({providers.length})
                      </span>
                    </h3>
                    {provTestResult && (
                      <div
                        className={`alert-strip alert-strip-inline ${
                          provTestResult.ok ? "alert-ok" : "alert-error"
                        }`}
                      >
                        <span className="row" style={{ gap: 6 }}>
                          {provTestResult.ok ? (
                            <IconCheck size={14} />
                          ) : (
                            <IconAlertTriangle size={14} />
                          )}
                          <span>{provTestResult.msg}</span>
                        </span>
                        <button
                          type="button"
                          className="btn-ghost-xs"
                          aria-label={t(lang, "close")}
                          onClick={() => setProvTestResult(null)}
                        >
                          <IconX size={13} />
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
                                      <span className="badge">{p.kind}</span>
                                      {p.web_intel && (
                                        <span className="badge b-green mono">{p.web_intel}</span>
                                      )}
                                    </span>
                                    <span
                                      className="mono cell-sub"
                                      title={p.base_url}
                                      style={{ maxWidth: 280 }}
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
                                  <span className="badge mono">{p.api_key || "—"}</span>
                                </td>
                                <td className="td-nowrap">
                                  <div className="row" style={{ gap: 6, flexWrap: "nowrap" }}>
                                    <button
                                      className="btn btn-sm"
                                      type="button"
                                      disabled={provTestingId === p.id}
                                      onClick={() => void handleTestProviderRow(p)}
                                    >
                                      <IconActivity size={13} />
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
                                      <IconTrash size={13} />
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
                      <span className="text-secondary" style={{ fontSize: 12 }}>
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
                            setProvHeadersText("");
                          }}
                        >
                          {pre.label}
                        </button>
                      ))}
                    </div>

                    <form onSubmit={handleSaveProvider}>
                      <div className="grid-auto">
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
                            <option value="open_code">OpenCode (Zen / Multi-Route)</option>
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
                        <div className="form-field">
                          <label>{t(lang, "provHeadersLabel")}</label>
                          <textarea
                            className="input mono"
                            rows={2}
                            placeholder="x-opencode-session: ses_optional_override"
                            value={provHeadersText}
                            onChange={(e) => setProvHeadersText(e.target.value)}
                          />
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
                          <IconActivity size={13} />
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

                  <ProxyConfigEditor
                    mode="global"
                    lang={lang}
                    onError={(msg) => setFormMsg(msg)}
                  />

                  <LocalToolchainPanel
                    lang={lang}
                    onError={(msg) => setFormMsg(msg)}
                  />

                  <div className="panel">
                    <h3>
                      <span>
                        {t(lang, "mcpTitle")} ({mcpServers.length} {t(lang, "mcpServersUnit")} ·{" "}
                        {mcpTools.length} {t(lang, "mcpToolsUnit")})
                      </span>
                    </h3>
                    {mcpServers.length > 0 && (
                      <div className="table-wrap" style={{ marginBottom: 12 }}>
                        <table className="compact-table">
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
                                <td className="mono td-nowrap">
                                  <strong>{s.name}</strong>
                                </td>
                                <td className="mono td-nowrap">{s.command}</td>
                                <td className="mono td-cmd text-secondary">{s.args.join(" ")}</td>
                                <td className="td-nowrap">
                                  <button
                                    className="btn btn-sm btn-danger"
                                    type="button"
                                    onClick={() => void handleDeleteMcp(s.name)}
                                  >
                                    <IconTrash size={13} />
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
                            className="badge mono"
                            style={{ marginRight: 6, marginBottom: 4 }}
                          >
                            {tool.server}:{tool.name}
                          </span>
                        ))}
                      </div>
                    )}
                    <form onSubmit={handleAddMcp}>
                      <div className="grid-auto">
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
                        <IconPlus size={14} />
                        {t(lang, "connectMcp")}
                      </button>
                    </form>
                  </div>

                  <EvolutionPanel
                    lang={lang}
                    onError={(msg) => setFormMsg(msg)}
                  />
                </>
              )}
            </div>
          </>
        )}
      </main>
    </div>
  );
}
