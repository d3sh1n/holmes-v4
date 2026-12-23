import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import type { Lang } from "../i18n";
import { formatTargetLabel } from "../targetUtils";
import type {
  AssetLifecycleState,
  AssetRecord,
  DiscoveryAiMode,
  DiscoveryCrossDomainLead,
  DiscoveryDiffResponse,
  DiscoveryRunProfile,
  DiscoverySchedule,
  LocalToolchainStatus,
  OverlapPolicy,
  ProgramDiscoverySnapshot,
  ProviderConfig,
  ReviewFlag,
  SandboxMode,
  TargetSpec,
  WordlistTier,
} from "../types";
import { Switch } from "./Icons";

const PAGE_SIZE = 100;
const MAX_BATCH_IDS = 200;

type ActiveTab = "assets" | "triage" | "ops";
type ActiveDrawer = "none" | "triage" | "pipeline" | "manual" | "external";

// ---------------------------------------------------------------------------
// Crisp Inline SVG Icons (consistent 14px/15px stroke — zero emoji icons)
// ---------------------------------------------------------------------------
function Icon({
  size = 14,
  children,
}: {
  size?: number;
  children: React.ReactNode;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{ flexShrink: 0 }}
    >
      {children}
    </svg>
  );
}

const IconRadar = () => (
  <Icon size={15}>
    <circle cx="12" cy="12" r="9" />
    <circle cx="12" cy="12" r="5" />
    <path d="M12 12l5.5-5.5" />
    <circle cx="12" cy="12" r="1.2" fill="currentColor" stroke="none" />
  </Icon>
);

const IconSparkles = () => (
  <Icon size={14}>
    <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z" />
    <path d="M19 3v3M20.5 4.5h-3" />
  </Icon>
);

const IconPlay = () => (
  <Icon size={13}>
    <polygon points="6 4 20 12 6 20 6 4" fill="currentColor" stroke="none" />
  </Icon>
);

const IconSliders = () => (
  <Icon size={14}>
    <line x1="4" y1="6" x2="20" y2="6" />
    <line x1="4" y1="12" x2="20" y2="12" />
    <line x1="4" y1="18" x2="20" y2="18" />
    <circle cx="9" cy="6" r="2" fill="var(--bg-surface)" />
    <circle cx="15" cy="12" r="2" fill="var(--bg-surface)" />
    <circle cx="10" cy="18" r="2" fill="var(--bg-surface)" />
  </Icon>
);

const IconPlus = () => (
  <Icon size={14}>
    <line x1="12" y1="5" x2="12" y2="19" />
    <line x1="5" y1="12" x2="19" y2="12" />
  </Icon>
);

const IconCloud = () => (
  <Icon size={14}>
    <path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z" />
  </Icon>
);

const IconSync = () => (
  <Icon size={14}>
    <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
    <path d="M3 3v5h5" />
    <path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16" />
    <path d="M16 16h5v5" />
  </Icon>
);

const IconSearch = () => (
  <Icon size={13}>
    <circle cx="11" cy="11" r="7" />
    <line x1="20" y1="20" x2="16.65" y2="16.65" />
  </Icon>
);

const IconDownload = () => (
  <Icon size={13}>
    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
    <polyline points="7 10 12 15 17 10" />
    <line x1="12" y1="15" x2="12" y2="3" />
  </Icon>
);

const IconTarget = () => (
  <Icon size={14}>
    <circle cx="12" cy="12" r="9" />
    <circle cx="12" cy="12" r="4" />
    <line x1="12" y1="2" x2="12" y2="5" />
    <line x1="12" y1="19" x2="12" y2="22" />
  </Icon>
);

const IconLayers = () => (
  <Icon size={14}>
    <polygon points="12 2 2 7 12 12 22 7 12 2" />
    <polyline points="2 12 12 17 22 12" />
    <polyline points="2 17 12 22 22 17" />
  </Icon>
);

const IconClock = () => (
  <Icon size={14}>
    <circle cx="12" cy="12" r="9" />
    <polyline points="12 7 12 12 15 15" />
  </Icon>
);

const IconExternal = () => (
  <Icon size={12}>
    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
    <polyline points="15 3 21 3 21 9" />
    <line x1="10" y1="14" x2="21" y2="3" />
  </Icon>
);

const IconChevron = ({ open }: { open: boolean }) => (
  <Icon size={13}>
    {open ? <polyline points="6 9 12 15 18 9" /> : <polyline points="9 6 15 12 9 18" />}
  </Icon>
);

const IconX = () => (
  <Icon size={13}>
    <line x1="18" y1="6" x2="6" y2="18" />
    <line x1="6" y1="6" x2="18" y2="18" />
  </Icon>
);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function chunkIds(ids: string[], size = MAX_BATCH_IDS): string[][] {
  const out: string[][] = [];
  for (let i = 0; i < ids.length; i += size) {
    out.push(ids.slice(i, i + size));
  }
  return out;
}

function lifecycleBadgeClass(lc: AssetLifecycleState): string {
  switch (lc) {
    case "approved":
      return "badge b-cyan";
    case "verified":
      return "badge b-green";
    case "verifying":
    case "discovered":
      return "badge b-amber";
    case "rejected":
    case "archived":
      return "badge b-muted";
    default:
      return "badge";
  }
}

function reviewFlagBadge(
  flag: ReviewFlag | null | undefined,
  zh: boolean
): { cls: string; label: string } | null {
  switch (flag) {
    case "new_in_latest_run":
      return { cls: "badge b-cyan", label: zh ? "新增" : "new" };
    case "changed_since_review":
      return { cls: "badge b-amber", label: zh ? "变化" : "changed" };
    case "stale_offline":
      return { cls: "badge b-red", label: zh ? "离线" : "offline" };
    case "reviewed":
      return { cls: "badge b-muted", label: zh ? "已审" : "reviewed" };
    default:
      return null;
  }
}

function runStatusBadgeClass(status: string): string {
  switch (status) {
    case "running":
    case "queued":
      return "badge b-cyan";
    case "completed":
      return "badge b-green";
    case "failed":
      return "badge b-red";
    default:
      return "badge b-muted";
  }
}

function httpStatusToneClass(status: number | null | undefined, alive: boolean): string {
  if (!alive) return "disc-status-pill s-down";
  if (!status) return "disc-status-pill s-2xx";
  if (status >= 200 && status < 300) return "disc-status-pill s-2xx";
  if (status >= 300 && status < 400) return "disc-status-pill s-3xx";
  if (status >= 400 && status < 500) return "disc-status-pill s-4xx";
  return "disc-status-pill s-5xx";
}

function hasBackedObservation(asset: AssetRecord): boolean {
  return asset.attribution.some((ev) => (ev.artifact_hashes?.length ?? 0) > 0);
}

function isUncorroboratedCloudLbLead(lead: DiscoveryCrossDomainLead): boolean {
  if (lead.corroborated_by_seed) return false;
  const detail = (lead.detail || "").toLowerCase();
  if (!detail) return false;
  return (
    /(?:^|[^a-z0-9])(?:nlb|alb|slb|clb|gwlb|elb|glb)-[a-z0-9-]+\./i.test(detail) ||
    /\.elb\.[a-z0-9-]+\.amazonaws\.com/i.test(detail) ||
    /\.(?:azurefd\.net|trafficmanager\.net|cloudapp\.azure\.com|elb\.aliyuncs\.com)/i.test(detail)
  );
}

function formatTs(ms?: number | null): string {
  if (!ms) return "-";
  try {
    return new Date(ms).toLocaleString();
  } catch {
    return String(ms);
  }
}

function formatCompactTs(ms?: number | null): string {
  if (!ms) return "-";
  try {
    const d = new Date(ms);
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  } catch {
    return String(ms);
  }
}

export function ProgramDiscoveryPanel({
  programId,
  lang,
  programTargets,
  initialNotice,
  onClearInitialNotice,
  onOpenCase,
  onProgramMutated,
}: {
  programId: string;
  lang: Lang;
  programTargets?: Record<string, TargetSpec>;
  initialNotice?: string | null;
  onClearInitialNotice?: () => void;
  onOpenCase?: (caseId: string, tab?: "exec" | "findings") => void;
  onProgramMutated: () => Promise<void>;
}) {
  const zh = lang === "zh";

  // ALL hooks declared unconditionally at top-level.
  const [snap, setSnap] = useState<ProgramDiscoverySnapshot | null>(null);
  const [providers, setProviders] = useState<ProviderConfig[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(initialNotice || null);
  const [busyStart, setBusyStart] = useState(false);
  const [busyAsset, setBusyAsset] = useState<string | null>(null);
  const [busyBatch, setBusyBatch] = useState(false);
  const [busyLaunchScan, setBusyLaunchScan] = useState(false);

  // Workspace navigation & mutually exclusive top action drawers
  const [activeTab, setActiveTab] = useState<ActiveTab>("assets");
  const [activeDrawer, setActiveDrawer] = useState<ActiveDrawer>("none");
  const [showExportMenu, setShowExportMenu] = useState(false);

  // Launch configuration controls
  const [selectedProviderId, setSelectedProviderId] = useState("");
  const [runProfile, setRunProfile] = useState<DiscoveryRunProfile>("full");
  const [wordlistTier, setWordlistTier] = useState<WordlistTier>("quick");
  const [aiMode, setAiMode] = useState<DiscoveryAiMode>("ai_on_delta");
  const [maxToolCalls, setMaxToolCalls] = useState(40);
  const [localRateLimitQps, setLocalRateLimitQps] = useState(50);
  const [allowHttpProbe, setAllowHttpProbe] = useState(true);
  const [allowDnsEnum, setAllowDnsEnum] = useState(true);
  const [allowAltSources, setAllowAltSources] = useState(true);
  const [allowMcpTools, setAllowMcpTools] = useState(true);
  const [enableAlterx, setEnableAlterx] = useState(true);
  const [enableTlsx, setEnableTlsx] = useState(true);
  const [enablePortScan, setEnablePortScan] = useState(false);
  const [enableKatana, setEnableKatana] = useState(false);
  const [enableGau, setEnableGau] = useState(false);
  const [enableSpaJsHarvest, setEnableSpaJsHarvest] = useState(false);
  const [enableExternalIntel, setEnableExternalIntel] = useState(false);
  const [autoScanVerifiedLive, setAutoScanVerifiedLive] = useState(false);
  const [selectedSeedKeys, setSelectedSeedKeys] = useState<string[]>([]);

  // External sync & spatial intel
  const [ssDimension, setSsDimension] = useState<"project" | "task">("project");
  const [ssTargetsInput, setSsTargetsInput] = useState("");
  const [ssTypesSub, setSsTypesSub] = useState(true);
  const [ssTypesSvc, setSsTypesSvc] = useState(true);
  const [ssCatalog, setSsCatalog] = useState<string[]>([]);
  const [busySsSync, setBusySsSync] = useState(false);
  const [intelSource, setIntelSource] = useState<"fofa" | "hunter">("fofa");
  const [intelQuery, setIntelQuery] = useState("");
  const [busyIntelImport, setBusyIntelImport] = useState(false);

  // Recurring cron schedules
  const [schedName, setSchedName] = useState("");
  const [schedCron, setSchedCron] = useState("0 3 * * *");
  const [schedProfile, setSchedProfile] = useState<DiscoveryRunProfile>("incremental");
  const [schedTier, setSchedTier] = useState<WordlistTier>("quick");
  const [schedAiMode, setSchedAiMode] = useState<DiscoveryAiMode>("ai_on_delta");
  const [schedOverlap, setSchedOverlap] = useState<OverlapPolicy>("skip_if_running");
  const [schedSpaJs, setSchedSpaJs] = useState(false);
  const [schedKatana, setSchedKatana] = useState(false);
  const [schedGau, setSchedGau] = useState(false);
  const [busySched, setBusySched] = useState(false);

  // Runs UI state (real-time tool_log / pipeline stages & diff inspector)
  const [expandedRunId, setExpandedRunId] = useState<string | null>(null);
  const [diffView, setDiffView] = useState<DiscoveryDiffResponse | null>(null);
  const [busyDiff, setBusyDiff] = useState(false);

  // Server-side inventory filters, selection, row expansion & pagination
  const [searchQuery, setSearchQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [lifecycleFilter, setLifecycleFilter] = useState<string>("all");
  const [kindFilter, setKindFilter] = useState<string>("all");
  const [reviewFlagFilter, setReviewFlagFilter] = useState<string>("all");
  const [aliveOnly, setAliveOnly] = useState(false);
  const [hasEndpointsOnly, setHasEndpointsOnly] = useState(false);
  const [resolvedOnly, setResolvedOnly] = useState(false);
  const [rootDomainFilter, setRootDomainFilter] = useState<string>("");
  const [tagFilter, setTagFilter] = useState<string>("");
  const [hideBuckets, setHideBuckets] = useState(false);
  const [groupByFingerprint, setGroupByFingerprint] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [assetCache, setAssetCache] = useState<Record<string, AssetRecord>>({});
  const [busyCaseSync, setBusyCaseSync] = useState(false);
  const [busyPromoteRoot, setBusyPromoteRoot] = useState<string | null>(null);
  const [busyTriage, setBusyTriage] = useState(false);
  const [triageFocusNote, setTriageFocusNote] = useState("");
  const [triageAutoAnnotate, setTriageAutoAnnotate] = useState(true);
  const [launchDraftFallbackLabels, setLaunchDraftFallbackLabels] = useState<Record<string, string>>(
    {}
  );
  const [sortBy, setSortBy] = useState<string>("priority");
  const [currentPage, setCurrentPage] = useState(1);
  const [asWildcard, setAsWildcard] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({});
  const [expandedAssetId, setExpandedAssetId] = useState<string | null>(null);

  // Local toolchain readiness
  const [localTools, setLocalTools] = useState<LocalToolchainStatus | null>(null);
  const [busyToolRepair, setBusyToolRepair] = useState(false);

  const handleRepairCrashedTools = async (toolNames: string[]) => {
    if (!toolNames.length || busyToolRepair) return;
    setBusyToolRepair(true);
    setError(null);
    try {
      await api.installLocalTools({ tools: toolNames });
      setNotice(
        zh
          ? `已触发托管版修复安装：${toolNames.join(", ")}，安装完成后将自动刷新工具链状态。`
          : `Triggered managed install for: ${toolNames.join(", ")}. Refreshing toolchain status...`
      );
      window.setTimeout(() => {
        api
          .getLocalToolsStatus()
          .then((res) => setLocalTools(res))
          .catch(() => {});
      }, 2500);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyToolRepair(false);
    }
  };

  // Manual asset add drawer
  const [manualKind, setManualKind] = useState<"domain" | "subdomain" | "url" | "ip">("subdomain");
  const [manualValue, setManualValue] = useState("");
  const [manualTags, setManualTags] = useState("");
  const [manualNotes, setManualNotes] = useState("");
  const [manualAutoApprove, setManualAutoApprove] = useState(false);
  const [busyManualAdd, setBusyManualAdd] = useState(false);

  // Export state
  const [busyExport, setBusyExport] = useState(false);

  // Inline notes/tags editor state for expanded asset row
  const [editNotes, setEditNotes] = useState("");
  const [editTags, setEditTags] = useState("");
  const [busyMetaSave, setBusyMetaSave] = useState(false);

  // Centered Create-Case Modal state (accessible from AI Campaigns, Shadow Pairs, Clusters & Inventory)
  const [launchDraftIds, setLaunchDraftIds] = useState<string[] | null>(null);
  const [launchCampaignTitle, setLaunchCampaignTitle] = useState("");
  const [launchPriorityBadge, setLaunchPriorityBadge] = useState("");
  const [launchPreconditions, setLaunchPreconditions] = useState<string[]>([]);
  const [launchGoalsText, setLaunchGoalsText] = useState("");
  const [launchObjective, setLaunchObjective] = useState("");
  const [launchCaseId, setLaunchCaseId] = useState("");
  const [launchWorkers, setLaunchWorkers] = useState(2);
  const [launchSandbox, setLaunchSandbox] = useState<"local_workspace" | "docker">("local_workspace");
  const [launchDockerImg, setLaunchDockerImg] = useState("kalilinux/kali-rolling");
  const [launchWebIntel, setLaunchWebIntel] = useState(false);
  const [launchSeedHandoff, setLaunchSeedHandoff] = useState(true);
  const [launchIsolateScope, setLaunchIsolateScope] = useState(false);
  const [launchIgnoreRisk, setLaunchIgnoreRisk] = useState(false);
  const [launchOpenAfterCreate, setLaunchOpenAfterCreate] = useState(true);
  const [launchError, setLaunchError] = useState<string | null>(null);
  const [busyQuickKey, setBusyQuickKey] = useState<string | null>(null);
  const [lastCreatedCaseId, setLastCreatedCaseId] = useState<string | null>(null);

  const activeRef = useRef(programId);
  activeRef.current = programId;
  const prevTriageRunningRef = useRef(false);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  const toggleDrawer = (target: ActiveDrawer) => {
    setActiveDrawer((prev) => (prev === target ? "none" : target));
  };

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchQuery);
      setCurrentPage(1);
    }, 220);
    return () => window.clearTimeout(timer);
  }, [searchQuery]);

  useEffect(() => {
    if (!showExportMenu) return;
    const onDown = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setShowExportMenu(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    return () => window.removeEventListener("mousedown", onDown);
  }, [showExportMenu]);

  useEffect(() => {
    if (!launchDraftIds || launchDraftIds.length === 0) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busyLaunchScan) {
        setLaunchDraftIds(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [launchDraftIds, busyLaunchScan]);

  const refresh = useCallback(async () => {
    const data = await api.getProgramDiscovery(programId, {
      q: debouncedQuery || undefined,
      lifecycle: lifecycleFilter !== "all" ? lifecycleFilter : undefined,
      kind: kindFilter !== "all" ? kindFilter : undefined,
      review_flag: reviewFlagFilter !== "all" ? reviewFlagFilter : undefined,
      alive_only: aliveOnly || undefined,
      has_endpoints_only: hasEndpointsOnly || undefined,
      resolved_only: resolvedOnly || undefined,
      root_domain: rootDomainFilter || undefined,
      tag: tagFilter || undefined,
      exclude_tag: hideBuckets ? "cloud_bucket" : undefined,
      compact: true,
      sort_by: sortBy || undefined,
      page: currentPage,
      page_size: PAGE_SIZE,
    });
    if (activeRef.current !== programId) return;
    setSnap(data);
    setAssetCache((prev) => {
      const next = { ...prev };
      if (data.inventory?.assets) {
        for (const [k, v] of Object.entries(data.inventory.assets)) {
          next[k] = v;
        }
      }
      if (data.page?.items) {
        for (const item of data.page.items) {
          next[item.id] = item;
        }
      }
      return next;
    });
    setError(null);
  }, [
    programId,
    debouncedQuery,
    lifecycleFilter,
    kindFilter,
    reviewFlagFilter,
    aliveOnly,
    hasEndpointsOnly,
    resolvedOnly,
    rootDomainFilter,
    tagFilter,
    hideBuckets,
    sortBy,
    currentPage,
  ]);

  useEffect(() => {
    setSnap(null);
    setError(null);
    setSelectedIds({});
    setSelectedSeedKeys([]);
    setDiffView(null);
    setLaunchDraftIds(null);
    setRootDomainFilter("");
    setTagFilter("");
    setHideBuckets(false);
    setExpandedGroups({});
    setAssetCache({});
    setCurrentPage(1);
    setActiveDrawer("none");
    setActiveTab("assets");
    prevTriageRunningRef.current = false;
    void api
      .listProviders()
      .then((res) => {
        if (activeRef.current === programId) {
          setProviders(res.providers || []);
        }
      })
      .catch(() => undefined);
    void api
      .getLocalToolsStatus()
      .then((res) => {
        if (activeRef.current === programId) {
          setLocalTools(res);
        }
      })
      .catch(() => undefined);
  }, [programId]);

  useEffect(() => {
    void refresh().catch((e) => setError((e as Error).message));
  }, [refresh]);

  useEffect(() => {
    if (initialNotice) {
      setNotice(initialNotice);
      onClearInitialNotice?.();
    }
  }, [initialNotice, onClearInitialNotice]);

  const runningId = snap?.running_run_id || null;
  const triageStatus = snap?.triage_status || null;
  const triageRunning = Boolean(triageStatus?.running);
  useEffect(() => {
    if (runningId) {
      setExpandedRunId((prev) => prev || runningId);
    }
    if (!runningId && !triageRunning) return;
    const timer = window.setInterval(() => {
      void refresh().catch(() => undefined);
    }, 2500);
    return () => window.clearInterval(timer);
  }, [runningId, triageRunning, refresh]);

  useEffect(() => {
    const wasRunning = prevTriageRunningRef.current;
    prevTriageRunningRef.current = triageRunning;
    if (wasRunning && !triageRunning && triageStatus) {
      if (triageStatus.last_error) {
        setError(triageStatus.last_error);
      } else if (snap?.triage_report) {
        const rep = snap.triage_report;
        setActiveTab("triage");
        setNotice(
          zh
            ? `红队 AI 梳理完成：生成 ${rep.recommended_campaigns?.length ?? 0} 套推荐渗透战役、${rep.surface_clusters?.length ?? 0} 个攻击面分组、${rep.shadow_env_pairs?.length ?? 0} 对影子对照，并自动回写 ${rep.auto_annotated_count ?? 0} 条标注（${(rep.input_tokens + rep.output_tokens).toLocaleString()} tok）`
            : `Red-Team AI triage complete: ${rep.recommended_campaigns?.length ?? 0} campaigns, ${rep.surface_clusters?.length ?? 0} clusters, ${rep.auto_annotated_count ?? 0} auto-annotated (${(rep.input_tokens + rep.output_tokens).toLocaleString()} tok)`
        );
      }
    }
  }, [triageRunning, triageStatus, snap?.triage_report, zh]);

  const seedEntries = useMemo(() => {
    if (!programTargets) return [];
    return Object.entries(programTargets).filter(
      ([, spec]) => spec.kind === "organization" || spec.kind === "domain_wildcard"
    );
  }, [programTargets]);

  const allAssetsMap = useMemo(() => {
    const invAssets = snap?.inventory?.assets;
    if (!invAssets || Object.keys(invAssets).length === 0) return assetCache;
    return { ...assetCache, ...invAssets };
  }, [snap, assetCache]);

  const existingSeedDomains = useMemo(() => {
    const set = new Set<string>();
    if (!programTargets) return set;
    for (const spec of Object.values(programTargets)) {
      if (spec.kind === "domain_wildcard" && spec.pattern) {
        set.add(spec.pattern.trim().replace(/^\*\./, "").toLowerCase());
      } else if (spec.kind === "web_origin" && spec.origin) {
        try {
          set.add(new URL(spec.origin).hostname.toLowerCase());
        } catch {
          // ignore malformed origin
        }
      }
    }
    return set;
  }, [programTargets]);

  const latestCrossDomainLeads = useMemo(() => {
    const runs = snap?.runs || [];
    const seen = new Map<string, DiscoveryCrossDomainLead>();
    for (const r of runs.slice(0, 5)) {
      for (const lead of r.candidate_cross_domain_roots || []) {
        if (isUncorroboratedCloudLbLead(lead)) continue;
        const rd = lead.root_domain.trim().toLowerCase();
        if (!rd || seen.has(rd)) continue;
        seen.set(rd, lead);
      }
    }
    return Array.from(seen.values());
  }, [snap]);

  const aliveTotal = useMemo(
    () =>
      snap?.stats?.alive_count ??
      Object.values(allAssetsMap).filter((a) => a.liveness?.alive).length,
    [snap, allAssetsMap]
  );

  const launchDraftAssets = useMemo(() => {
    if (!launchDraftIds) return [];
    return launchDraftIds
      .map((id) => allAssetsMap[id])
      .filter((a): a is AssetRecord => Boolean(a));
  }, [launchDraftIds, allAssetsMap]);

  const launchDraftEndpointsTotal = useMemo(
    () =>
      launchDraftAssets.reduce((sum, a) => sum + (a.discovered_endpoints?.length ?? 0), 0),
    [launchDraftAssets]
  );

  const topRootDomains = useMemo(() => {
    const map = snap?.stats?.by_root_domain;
    if (!map) return [] as Array<[string, number]>;
    return Object.entries(map)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 10);
  }, [snap]);

  const toolchainDigest = useMemo(() => {
    if (!localTools) return null;
    const core = (localTools.tools || []).filter((t) => t.tier === "core");
    const coreReady = core.filter((t) => t.ready).length;
    const conflicts = (localTools.tools || []).filter((t) => t.state === "path_conflict");
    const crashed = (localTools.tools || []).filter((t) => t.state === "binary_crashed");
    const quickWl = (localTools.wordlists || []).find((w) => w.tier === "quick");
    return {
      coreReady,
      coreTotal: core.length,
      conflicts,
      crashed,
      quickWlReady: Boolean(quickWl?.ready),
      quickWlLines: quickWl?.line_count ?? 0,
      resolversReady: localTools.resolvers_ready,
    };
  }, [localTools]);

  const pageAssets = useMemo(() => {
    if (snap?.page?.items) return snap.page.items;
    return Object.values(allAssetsMap).sort(
      (a, b) => b.last_seen_ms - a.last_seen_ms || a.value.localeCompare(b.value)
    );
  }, [snap, allAssetsMap]);

  const groupedPageAssets = useMemo(() => {
    if (!groupByFingerprint) {
      return pageAssets.map((asset) => ({
        key: asset.id,
        rep: asset,
        siblings: [] as AssetRecord[],
      }));
    }
    const order: string[] = [];
    const buckets = new Map<string, AssetRecord[]>();
    for (const asset of pageAssets) {
      const status = asset.liveness?.status ?? "none";
      const titleOrServer = (asset.liveness?.title || asset.liveness?.server || "").trim();
      const icon = asset.favicon_mmh3 || "";
      const key =
        status === "none" && !titleOrServer && !icon
          ? `ungrouped:${asset.id}`
          : `${status}|${titleOrServer}|${icon}`;
      const list = buckets.get(key);
      if (list) {
        list.push(asset);
      } else {
        order.push(key);
        buckets.set(key, [asset]);
      }
    }
    return order.map((key) => {
      const list = buckets.get(key)!;
      return {
        key,
        rep: list[0],
        siblings: list.slice(1),
      };
    });
  }, [pageAssets, groupByFingerprint]);

  const totalFiltered = snap?.page?.total_filtered ?? pageAssets.length;
  const totalPages = snap?.page?.total_pages ?? 1;

  const triageAssetLabels = useMemo(() => {
    const map: Record<string, string> = {};
    const rep = snap?.triage_report;
    if (!rep) return map;
    for (const cls of rep.surface_clusters || []) {
      const ids = cls.asset_ids || [];
      const hosts = cls.sample_hosts || [];
      ids.forEach((id, idx) => {
        if (hosts[idx] && !map[id]) map[id] = hosts[idx];
      });
    }
    for (const camp of rep.recommended_campaigns || []) {
      const ids = camp.asset_ids || [];
      const vals = camp.asset_values || [];
      ids.forEach((id, idx) => {
        if (vals[idx] && !map[id]) map[id] = vals[idx];
      });
    }
    for (const pair of rep.shadow_env_pairs || []) {
      if (pair.non_prod_asset_id && pair.non_prod_host) {
        map[pair.non_prod_asset_id] = pair.non_prod_host;
      }
      if (pair.prod_asset_id && pair.prod_host) {
        map[pair.prod_asset_id] = pair.prod_host;
      }
    }
    return map;
  }, [snap]);

  const selectedIdList = useMemo(
    () =>
      Object.entries(selectedIds)
        .filter(([, checked]) => checked)
        .map(([id]) => id),
    [selectedIds]
  );

  const selectedScannableIds = useMemo(
    () =>
      selectedIdList.filter((id) => {
        const rec = allAssetsMap[id];
        return !rec || (rec.lifecycle !== "rejected" && rec.lifecycle !== "archived");
      }),
    [selectedIdList, allAssetsMap]
  );

  const selectedRestorableIds = useMemo(
    () =>
      selectedIdList.filter((id) => {
        const rec = allAssetsMap[id];
        return Boolean(rec && (rec.lifecycle === "rejected" || rec.lifecycle === "archived"));
      }),
    [selectedIdList, allAssetsMap]
  );

  const hasActiveFilters = Boolean(
    searchQuery.trim() ||
      lifecycleFilter !== "all" ||
      kindFilter !== "all" ||
      reviewFlagFilter !== "all" ||
      aliveOnly ||
      hasEndpointsOnly ||
      resolvedOnly ||
      rootDomainFilter ||
      tagFilter ||
      hideBuckets
  );

  const resetAllFilters = () => {
    setSearchQuery("");
    setDebouncedQuery("");
    setLifecycleFilter("all");
    setKindFilter("all");
    setReviewFlagFilter("all");
    setAliveOnly(false);
    setHasEndpointsOnly(false);
    setResolvedOnly(false);
    setRootDomainFilter("");
    setTagFilter("");
    setHideBuckets(false);
    setCurrentPage(1);
  };

  const applyKpiSlice = (
    slice: "all" | "alive" | "endpoints" | "non_prod" | "alerts"
  ) => {
    setActiveTab("assets");
    setCurrentPage(1);
    if (slice === "all") {
      resetAllFilters();
      return;
    }
    if (slice === "alive") {
      setAliveOnly((v) => !v);
      return;
    }
    if (slice === "endpoints") {
      setHasEndpointsOnly((v) => !v);
      return;
    }
    if (slice === "non_prod") {
      setTagFilter((prev) => (prev === "non_prod_env" ? "" : "non_prod_env"));
      return;
    }
    if (slice === "alerts") {
      const alertTags =
        (snap?.stats.public_listable_bucket_count ?? 0) > 0
          ? "public_listable_bucket"
          : (snap?.stats.takeover_lead_count ?? 0) > 0
            ? "takeover_lead,bucket_404_takeover_lead"
            : (snap?.stats.sourcemap_or_spec_count ?? 0) > 0
              ? "sourcemap_exposed,openapi_exposed,oidc_discovered"
              : "public_bucket_200";
      setTagFilter((prev) => (prev === alertTags ? "" : alertTags));
    }
  };

  const toggleSeedKey = (key: string) => {
    setSelectedSeedKeys((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const toggleSelectAsset = (id: string) => {
    setSelectedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const allVisibleSelected =
    pageAssets.length > 0 && pageAssets.every((a) => Boolean(selectedIds[a.id]));

  const toggleSelectAllVisible = () => {
    if (allVisibleSelected) {
      setSelectedIds((prev) => {
        const next = { ...prev };
        for (const a of pageAssets) delete next[a.id];
        return next;
      });
    } else {
      setSelectedIds((prev) => {
        const next = { ...prev };
        for (const a of pageAssets) next[a.id] = true;
        return next;
      });
    }
  };

  // -------------------------------------------------------------------------
  // Action Handlers (100% preserved)
  // -------------------------------------------------------------------------
  const handleStart = async () => {
    setBusyStart(true);
    setError(null);
    try {
      const res = await api.startProgramDiscovery(programId, {
        provider_id: selectedProviderId || undefined,
        seed_target_keys: selectedSeedKeys.length > 0 ? selectedSeedKeys : undefined,
        run_profile: runProfile,
        wordlist_tier: wordlistTier,
        ai_mode: aiMode,
        max_tool_calls: Math.max(1, Math.min(200, maxToolCalls || 40)),
        local_rate_limit_qps: Math.max(1, Math.min(500, localRateLimitQps || 50)),
        allow_http_probe: allowHttpProbe,
        allow_dns_enum: allowDnsEnum,
        allow_alt_sources: allowAltSources,
        allow_mcp_tools: allowMcpTools,
        enable_alterx: enableAlterx,
        enable_tlsx: enableTlsx,
        enable_port_scan: enablePortScan,
        enable_katana: enableKatana,
        enable_gau: enableGau,
        enable_spa_js_harvest: enableSpaJsHarvest,
        enable_external_intel: enableExternalIntel,
        auto_scan_verified_live: autoScanVerifiedLive,
      });
      if (res.started) {
        setActiveDrawer("none");
        setNotice(
          aiMode === "pipeline_only"
            ? zh
              ? "纯本地 0-Token 资产流水线已启动（不消耗模型 Token）"
              : "Pure-local 0-token discovery pipeline started"
            : zh
              ? "资产发现任务已启动，可在「运行历史 & 巡检」查看实时阶段进度"
              : "Discovery run started; live stages update in Runs & Schedules"
        );
        if (res.run?.id) setExpandedRunId(res.run.id);
      } else if (res.reason === "no_provider") {
        setNotice(
          zh
            ? "尚未配置 LLM Provider：可在系统设置配置模型，或在「流水线参数」中切换 AI 策略为「仅本地流水线 (0 Token)」直接运行。"
            : "No LLM provider configured. Add one in Settings or switch AI mode to pipeline_only."
        );
      } else if (res.reason === "already_running") {
        setNotice(zh ? "已有发现任务在运行中" : "A discovery run is already running");
      } else {
        setNotice(`${res.reason || "not_started"}${res.detail ? ": " + res.detail : ""}`);
      }
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyStart(false);
    }
  };

  const handleCancel = async (runId: string) => {
    try {
      await api.cancelProgramDiscovery(programId, runId);
      setNotice(zh ? "已发送取消信号" : "Cancellation requested");
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const handleLoadDiff = async (runId?: string) => {
    setBusyDiff(true);
    setError(null);
    try {
      const res = await api.getProgramDiscoveryDiff(programId, runId);
      setDiffView(res);
      setActiveTab("ops");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyDiff(false);
    }
  };

  const handleLoadScopeSentryCatalog = async () => {
    setError(null);
    try {
      if (ssDimension === "project") {
        const res = await api.listScopeSentryProjects({ page: 1, size: 50 });
        setSsCatalog(
          (res.projects || []).map((p) => String(p.name || p.id || "")).filter(Boolean)
        );
      } else {
        const res = await api.listScopeSentryTasks({ page: 1, size: 50 });
        setSsCatalog(
          (res.tasks || []).map((t) => String(t.name || t.id || "")).filter(Boolean)
        );
      }
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const handleScopeSentrySync = async () => {
    const targets = ssTargetsInput
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (targets.length === 0) {
      setError(
        zh ? "请输入至少一个 ScopeSentry 项目名或任务名" : "Enter at least one ScopeSentry target"
      );
      return;
    }
    const asset_types: string[] = [];
    if (ssTypesSub) asset_types.push("subdomain");
    if (ssTypesSvc) asset_types.push("service");
    setBusySsSync(true);
    setError(null);
    try {
      const res = await api.syncProgramScopeSentry(programId, {
        dimension: ssDimension,
        targets,
        asset_types: asset_types.length > 0 ? asset_types : ["subdomain", "service"],
      });
      const r = res.report;
      setNotice(
        zh
          ? `ScopeSentry 同步完成：拉取 ${r.fetched} 条，新增 ${r.batch_outcome.created_ids?.length ?? 0}，更新 ${r.batch_outcome.updated_ids?.length ?? 0}，门控过滤 ${r.blocked_by_gate}`
          : `ScopeSentry sync done: fetched ${r.fetched}, created ${r.batch_outcome.created_ids?.length ?? 0}, updated ${r.batch_outcome.updated_ids?.length ?? 0}, blocked ${r.blocked_by_gate}`
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusySsSync(false);
    }
  };

  const handleImportIntel = async () => {
    if (!intelQuery.trim()) {
      setError(zh ? "请输入 FOFA / Hunter 查询语句" : "Enter a FOFA or Hunter query");
      return;
    }
    setBusyIntelImport(true);
    setError(null);
    try {
      const res = await api.importProgramExternalIntel(programId, {
        source: intelSource,
        query: intelQuery.trim(),
      });
      const r = res.report;
      setNotice(
        zh
          ? `${r.source.toUpperCase()} 导入完成：返回 ${r.fetched} 条，新增 ${r.batch_outcome.created_ids?.length ?? 0}，更新 ${r.batch_outcome.updated_ids?.length ?? 0}，门控过滤 ${r.blocked_by_gate}`
          : `${r.source.toUpperCase()} import done: fetched ${r.fetched}, created ${r.batch_outcome.created_ids?.length ?? 0}, blocked ${r.blocked_by_gate}`
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyIntelImport(false);
    }
  };

  const handleCreateSchedule = async () => {
    const name = schedName.trim() || (zh ? "定期增量巡检" : "Recurring Incremental");
    if (!schedCron.trim()) {
      setError(zh ? "请填写 5 字段 Cron 表达式" : "Enter a 5-field cron expression");
      return;
    }
    setBusySched(true);
    setError(null);
    try {
      await api.upsertProgramDiscoverySchedule(programId, {
        name,
        enabled: true,
        cron_expr: schedCron.trim(),
        run_profile: schedProfile,
        wordlist_tier: schedTier,
        ai_mode: schedAiMode,
        overlap_policy: schedOverlap,
        enable_spa_js_harvest: schedSpaJs,
        enable_katana: schedKatana,
        enable_gau: schedGau,
      });
      setSchedName("");
      setNotice(zh ? "定期发现调度已保存" : "Recurring discovery schedule saved");
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusySched(false);
    }
  };

  const handleToggleSchedule = async (sched: DiscoverySchedule, enabled: boolean) => {
    setBusySched(true);
    setError(null);
    try {
      await api.upsertProgramDiscoverySchedule(programId, {
        id: sched.id,
        name: sched.name,
        enabled,
        cron_expr: sched.cron_expr,
        run_profile: sched.run_profile,
        wordlist_tier: sched.wordlist_tier,
        ai_mode: sched.ai_mode,
        enable_alterx: sched.enable_alterx,
        enable_tlsx: sched.enable_tlsx,
        enable_port_scan: sched.enable_port_scan,
        enable_katana: sched.enable_katana,
        enable_gau: sched.enable_gau,
        enable_spa_js_harvest: sched.enable_spa_js_harvest,
        enable_external_intel: sched.enable_external_intel,
        seed_target_keys: sched.seed_target_keys,
        overlap_policy: sched.overlap_policy,
        max_consecutive_failures: sched.max_consecutive_failures,
      });
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusySched(false);
    }
  };

  const handleDeleteSchedule = async (scheduleId: string) => {
    setBusySched(true);
    try {
      await api.deleteProgramDiscoverySchedule(programId, scheduleId);
      setNotice(zh ? "调度已删除" : "Schedule deleted");
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusySched(false);
    }
  };

  const handleRunScheduleNow = async (scheduleId: string) => {
    setBusySched(true);
    setError(null);
    try {
      const res = await api.runProgramDiscoveryScheduleNow(programId, scheduleId);
      setNotice(
        res.started
          ? zh
            ? `已立即触发调度任务 (${res.run?.id || "ok"})`
            : `Schedule triggered immediately (${res.run?.id || "ok"})`
          : `${res.reason || "skipped"}: ${res.detail || ""}`
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusySched(false);
    }
  };

  const handleDecision = async (
    assetId: string,
    decision: "approve" | "reject" | "restore" | "revoke_scope"
  ) => {
    setBusyAsset(assetId);
    setError(null);
    try {
      const res = await api.decideInventoryAsset(
        programId,
        assetId,
        decision,
        undefined,
        decision === "approve" ? asWildcard : undefined
      );
      if ((decision === "approve" || decision === "revoke_scope") && res.program) {
        await onProgramMutated();
      }
      const msgMap: Record<typeof decision, string> = {
        approve: zh ? "已批准并加入 Program Scope" : "Approved into Program Scope",
        reject: zh ? "已标记为排除（可随时恢复）" : "Marked rejected (reversible)",
        restore: zh ? "已恢复至待复核队列" : "Restored to active review",
        revoke_scope: zh ? "已从 Program Scope 撤出并归档" : "Revoked from Scope and archived",
      };
      setNotice(msgMap[decision]);
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyAsset(null);
    }
  };

  const handleBatchDecision = async (
    decision: "approve" | "reject" | "restore" | "revoke_scope"
  ) => {
    const ids =
      decision === "restore"
        ? selectedRestorableIds
        : decision === "approve"
          ? selectedScannableIds
          : selectedIdList;
    if (ids.length === 0) return;
    setBusyBatch(true);
    setError(null);
    try {
      let okCount = 0;
      let skipCount = 0;
      let mutatedProgram = false;
      for (const slice of chunkIds(ids)) {
        const res = await api.batchDecideInventoryAssets(programId, {
          asset_ids: slice,
          decision,
          as_wildcard: decision === "approve" ? asWildcard : undefined,
        });
        if ((decision === "approve" || decision === "revoke_scope") && res.program) {
          mutatedProgram = true;
        }
        okCount +=
          res.approved_ids?.length ??
          res.rejected_ids?.length ??
          res.restored_ids?.length ??
          res.revoked_ids?.length ??
          0;
        skipCount += res.skipped?.length ?? 0;
      }
      if (mutatedProgram) {
        await onProgramMutated();
      }
      setNotice(
        zh
          ? `批量 ${decision} 完成：成功 ${okCount} 项${skipCount > 0 ? `，跳过 ${skipCount} 项` : ""}`
          : `Batch ${decision} complete: ${okCount} succeeded${skipCount > 0 ? `, ${skipCount} skipped` : ""}`
      );
      setSelectedIds({});
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyBatch(false);
    }
  };

  const handleMarkReviewed = async (ids: string[]) => {
    if (ids.length === 0) return;
    setBusyBatch(true);
    setError(null);
    try {
      let totalMarked = 0;
      for (const slice of chunkIds(ids)) {
        const res = await api.markInventoryAssetsReviewed(programId, slice);
        totalMarked += res.marked_reviewed ?? 0;
      }
      setNotice(
        zh
          ? `已标记 ${totalMarked} 项资产为已复核`
          : `Marked ${totalMarked} asset(s) as reviewed`
      );
      setSelectedIds({});
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyBatch(false);
    }
  };

  const linkedCasesForAssetIds = useCallback(
    (ids: string[]): string[] => {
      const seen = new Set<string>();
      for (const id of ids) {
        for (const cid of snap?.asset_case_links?.[id] || []) {
          seen.add(cid);
        }
        for (const cid of allAssetsMap[id]?.linked_case_ids || []) {
          seen.add(cid);
        }
      }
      return Array.from(seen);
    },
    [snap?.asset_case_links, allAssetsMap]
  );

  const openLaunchPanel = (
    assetIds: string[],
    opts?: {
      objective?: string;
      labels?: Record<string, string>;
      campaignTitle?: string;
      priorityBadge?: string;
      initialGoals?: string[];
      preconditions?: string[];
      suggestedCaseId?: string;
    }
  ) => {
    if (assetIds.length === 0) return;
    setLaunchDraftIds(assetIds);
    setLaunchCampaignTitle(opts?.campaignTitle || "");
    setLaunchPriorityBadge(opts?.priorityBadge || "");
    setLaunchPreconditions(opts?.preconditions || []);
    setLaunchGoalsText((opts?.initialGoals || []).join("\n"));
    setLaunchObjective(opts?.objective || "");
    setLaunchCaseId(opts?.suggestedCaseId || "");
    setLaunchDraftFallbackLabels(opts?.labels || {});
    setLaunchError(null);
    setError(null);
  };

  const handleRunAiTriage = async () => {
    setBusyTriage(true);
    setError(null);
    try {
      const res = await api.runProgramDiscoveryTriage(programId, {
        provider_id: selectedProviderId || undefined,
        focus_note: triageFocusNote.trim() || undefined,
        auto_annotate: triageAutoAnnotate,
        language: zh ? "zh" : "en",
        async_mode: true,
      });
      setActiveDrawer("none");
      if (res.already_running) {
        prevTriageRunningRef.current = true;
        setNotice(
          zh
            ? "已有红队 AI 梳理任务在后台运行中，完成后将自动切换至作战板"
            : "Red-Team AI triage is already running; board updates automatically"
        );
      } else if (res.report) {
        const rep = res.report;
        setActiveTab("triage");
        setNotice(
          zh
            ? `红队 AI 梳理完成：${rep.recommended_campaigns?.length ?? 0} 套战役、${rep.auto_annotated_count ?? 0} 条标注`
            : `Red-Team AI triage complete: ${rep.recommended_campaigns?.length ?? 0} campaigns`
        );
      } else {
        prevTriageRunningRef.current = true;
        setNotice(
          zh
            ? "已启动后台红队 AI 梳理任务（通常约 30–60 秒），完成后将自动展示作战板"
            : "Background Red-Team AI triage started (~30–60s); board refreshes automatically"
        );
      }
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyTriage(false);
    }
  };

  const handleBatchRejectNoise = async (ids: string[], label: string) => {
    if (ids.length === 0) return;
    setBusyBatch(true);
    setError(null);
    try {
      let rejectedTotal = 0;
      let skippedTotal = 0;
      for (const slice of chunkIds(ids)) {
        const res = await api.batchDecideInventoryAssets(programId, {
          asset_ids: slice,
          decision: "reject",
          reason: `Red-team triage exclusion: ${label}`,
        });
        rejectedTotal += res.rejected_ids?.length ?? 0;
        skippedTotal += res.skipped?.length ?? 0;
      }
      setNotice(
        zh
          ? `已批量排除噪音「${label}」：${rejectedTotal} 项${skippedTotal > 0 ? `（跳过 ${skippedTotal} 项）` : ""}（可随时恢复）`
          : `Rejected noise "${label}": ${rejectedTotal} asset(s)${skippedTotal > 0 ? ` (${skippedTotal} skipped)` : ""}`
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyBatch(false);
    }
  };

  const handleLaunchScan = async (autoStart: boolean) => {
    const assetIds = launchDraftIds || [];
    if (assetIds.length === 0) return;
    setBusyLaunchScan(true);
    setLaunchError(null);
    setError(null);
    try {
      const parsedGoals = launchGoalsText
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .slice(0, 8)
        .map((title, idx) => ({ title, priority: Math.max(50, 95 - idx * 5) }));
      const sandbox: SandboxMode =
        launchSandbox === "docker"
          ? {
              mode: "docker",
              image: launchDockerImg.trim() || "kalilinux/kali-rolling",
              network_enabled: true,
            }
          : { mode: "local_workspace" };
      const res = await api.launchDiscoveryScan(programId, {
        asset_ids: assetIds,
        objective: launchObjective.trim() || undefined,
        case_id: launchCaseId.trim() || undefined,
        provider_id: selectedProviderId || undefined,
        as_wildcard: asWildcard,
        auto_start: autoStart,
        max_concurrent_workers: Math.max(1, Math.min(8, launchWorkers || 2)),
        isolate_case_scope: launchIsolateScope,
        ignore_risk_approvals: launchIgnoreRisk,
        sandbox,
        seed_handoff_context: launchSeedHandoff,
        initial_goals: parsedGoals.length > 0 ? parsedGoals : undefined,
        campaign_title: launchCampaignTitle.trim() || undefined,
        preconditions: launchPreconditions.length > 0 ? launchPreconditions : undefined,
        web_intel: launchWebIntel ? { enabled: true } : undefined,
      });
      await onProgramMutated();
      await refresh();
      setSelectedIds({});
      setLaunchDraftIds(null);
      setLastCreatedCaseId(res.case_id || null);
      const hs = res.handoff_summary;
      const handoffNote =
        hs && hs.seeded
          ? zh
            ? ` · 已注入 ${hs.endpoints_seeded} 条预发现端点 / ${hs.notes_seeded} 条笔记 / ${hs.goals_seeded} 个初始 Goal`
            : ` · seeded ${hs.endpoints_seeded} endpoints, ${hs.notes_seeded} notes, ${hs.goals_seeded} goals`
          : "";
      if (res.mission_started) {
        setNotice(
          zh
            ? `已新建并启动 Case：${res.case_id}（聚焦 ${res.approved_asset_ids.length} 项资产${handoffNote}）`
            : `Created & started Case ${res.case_id} (${res.approved_asset_ids.length} asset(s)${handoffNote})`
        );
      } else {
        setNotice(
          zh
            ? `已新建 Case：${res.case_id}${handoffNote}（${autoStart ? res.mission_error || "请进入 Case 手动启动" : "已暂不启动，可进入 Case 先补充账号凭证"}）`
            : `Created Case ${res.case_id}${handoffNote}`
        );
      }
      if (launchOpenAfterCreate && onOpenCase && res.case_id) {
        onOpenCase(res.case_id, "exec");
      }
    } catch (e) {
      const msg = (e as Error).message;
      setLaunchError(msg);
      setError(msg);
    } finally {
      setBusyLaunchScan(false);
    }
  };

  /**
   * Zero-form 1-click auto-create: backend/agent reads the AI campaign or shadow-pair intelligence
   * directly (targets, objective, attack vectors -> initial goals, preconditions, pre-discovered APIs)
   * and creates the Case immediately without forcing the operator to fill a form.
   */
  const handleQuickCreateCase = async (
    key: string,
    payload: {
      asset_ids?: string[];
      campaign_id?: string;
      objective?: string;
      campaign_title?: string;
      preconditions?: string[];
      initial_goals?: Array<{ title: string; target?: string; priority?: number }>;
      auto_start: boolean;
    },
    openAfterCreate: boolean
  ) => {
    setBusyQuickKey(key);
    setError(null);
    try {
      const res = await api.launchDiscoveryScan(programId, {
        ...payload,
        provider_id: selectedProviderId || undefined,
        as_wildcard: asWildcard,
        seed_handoff_context: true,
      });
      await onProgramMutated();
      await refresh();
      setLastCreatedCaseId(res.case_id || null);
      const hs = res.handoff_summary;
      const handoffNote =
        hs && hs.seeded
          ? zh
            ? `（自动注入 ${hs.assets_count} 项资产 · ${hs.endpoints_seeded} 条预发现端点 · ${hs.goals_seeded} 个作战 Goal）`
            : ` (auto-seeded ${hs.assets_count} assets, ${hs.endpoints_seeded} APIs, ${hs.goals_seeded} goals)`
          : "";
      setNotice(
        res.mission_started
          ? zh
            ? `已全自动新建并启动 Case：${res.case_id}${handoffNote}`
            : `Auto-created & started Case ${res.case_id}${handoffNote}`
          : zh
            ? `已全自动新建 Case：${res.case_id}${handoffNote}，可直接点击进入作战台或补充凭证后启动`
            : `Auto-created Case ${res.case_id}${handoffNote}`
      );
      if (openAfterCreate && onOpenCase && res.case_id) {
        onOpenCase(res.case_id, "exec");
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyQuickKey(null);
    }
  };

  const handleExport = async (format: "csv" | "json" | "urls" | "hosts" | "endpoints") => {
    setShowExportMenu(false);
    setBusyExport(true);
    setError(null);
    try {
      const res = await api.exportProgramDiscovery(programId, format, {
        q: debouncedQuery || undefined,
        lifecycle: lifecycleFilter !== "all" ? lifecycleFilter : undefined,
        kind: kindFilter !== "all" ? kindFilter : undefined,
        review_flag: reviewFlagFilter !== "all" ? reviewFlagFilter : undefined,
        alive_only: aliveOnly || undefined,
        has_endpoints_only: hasEndpointsOnly || undefined,
        resolved_only: resolvedOnly || undefined,
        root_domain: rootDomainFilter || undefined,
        tag: tagFilter || undefined,
        exclude_tag: hideBuckets ? "cloud_bucket" : undefined,
        sort_by: sortBy || undefined,
      });
      setNotice(
        zh
          ? `已导出 ${res.filename}（${res.bytes.toLocaleString()} bytes）`
          : `Exported ${res.filename} (${res.bytes.toLocaleString()} bytes)`
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyExport(false);
    }
  };

  const handleManualAdd = async () => {
    const lines = manualValue
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith("#"));
    if (lines.length === 0) {
      setError(
        zh ? "请输入至少一行域名、子域、URL 或 IP" : "Enter at least one domain, subdomain, URL, or IP"
      );
      return;
    }
    if (lines.length > 200) {
      setError(zh ? "单次批量录入最多 200 行，请分批提交" : "Batch import supports up to 200 lines");
      return;
    }
    setBusyManualAdd(true);
    setError(null);
    try {
      const tags = manualTags
        .split(/[,，\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (lines.length === 1) {
        const res = await api.manualAddInventoryAsset(programId, {
          kind: manualKind,
          value: lines[0],
          tags,
          notes: manualNotes.trim() || undefined,
          auto_approve: manualAutoApprove,
        });
        if (res.program) await onProgramMutated();
        setNotice(
          zh
            ? `已手动录入资产：${res.asset.value}${manualAutoApprove ? "（已直接加入 Scope）" : ""}`
            : `Added asset ${res.asset.value}`
        );
      } else {
        const res = await api.manualBatchAddInventoryAssets(programId, {
          entries: lines,
          default_kind: manualKind,
          tags,
          notes: manualNotes.trim() || undefined,
          auto_approve: manualAutoApprove,
        });
        if (res.program) await onProgramMutated();
        const blockedN = res.blocked_by_gate?.length ?? 0;
        const invalidN = res.invalid_lines?.length ?? 0;
        setNotice(
          zh
            ? `批量录入完成：新增 ${res.added_count}，更新 ${res.updated_count}${blockedN > 0 ? `，门控阻止 ${blockedN}` : ""}${invalidN > 0 ? `，无效 ${invalidN}` : ""}`
            : `Bulk import done: ${res.added_count} added, ${res.updated_count} updated`
        );
      }
      setManualValue("");
      setManualTags("");
      setManualNotes("");
      setActiveDrawer("none");
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyManualAdd(false);
    }
  };

  const handleImportFromCases = async () => {
    setBusyCaseSync(true);
    setError(null);
    try {
      const res = await api.importDiscoveryAssetsFromCases(programId);
      setNotice(
        zh
          ? `已扫描 ${res.cases_scanned} 个 PT Case：回流新增 ${res.imported_new} 项，更新 ${res.updated} 项${res.blocked_by_gate > 0 ? `，门控过滤 ${res.blocked_by_gate} 项` : ""}`
          : `Synced ${res.cases_scanned} PT Case(s): ${res.imported_new} new, ${res.updated} updated`
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyCaseSync(false);
    }
  };

  const handlePromoteCrossDomainRoot = async (rootDomain: string) => {
    const clean = rootDomain.trim().replace(/^\*\./, "").toLowerCase();
    if (!clean) return;
    setBusyPromoteRoot(clean);
    setError(null);
    try {
      await api.updateProgramTargets(
        programId,
        [{ kind: "domain_wildcard", pattern: `*.${clean}` }],
        []
      );
      await onProgramMutated();
      setNotice(
        zh
          ? `已将 *.${clean} 加入项目种子范围，可在下次发现中自动枚举`
          : `Added *.${clean} to Program seeds for next discovery run`
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyPromoteRoot(null);
    }
  };

  const toggleExpandAsset = (asset: AssetRecord) => {
    if (expandedAssetId === asset.id) {
      setExpandedAssetId(null);
    } else {
      setExpandedAssetId(asset.id);
      setEditNotes(asset.notes || "");
      setEditTags((asset.tags || []).join(", "));
    }
  };

  const handleSaveAssetMetadata = async (assetId: string) => {
    setBusyMetaSave(true);
    setError(null);
    try {
      const tags = editTags
        .split(/[,，]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const trimmedNotes = editNotes.trim();
      await api.patchInventoryAssetMetadata(programId, assetId, {
        notes: trimmedNotes || undefined,
        clear_notes: trimmedNotes.length === 0,
        tags,
      });
      setNotice(zh ? "已保存资产备注与标签" : "Saved asset notes & tags");
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyMetaSave(false);
    }
  };

  const schedules = snap?.schedules || [];
  const triageReport = snap?.triage_report || null;
  const campaignCount = triageReport?.recommended_campaigns?.length ?? 0;
  const shadowCount = triageReport?.shadow_env_pairs?.length ?? 0;
  const alertTotal =
    (snap?.stats.public_listable_bucket_count ?? 0) +
    (snap?.stats.takeover_lead_count ?? 0) +
    (snap?.stats.sourcemap_or_spec_count ?? 0) +
    (snap?.stats.public_bucket_count ?? 0);
  const approvedCount = snap?.stats.by_lifecycle?.approved ?? 0;

  return (
    <div className="disc-shell">
      {/* =================================================================== */}
      {/* 1. COMPACT COMMAND HEADER (Single Row, Clear 3-Tier CTA Hierarchy)  */}
      {/* =================================================================== */}
      <header className="disc-header">
        <div className="disc-header-left">
          <h3 className="disc-title">
            <IconRadar />
            <span>{zh ? "资产发现工作台" : "Attack Surface Discovery"}</span>
          </h3>

          {toolchainDigest && (
            <span
              className={`disc-health-pill ${
                toolchainDigest.crashed.length > 0 || toolchainDigest.conflicts.length > 0
                  ? "err"
                  : toolchainDigest.coreReady === toolchainDigest.coreTotal
                    ? "ok"
                    : "warn"
              }`}
              title={
                [
                  `${zh ? "核心工具链" : "Core tools"}: ${toolchainDigest.coreReady}/${toolchainDigest.coreTotal}`,
                  toolchainDigest.quickWlReady
                    ? `DNS quick: ${toolchainDigest.quickWlLines.toLocaleString()}`
                    : zh
                      ? "DNS 字典未同步"
                      : "Wordlist not synced",
                  toolchainDigest.crashed.length > 0
                    ? `${zh ? "系统二进制崩溃（请在设置一键安装托管版）" : "Crashed"}: ${toolchainDigest.crashed.map((c) => c.name).join(", ")}`
                    : "",
                  toolchainDigest.conflicts.length > 0
                    ? `PATH conflict: ${toolchainDigest.conflicts.map((c) => c.name).join(", ")}`
                    : "",
                ]
                  .filter(Boolean)
                  .join(" · ")
              }
            >
              <span>
                {zh ? "工具链" : "Tools"} {toolchainDigest.coreReady}/{toolchainDigest.coreTotal}
              </span>
              {toolchainDigest.crashed.length > 0 && (
                <>
                  <span>
                    · {toolchainDigest.crashed.map((c) => c.name).join(",")} ({zh ? "崩溃" : "crashed"})
                  </span>
                  <button
                    type="button"
                    disabled={busyToolRepair}
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleRepairCrashedTools(toolchainDigest.crashed.map((c) => c.name));
                    }}
                    style={{
                      marginLeft: 6,
                      padding: "1px 6px",
                      fontSize: 11,
                      borderRadius: 4,
                      border: "1px solid rgba(251,191,36,0.5)",
                      background: "rgba(251,191,36,0.14)",
                      color: "inherit",
                      cursor: busyToolRepair ? "wait" : "pointer",
                    }}
                    title={
                      zh
                        ? "自动下载并安装托管版二进制替换崩溃的系统版本"
                        : "Install managed binary to replace crashed system binary"
                    }
                  >
                    {busyToolRepair
                      ? zh
                        ? "修复中…"
                        : "Installing…"
                      : zh
                        ? "一键安装托管版"
                        : "Install Managed"}
                  </button>
                </>
              )}
            </span>
          )}
        </div>

        <div className="disc-header-actions">
          {/* Utility Segmented Group */}
          <div className="disc-action-group" role="group" aria-label={zh ? "资产录入与导入" : "Import tools"}>
            <button
              type="button"
              className={`disc-util-btn ${activeDrawer === "manual" ? "active" : ""}`}
              onClick={() => toggleDrawer("manual")}
              title={zh ? "手动单条或批量粘贴录入资产" : "Manual / bulk paste asset import"}
            >
              <IconPlus />
              <span>{zh ? "录入" : "Add"}</span>
            </button>
            <button
              type="button"
              className={`disc-util-btn ${activeDrawer === "external" ? "active" : ""}`}
              onClick={() => toggleDrawer("external")}
              title={zh ? "从 ScopeSentry / FOFA / Hunter 导入" : "Sync ScopeSentry / FOFA / Hunter"}
            >
              <IconCloud />
              <span>{zh ? "外部导入" : "Import"}</span>
            </button>
            <button
              type="button"
              className="disc-util-btn"
              disabled={busyCaseSync}
              onClick={() => void handleImportFromCases()}
              title={zh ? "把下属 PT Case 新发现的主机回流沉淀至台账" : "Sync assets from child PT Cases"}
            >
              <IconSync />
              <span>{busyCaseSync ? (zh ? "同步中…" : "Syncing…") : zh ? "同步 Case" : "Sync Cases"}</span>
            </button>
          </div>

          {/* Secondary AI Strategy Trigger */}
          <button
            type="button"
            className="disc-btn-ai"
            disabled={busyTriage || triageRunning || (snap?.stats.total ?? 0) === 0}
            onClick={() => toggleDrawer("triage")}
            title={
              zh
                ? "红队 AI 对存量台账做攻击面分层、生产/影子对照、降噪清理与 P0/P1/P2 作战推荐（不重跑扫描）"
                : "Run Red-Team AI Asset Strategist on existing inventory"
            }
          >
            {triageRunning ? <span className="pulse-dot live" /> : <IconSparkles />}
            <span>
              {busyTriage || triageRunning
                ? zh
                  ? "AI 梳理中…"
                  : "Triaging…"
                : zh
                  ? "AI 红队梳理"
                  : "AI Triage"}
            </span>
          </button>

          {/* Primary Discovery Trigger + Pipeline Settings */}
          <button
            type="button"
            className="disc-btn-cta"
            disabled={busyStart || !!runningId || seedEntries.length === 0}
            onClick={() => void handleStart()}
          >
            {runningId ? <span className="pulse-dot live" /> : <IconPlay />}
            <span>
              {runningId
                ? zh
                  ? "发现中…"
                  : "Running…"
                : aiMode === "pipeline_only"
                  ? zh
                    ? "0-Token 发现"
                    : "0-Token Run"
                  : zh
                    ? "启动发现"
                    : "Discover"}
            </span>
          </button>

          <button
            type="button"
            className={`disc-icon-btn ${activeDrawer === "pipeline" ? "active" : ""}`}
            onClick={() => toggleDrawer("pipeline")}
            aria-label={zh ? "流水线编排参数" : "Pipeline options"}
            title={zh ? "流水线编排参数（Profile / 字典 / AI 策略 / 工具开关）" : "Pipeline options"}
          >
            <IconSliders />
          </button>

          <button
            type="button"
            className="disc-icon-btn"
            onClick={() => void refresh()}
            aria-label={zh ? "刷新台账" : "Refresh"}
            title={zh ? "刷新台账" : "Refresh"}
          >
            <IconSync />
          </button>
        </div>
      </header>

      {/* Alerts & Missing Seed Warning */}
      {seedEntries.length === 0 && (
        <div className="alert-strip alert-error">
          {zh
            ? "当前项目尚无「公司/资产名 (organization)」或「泛域名 (domain_wildcard)」种子目标；请先在「资产范围」中添加后再启动自动发现。"
            : "This Program has no organization or domain_wildcard seed targets yet. Add one in Scope first."}
        </div>
      )}
      {error && (
        <div className="alert-strip alert-error row-between">
          <span>{error}</span>
          <button type="button" className="btn-ghost-xs" onClick={() => setError(null)} aria-label="Dismiss error">
            <IconX />
          </button>
        </div>
      )}
      {notice && (
        <div className="alert-strip alert-ok row-between">
          <span>{notice}</span>
          <span className="row" style={{ gap: 6 }}>
            {lastCreatedCaseId && onOpenCase && (
              <button
                type="button"
                className="btn btn-sm btn-primary mono"
                style={{ height: 24, padding: "0 9px", fontSize: 11.5 }}
                onClick={() => onOpenCase(lastCreatedCaseId, "exec")}
              >
                {zh ? `进入 ${lastCreatedCaseId} →` : `Open ${lastCreatedCaseId} →`}
              </button>
            )}
            <button
              type="button"
              className="btn-ghost-xs"
              onClick={() => {
                setNotice(null);
                setLastCreatedCaseId(null);
              }}
              aria-label="Dismiss notice"
            >
              <IconX />
            </button>
          </span>
        </div>
      )}

      {/* =================================================================== */}
      {/* 2. MUTUALLY-EXCLUSIVE ACTION DRAWERS (Only 1 open at a time)        */}
      {/* =================================================================== */}
      {activeDrawer === "triage" && (
        <section className="disc-drawer accent-sky">
          <div className="disc-drawer-head">
            <span className="disc-drawer-title">
              <IconSparkles />
              <span>
                {zh
                  ? "红队 AI 资产梳理与作战推荐（基于存量台账单轮精简研判 · 后台异步执行）"
                  : "Red-Team AI Asset Strategist (Single-Turn Curated Plan · Async)"}
              </span>
            </span>
            <button type="button" className="btn-ghost-xs" onClick={() => setActiveDrawer("none")}>
              <IconX />
            </button>
          </div>
          <div className="row" style={{ gap: 8, marginBottom: 10 }}>
            <input
              className="input input-compact"
              style={{ flex: "2 1 300px" }}
              placeholder={
                zh
                  ? "可选战术侧重点（例：重点找测试/预发与生产对照、AI 网关、API Key 管理或登录后台）"
                  : "Optional tactical focus (e.g. staging twins, AI gateways, SSO/OAuth)"
              }
              value={triageFocusNote}
              onChange={(e) => setTriageFocusNote(e.target.value)}
            />
            <select
              className="disc-select-sm"
              style={{ minWidth: 190 }}
              value={selectedProviderId}
              onChange={(e) => setSelectedProviderId(e.target.value)}
            >
              <option value="">{zh ? "默认模型 Provider" : "Default LLM Provider"}</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.default_model})
                </option>
              ))}
            </select>
          </div>
          <div className="row-between">
            <Switch
              checked={triageAutoAnnotate}
              onChange={setTriageAutoAnnotate}
              label={
                zh
                  ? "梳理后自动追加 [AI] 标签与作战备注（保留人工备注不覆盖）"
                  : "Auto-append [AI] tags & notes (preserves operator notes)"
              }
            />
            <button
              type="button"
              className="disc-btn-cta"
              disabled={busyTriage || triageRunning}
              onClick={() => void handleRunAiTriage()}
            >
              <IconSparkles />
              <span>
                {busyTriage || triageRunning
                  ? zh
                    ? "后台生成中…"
                    : "Generating…"
                  : zh
                    ? "开始红队梳理"
                    : "Run Red-Team Triage"}
              </span>
            </button>
          </div>
        </section>
      )}

      {activeDrawer === "pipeline" && (
        <section className="disc-drawer">
          <div className="disc-drawer-head">
            <span className="disc-drawer-title">
              <IconSliders />
              <span>{zh ? "本地工具链流水线参数" : "Local Discovery Pipeline Options"}</span>
            </span>
            <button type="button" className="btn-ghost-xs" onClick={() => setActiveDrawer("none")}>
              <IconX />
            </button>
          </div>
          <div className="row" style={{ gap: 10, marginBottom: 10 }}>
            <div className="form-field" style={{ minWidth: 155, marginBottom: 0 }}>
              <label>{zh ? "执行模式 (Profile)" : "Run Profile"}</label>
              <select
                className="select"
                value={runProfile}
                onChange={(e) => setRunProfile(e.target.value as DiscoveryRunProfile)}
              >
                <option value="full">{zh ? "全量发现 (full)" : "Full"}</option>
                <option value="incremental">{zh ? "增量发现 (incremental)" : "Incremental"}</option>
                <option value="reprobe_existing">
                  {zh ? "存量复测 (reprobe_existing)" : "Reprobe Existing"}
                </option>
              </select>
            </div>
            <div className="form-field" style={{ minWidth: 150, marginBottom: 0 }}>
              <label>{zh ? "DNS 爆破字典" : "DNS Wordlist"}</label>
              <select
                className="select"
                value={wordlistTier}
                onChange={(e) => setWordlistTier(e.target.value as WordlistTier)}
              >
                <option value="off">{zh ? "关闭 (off)" : "Off"}</option>
                <option value="quick">{zh ? "快速 (~5k quick)" : "Quick (~5k)"}</option>
                <option value="standard">{zh ? "标准 (~110k standard)" : "Standard (~110k)"}</option>
                <option value="deep">{zh ? "深度 (Assetnote)" : "Deep"}</option>
              </select>
            </div>
            <div className="form-field" style={{ minWidth: 175, marginBottom: 0 }}>
              <label>{zh ? "AI 介入策略" : "AI Mode"}</label>
              <select
                className="select"
                value={aiMode}
                onChange={(e) => setAiMode(e.target.value as DiscoveryAiMode)}
              >
                <option value="ai_on_delta">{zh ? "有增量再调 AI (默认)" : "AI on Delta"}</option>
                <option value="pipeline_only">
                  {zh ? "仅本地流水线 · 0 Token" : "Pipeline Only (0 Token)"}
                </option>
                <option value="always_ai">{zh ? "始终启用 AI 指挥官" : "Always AI Commander"}</option>
              </select>
            </div>
            {aiMode !== "pipeline_only" && (
              <div className="form-field" style={{ minWidth: 185, marginBottom: 0 }}>
                <label>{zh ? "模型服务商" : "LLM Provider"}</label>
                <select
                  className="select"
                  value={selectedProviderId}
                  onChange={(e) => setSelectedProviderId(e.target.value)}
                >
                  <option value="">{zh ? "默认（首个已配置）" : "Default"}</option>
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.default_model})
                    </option>
                  ))}
                </select>
              </div>
            )}
            <div className="form-field" style={{ width: 92, marginBottom: 0 }}>
              <label>{zh ? "限速 QPS" : "Rate QPS"}</label>
              <input
                type="number"
                className="input mono"
                min={1}
                max={500}
                value={localRateLimitQps}
                onChange={(e) => setLocalRateLimitQps(Number(e.target.value) || 50)}
              />
            </div>
            {aiMode !== "pipeline_only" && (
              <div className="form-field" style={{ width: 92, marginBottom: 0 }}>
                <label>{zh ? "AI 工具上限" : "AI Tools"}</label>
                <input
                  type="number"
                  className="input mono"
                  min={1}
                  max={200}
                  value={maxToolCalls}
                  onChange={(e) => setMaxToolCalls(Number(e.target.value) || 40)}
                />
              </div>
            )}
          </div>

          <div className="row" style={{ gap: 14, marginBottom: 8 }}>
            <Switch checked={allowDnsEnum} onChange={setAllowDnsEnum} label={zh ? "DNS 枚举/爆破" : "DNS enum"} />
            <Switch checked={allowHttpProbe} onChange={setAllowHttpProbe} label={zh ? "HTTP 存活/指纹" : "HTTP probe"} />
            <Switch checked={enableAlterx} onChange={setEnableAlterx} label="alterx" />
            <Switch checked={enableTlsx} onChange={setEnableTlsx} label="tlsx SAN" />
            <Switch checked={allowAltSources} onChange={setAllowAltSources} label={zh ? "多源被动回退" : "Alt OSINT"} />
            <Switch checked={allowMcpTools} onChange={setAllowMcpTools} label={zh ? "只读 MCP" : "MCP"} />
          </div>
          <div className="row" style={{ gap: 14, marginBottom: seedEntries.length > 1 ? 10 : 0 }}>
            <Switch checked={enablePortScan} onChange={setEnablePortScan} label="naabu 端口" />
            <Switch checked={enableKatana} onChange={setEnableKatana} label="katana 爬虫" />
            <Switch checked={enableGau} onChange={setEnableGau} label="gau 历史 URL" />
            <Switch checked={enableSpaJsHarvest} onChange={setEnableSpaJsHarvest} label={zh ? "SPA JS Chunk 提取" : "SPA JS Harvest"} />
            <Switch checked={enableExternalIntel} onChange={setEnableExternalIntel} label="FOFA / Hunter" />
            <Switch checked={autoScanVerifiedLive} onChange={setAutoScanVerifiedLive} label={zh ? "完成后自动拉起 Case" : "Auto-launch Case"} />
          </div>

          {seedEntries.length > 1 && (
            <div style={{ marginTop: 10, paddingTop: 10, borderTop: "1px solid var(--border-subtle)" }}>
              <div className="disc-meta-line" style={{ marginBottom: 6 }}>
                {zh ? "限定本次种子（留空则枚举全部 OSINT 种子）：" : "Scope seeds (blank = all OSINT seeds):"}
              </div>
              <div className="row" style={{ gap: 6 }}>
                {seedEntries.map(([key, spec]) => {
                  const active = selectedSeedKeys.includes(key);
                  return (
                    <button
                      key={key}
                      type="button"
                      className={`disc-pill-toggle mono ${active ? "active" : ""}`}
                      onClick={() => toggleSeedKey(key)}
                    >
                      {formatTargetLabel(spec)}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </section>
      )}

      {activeDrawer === "manual" && (
        <section className="disc-drawer">
          <div className="disc-drawer-head">
            <span className="disc-drawer-title">
              <IconPlus />
              <span>
                {zh
                  ? "手动 / 批量粘贴录入资产（最多 200 行，自动识别 URL/IP/域名，经全局拦截门控校验）"
                  : "Manual / Bulk Paste Asset Import (up to 200 lines)"}
              </span>
            </span>
            <button type="button" className="btn-ghost-xs" onClick={() => setActiveDrawer("none")}>
              <IconX />
            </button>
          </div>
          <textarea
            className="input mono"
            rows={4}
            style={{ width: "100%", fontSize: 12, lineHeight: 1.5, marginBottom: 8 }}
            placeholder={
              zh
                ? "每行一条（# 开头忽略）：\nhttps://portal.example.com\napi-stg.example.com\n203.0.113.10"
                : "One per line (# comments ignored):\nhttps://portal.example.com\napi-stg.example.com"
            }
            value={manualValue}
            onChange={(e) => setManualValue(e.target.value)}
          />
          <div className="row" style={{ gap: 8, marginBottom: 10 }}>
            <select
              className="disc-select-sm"
              style={{ width: 155 }}
              value={manualKind}
              onChange={(e) =>
                setManualKind(e.target.value as "domain" | "subdomain" | "url" | "ip")
              }
            >
              <option value="subdomain">{zh ? "默认: subdomain" : "Default: subdomain"}</option>
              <option value="domain">{zh ? "默认: domain" : "Default: domain"}</option>
              <option value="url">{zh ? "默认: url" : "Default: url"}</option>
              <option value="ip">{zh ? "默认: ip" : "Default: ip"}</option>
            </select>
            <input
              className="input input-compact"
              style={{ flex: "0 1 200px" }}
              placeholder={zh ? "标签（逗号分隔，如 sso,核心）" : "Tags (comma-separated)"}
              value={manualTags}
              onChange={(e) => setManualTags(e.target.value)}
            />
            <input
              className="input input-compact"
              style={{ flex: "1 1 240px" }}
              placeholder={zh ? "人工备注（将随 PT 扫描注入 RECON_STATE）" : "Operator notes"}
              value={manualNotes}
              onChange={(e) => setManualNotes(e.target.value)}
            />
          </div>
          <div className="row-between">
            <Switch
              checked={manualAutoApprove}
              onChange={setManualAutoApprove}
              label={zh ? "录入后立即批准加入 Program Scope" : "Auto-approve into Program Scope"}
            />
            <button
              type="button"
              className="disc-btn-cta"
              disabled={busyManualAdd}
              onClick={() => void handleManualAdd()}
            >
              {busyManualAdd ? (zh ? "录入中…" : "Adding…") : zh ? "确认录入" : "Add Asset"}
            </button>
          </div>
        </section>
      )}

      {activeDrawer === "external" && (
        <section className="disc-drawer">
          <div className="disc-drawer-head">
            <span className="disc-drawer-title">
              <IconCloud />
              <span>{zh ? "外部测绘导入（ScopeSentry / FOFA / Hunter）" : "External Asset Sync & Intel"}</span>
            </span>
            <button type="button" className="btn-ghost-xs" onClick={() => setActiveDrawer("none")}>
              <IconX />
            </button>
          </div>
          <div className="disc-two-col">
            <div className="disc-detail-box">
              <div className="row-between" style={{ marginBottom: 8 }}>
                <span className="disc-detail-heading" style={{ marginBottom: 0 }}>
                  ScopeSentry MCP
                </span>
                <button
                  type="button"
                  className="btn-ghost-xs"
                  onClick={() => void handleLoadScopeSentryCatalog()}
                >
                  {zh ? "拉取远端列表" : "Fetch Remote"}
                </button>
              </div>
              <div className="row" style={{ gap: 6, marginBottom: 8 }}>
                <select
                  className="disc-select-sm"
                  style={{ width: 96 }}
                  value={ssDimension}
                  onChange={(e) => setSsDimension(e.target.value as "project" | "task")}
                >
                  <option value="project">{zh ? "按项目" : "Project"}</option>
                  <option value="task">{zh ? "按任务" : "Task"}</option>
                </select>
                <input
                  className="input input-compact mono"
                  style={{ flex: 1, minWidth: 160 }}
                  placeholder={zh ? "项目/任务名（逗号分隔）" : "Project/task names"}
                  value={ssTargetsInput}
                  onChange={(e) => setSsTargetsInput(e.target.value)}
                />
              </div>
              <div className="row-between">
                <div className="row" style={{ gap: 10 }}>
                  <Switch checked={ssTypesSub} onChange={setSsTypesSub} label="subdomain" />
                  <Switch checked={ssTypesSvc} onChange={setSsTypesSvc} label="service" />
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busySsSync}
                  onClick={() => void handleScopeSentrySync()}
                >
                  {busySsSync ? (zh ? "同步中…" : "Syncing…") : zh ? "同步导入" : "Sync"}
                </button>
              </div>
              {ssCatalog.length > 0 && (
                <div className="row" style={{ gap: 4, marginTop: 8 }}>
                  {ssCatalog.slice(0, 16).map((name) => (
                    <button
                      key={name}
                      type="button"
                      className="disc-pill-toggle mono"
                      onClick={() =>
                        setSsTargetsInput((prev) => (prev.trim() ? `${prev}, ${name}` : name))
                      }
                    >
                      + {name}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="disc-detail-box">
              <div className="disc-detail-heading">FOFA / Hunter {zh ? "空间检索" : "Spatial Intel"}</div>
              <div className="row" style={{ gap: 6, marginBottom: 8 }}>
                <select
                  className="disc-select-sm"
                  style={{ width: 112 }}
                  value={intelSource}
                  onChange={(e) => setIntelSource(e.target.value as "fofa" | "hunter")}
                >
                  <option value="fofa">FOFA</option>
                  <option value="hunter">Hunter (鹰图)</option>
                </select>
                <input
                  className="input input-compact mono"
                  style={{ flex: 1, minWidth: 180 }}
                  placeholder={
                    intelSource === "fofa"
                      ? 'domain="example.com" && status_code="200"'
                      : 'domain.suffix="example.com"'
                  }
                  value={intelQuery}
                  onChange={(e) => setIntelQuery(e.target.value)}
                />
              </div>
              <div className="row-between">
                <span className="disc-meta-line" style={{ marginTop: 0 }}>
                  {zh ? "结果自动经全局拦截门控过滤入库" : "Results pass through Asset Intercept Gate"}
                </span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busyIntelImport}
                  onClick={() => void handleImportIntel()}
                >
                  {busyIntelImport ? (zh ? "导入中…" : "Importing…") : zh ? "查询并导入" : "Query & Import"}
                </button>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* =================================================================== */}
      {/* 3. LIVE BACKGROUND ACTIVITY BANNERS (Only while active)             */}
      {/* =================================================================== */}
      {runningId && (
        <div className="disc-live-banner discovery-active">
          <div className="row" style={{ gap: 8 }}>
            <span className="pulse-dot live" />
            <strong style={{ fontSize: 12.5 }}>
              {zh ? "资产发现流水线运行中" : "Discovery pipeline running"}
            </strong>
            <span className="badge mono">{runningId}</span>
          </div>
          <div className="row" style={{ gap: 6 }}>
            <button
              type="button"
              className="btn-ghost-xs"
              onClick={() => {
                setExpandedRunId(runningId);
                setActiveTab("ops");
              }}
            >
              {zh ? "查看实时阶段日志 →" : "Inspect live stages →"}
            </button>
            <button
              type="button"
              className="btn-ghost-xs"
              onClick={() => void handleCancel(runningId)}
            >
              {zh ? "取消" : "Cancel"}
            </button>
          </div>
        </div>
      )}

      {triageRunning && (
        <div className="disc-live-banner">
          <div className="row" style={{ gap: 8 }}>
            <span className="pulse-dot live" />
            <strong style={{ fontSize: 12.5 }}>
              {zh
                ? "红队 AI 策展官正在后台研判台账与生成推荐战役…"
                : "Red-Team AI Asset Strategist analyzing inventory in background…"}
            </strong>
            {triageStatus?.model && <span className="badge b-cyan mono">{triageStatus.model}</span>}
          </div>
          <span className="disc-meta-line mono" style={{ marginTop: 0 }}>
            {zh ? "每 2.5s 自动刷新，完成后自动切换至红队作战板" : "Auto-polling every 2.5s"}
          </span>
        </div>
      )}

      {!snap ? (
        <div className="disc-empty-state">
          <span className="disc-meta-line">{zh ? "正在加载资产台账…" : "Loading inventory…"}</span>
        </div>
      ) : (
        <>
          {/* =============================================================== */}
          {/* 5. INTERACTIVE 5-COLUMN KPI METRIC STRIP                        */}
          {/* =============================================================== */}
          <div className="disc-kpi-grid" role="region" aria-label={zh ? "核心资产指标" : "Inventory KPIs"}>
            <button
              type="button"
              className={`disc-kpi-card ${activeTab === "assets" && !hasActiveFilters ? "active" : ""}`}
              onClick={() => applyKpiSlice("all")}
            >
              <span className="disc-kpi-label">
                <span className="disc-kpi-dot" />
                {zh ? "台账总资产" : "Total Assets"}
              </span>
              <span className="disc-kpi-value">{snap.stats.total.toLocaleString()}</span>
              <span className="disc-kpi-sub">
                {zh
                  ? `已解析 ${snap.stats.resolved_count ?? 0} · 入 Scope ${approvedCount}`
                  : `${snap.stats.resolved_count ?? 0} DNS · ${approvedCount} approved`}
              </span>
            </button>

            <button
              type="button"
              className={`disc-kpi-card tone-emerald ${aliveOnly ? "active" : ""}`}
              onClick={() => applyKpiSlice("alive")}
            >
              <span className="disc-kpi-label">
                <span className="disc-kpi-dot emerald" />
                {zh ? "存活 Web" : "Alive Web"}
              </span>
              <span className="disc-kpi-value">{aliveTotal.toLocaleString()}</span>
              <span className="disc-kpi-sub">
                TLS {snap.stats.with_tls_count ?? 0} · Tech {snap.stats.with_tech_count ?? 0}
              </span>
            </button>

            <button
              type="button"
              className={`disc-kpi-card tone-sky ${hasEndpointsOnly ? "active" : ""}`}
              onClick={() => applyKpiSlice("endpoints")}
            >
              <span className="disc-kpi-label">
                <span className="disc-kpi-dot sky" />
                {zh ? "含 API 端点" : "API Surfaces"}
              </span>
              <span className="disc-kpi-value">
                {(snap.stats.with_endpoints_count ?? 0).toLocaleString()}
              </span>
              <span className="disc-kpi-sub">
                {(snap.stats.total_endpoints_count ?? 0).toLocaleString()}{" "}
                {zh ? "条预发现端点" : "endpoints"}
              </span>
            </button>

            <button
              type="button"
              className={`disc-kpi-card tone-amber ${tagFilter === "non_prod_env" ? "active" : ""}`}
              onClick={() => applyKpiSlice("non_prod")}
            >
              <span className="disc-kpi-label">
                <span className="disc-kpi-dot amber" />
                {zh ? "测试 / 影子环境" : "Non-Prod / Shadow"}
              </span>
              <span className="disc-kpi-value">
                {(snap.stats.non_prod_count ?? 0).toLocaleString()}
              </span>
              <span className="disc-kpi-sub">
                {shadowCount > 0
                  ? zh
                    ? `AI 识别 ${shadowCount} 组生产对照`
                    : `${shadowCount} prod shadow pairs`
                  : zh
                    ? "stg / ppe / pre / test"
                    : "stg / ppe / pre / test"}
              </span>
            </button>

            <button
              type="button"
              className={`disc-kpi-card tone-crimson ${
                tagFilter.includes("bucket") ||
                tagFilter.includes("takeover") ||
                tagFilter.includes("sourcemap")
                  ? "active"
                  : ""
              }`}
              onClick={() => applyKpiSlice("alerts")}
            >
              <span className="disc-kpi-label">
                <span className="disc-kpi-dot crimson" />
                {zh ? "高危线索 / 公有桶" : "Alerts & Buckets"}
              </span>
              <span className="disc-kpi-value">{alertTotal.toLocaleString()}</span>
              <span className="disc-kpi-sub">
                {zh
                  ? `公有桶 ${snap.stats.public_bucket_count ?? 0} · 接管 ${snap.stats.takeover_lead_count ?? 0} · 泄露 ${snap.stats.sourcemap_or_spec_count ?? 0}`
                  : `pub ${snap.stats.public_bucket_count ?? 0} · takeover ${snap.stats.takeover_lead_count ?? 0}`}
              </span>
            </button>
          </div>

          {/* =============================================================== */}
          {/* 6. SEGMENTED WORKSPACE SUB-TABS (Assets | Red-Team AI | Runs)   */}
          {/* =============================================================== */}
          <nav className="disc-subtabs-bar" aria-label={zh ? "资产发现子视图" : "Discovery workspace views"}>
            <div className="disc-subtabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "assets"}
                className={`disc-subtab ${activeTab === "assets" ? "active" : ""}`}
                onClick={() => setActiveTab("assets")}
              >
                <IconLayers />
                <span>{zh ? "资产台账" : "Inventory"}</span>
                <span className="disc-subtab-pill">
                  {totalFiltered !== snap.stats.total
                    ? `${totalFiltered}/${snap.stats.total}`
                    : snap.stats.total}
                </span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "triage"}
                className={`disc-subtab ${activeTab === "triage" ? "active" : ""}`}
                onClick={() => setActiveTab("triage")}
              >
                <IconSparkles />
                <span>{zh ? "红队 AI 作战板" : "Red-Team AI Board"}</span>
                {triageRunning ? (
                  <span className="disc-subtab-pill highlight">{zh ? "运行中" : "Running"}</span>
                ) : triageReport ? (
                  <span className="disc-subtab-pill highlight">
                    {campaignCount} {zh ? "战役" : "plans"}
                  </span>
                ) : (
                  <span className="disc-subtab-pill">{zh ? "未生成" : "Empty"}</span>
                )}
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "ops"}
                className={`disc-subtab ${activeTab === "ops" ? "active" : ""}`}
                onClick={() => setActiveTab("ops")}
              >
                <IconClock />
                <span>{zh ? "运行历史 & 巡检" : "Runs & Schedules"}</span>
                <span className="disc-subtab-pill">
                  {snap.runs.length}
                  {schedules.length > 0 ? ` · ${schedules.length} cron` : ""}
                </span>
              </button>
            </div>

            {selectedIdList.length > 0 && activeTab !== "assets" && (
              <div className="row" style={{ gap: 6, paddingBottom: 4 }}>
                <span className="disc-meta-line mono" style={{ marginTop: 0 }}>
                  {zh ? `已勾选 ${selectedIdList.length} 项` : `${selectedIdList.length} selected`}
                </span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busyLaunchScan || selectedScannableIds.length === 0}
                  onClick={() =>
                    openLaunchPanel(selectedScannableIds, {
                      labels: triageAssetLabels,
                      campaignTitle: zh ? "基于已勾选资产新建 Case" : "Selected Discovery Assets",
                    })
                  }
                >
                  {zh ? `+ 新建 Case (${selectedScannableIds.length})` : `+ New Case (${selectedScannableIds.length})`}
                </button>
                <button
                  type="button"
                  className="btn-ghost-xs"
                  onClick={() => setActiveTab("assets")}
                >
                  {zh ? "去台账处理" : "View in Inventory"}
                </button>
              </div>
            )}
          </nav>

          {/* =============================================================== */}
          {/* TAB 1: ASSET INVENTORY TABLE (Default, Immediate Above-the-Fold)*/}
          {/* =============================================================== */}
          {activeTab === "assets" && (
            <>
              {/* 1-Line Compact AI Brief Callout */}
              {triageReport && (
                <div className="disc-ai-callout">
                  <div className="disc-ai-callout-body">
                    <span className="badge b-cyan mono" style={{ flexShrink: 0 }}>
                      {zh ? "AI 研判" : "AI Brief"}
                    </span>
                    <span className="disc-ai-callout-text" title={triageReport.executive_brief}>
                      {triageReport.executive_brief}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn-ghost-xs"
                    style={{ flexShrink: 0, color: "#BAE6FD" }}
                    onClick={() => setActiveTab("triage")}
                  >
                    {zh
                      ? `打开作战板 (${campaignCount} 战役 · ${shadowCount} 影子对) →`
                      : `Open Board (${campaignCount} plans) →`}
                  </button>
                </div>
              )}

              <div className="disc-surface">
                {/* Unified Filter & Search Toolbar */}
                <div className="disc-toolbar">
                  <div className="disc-toolbar-row">
                    <div className="disc-search-wrap">
                      <span className="disc-search-icon">
                        <IconSearch />
                      </span>
                      <input
                        className="disc-search-input"
                        placeholder={
                          zh ? "搜索域名 / IP / 标题 / API 端点 / Favicon…" : "Search host, IP, title, endpoint…"
                        }
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                      />
                    </div>

                    <select
                      className="disc-select-sm"
                      value={lifecycleFilter}
                      onChange={(e) => {
                        setLifecycleFilter(e.target.value);
                        setCurrentPage(1);
                      }}
                      aria-label={zh ? "生命周期筛选" : "Filter lifecycle"}
                    >
                      <option value="all">{zh ? "全部状态" : "All states"}</option>
                      <option value="approved">approved ({approvedCount})</option>
                      <option value="verified">verified ({snap.stats.by_lifecycle?.verified ?? 0})</option>
                      <option value="verifying">verifying</option>
                      <option value="discovered">discovered</option>
                      <option value="rejected">rejected ({snap.stats.by_lifecycle?.rejected ?? 0})</option>
                      <option value="archived">archived</option>
                    </select>

                    <select
                      className="disc-select-sm"
                      value={reviewFlagFilter}
                      onChange={(e) => {
                        setReviewFlagFilter(e.target.value);
                        setCurrentPage(1);
                      }}
                      aria-label={zh ? "变化标记筛选" : "Filter change flag"}
                    >
                      <option value="all">{zh ? "全部变化" : "All flags"}</option>
                      <option value="new_in_latest_run">{zh ? "仅新增" : "New"}</option>
                      <option value="changed_since_review">{zh ? "高信号变化" : "Changed"}</option>
                      <option value="stale_offline">{zh ? "连续离线" : "Offline"}</option>
                      <option value="reviewed">{zh ? "已复核" : "Reviewed"}</option>
                    </select>

                    <select
                      className="disc-select-sm"
                      value={kindFilter}
                      onChange={(e) => {
                        setKindFilter(e.target.value);
                        setCurrentPage(1);
                      }}
                      aria-label={zh ? "资产类型筛选" : "Filter kind"}
                    >
                      <option value="all">{zh ? "全部类型" : "All kinds"}</option>
                      <option value="subdomain">subdomain</option>
                      <option value="domain">domain</option>
                      <option value="url">url</option>
                      <option value="ip">ip</option>
                    </select>

                    <select
                      className="disc-select-sm"
                      value={sortBy}
                      onChange={(e) => {
                        setSortBy(e.target.value);
                        setCurrentPage(1);
                      }}
                      aria-label={zh ? "排序方式" : "Sort order"}
                    >
                      <option value="priority">{zh ? "排序: 攻防价值" : "Sort: Priority"}</option>
                      <option value="endpoints">{zh ? "排序: API 端点最多" : "Sort: Endpoints"}</option>
                      <option value="last_seen">{zh ? "排序: 最新发现" : "Sort: Last seen"}</option>
                      <option value="value">{zh ? "排序: 名称 A-Z" : "Sort: Name"}</option>
                    </select>

                    {/* Export Dropdown */}
                    <div className="disc-dropdown" ref={exportMenuRef} style={{ marginLeft: "auto" }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyExport || totalFiltered === 0}
                        onClick={() => setShowExportMenu((v) => !v)}
                      >
                        <IconDownload />
                        <span>{busyExport ? (zh ? "导出中…" : "Exporting…") : zh ? "导出" : "Export"}</span>
                      </button>
                      {showExportMenu && (
                        <div className="disc-dropdown-menu" role="menu">
                          <button
                            type="button"
                            className="disc-dropdown-item"
                            onClick={() => void handleExport("csv")}
                          >
                            <span>CSV {zh ? "台账表格" : "Table"}</span>
                            <span className="mono muted">.csv</span>
                          </button>
                          <button
                            type="button"
                            className="disc-dropdown-item"
                            onClick={() => void handleExport("urls")}
                          >
                            <span>{zh ? "存活 URL 列表" : "Alive URLs"}</span>
                            <span className="mono muted">.txt</span>
                          </button>
                          <button
                            type="button"
                            className="disc-dropdown-item"
                            onClick={() => void handleExport("endpoints")}
                          >
                            <span>{zh ? "预发现 API 端点" : "API Endpoints"}</span>
                            <span className="mono muted">.txt</span>
                          </button>
                          <button
                            type="button"
                            className="disc-dropdown-item"
                            onClick={() => void handleExport("hosts")}
                          >
                            <span>{zh ? "纯主机名列表" : "Hostnames"}</span>
                            <span className="mono muted">.txt</span>
                          </button>
                          <button
                            type="button"
                            className="disc-dropdown-item"
                            onClick={() => void handleExport("json")}
                          >
                            <span>JSON {zh ? "完整结构" : "Full"}</span>
                            <span className="mono muted">.json</span>
                          </button>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Quick Signal Toggle Pills */}
                  <div className="disc-toolbar-row">
                    <button
                      type="button"
                      className={`disc-pill-toggle ${aliveOnly ? "active" : ""}`}
                      onClick={() => {
                        setAliveOnly((v) => !v);
                        setCurrentPage(1);
                      }}
                    >
                      {zh ? `仅存活 (${aliveTotal})` : `Alive (${aliveTotal})`}
                    </button>
                    <button
                      type="button"
                      className={`disc-pill-toggle ${hasEndpointsOnly ? "active" : ""}`}
                      onClick={() => {
                        setHasEndpointsOnly((v) => !v);
                        setCurrentPage(1);
                      }}
                    >
                      {zh
                        ? `含端点 (${snap.stats.with_endpoints_count ?? 0})`
                        : `With APIs (${snap.stats.with_endpoints_count ?? 0})`}
                    </button>
                    <button
                      type="button"
                      className={`disc-pill-toggle ${resolvedOnly ? "active" : ""}`}
                      onClick={() => {
                        setResolvedOnly((v) => !v);
                        setCurrentPage(1);
                      }}
                    >
                      {zh ? "仅已解析 IP" : "Resolved DNS"}
                    </button>
                    {(snap.stats.cloud_bucket_count ?? 0) > 0 && (
                      <button
                        type="button"
                        className={`disc-pill-toggle ${hideBuckets ? "active" : ""}`}
                        onClick={() => {
                          setHideBuckets((v) => !v);
                          setCurrentPage(1);
                        }}
                      >
                        {zh
                          ? `隐藏存储桶 (${snap.stats.cloud_bucket_count})`
                          : `Hide Buckets (${snap.stats.cloud_bucket_count})`}
                      </button>
                    )}
                    <button
                      type="button"
                      className={`disc-pill-toggle ${groupByFingerprint ? "active" : ""}`}
                      onClick={() => {
                        setGroupByFingerprint((v) => !v);
                        setExpandedGroups({});
                      }}
                    >
                      {zh ? "按指纹折叠" : "Group Similar"}
                    </button>
                    <button
                      type="button"
                      className={`disc-pill-toggle ${tagFilter === "app_error_400,app_error_500" ? "active" : ""}`}
                      onClick={() => {
                        setTagFilter((prev) =>
                          prev === "app_error_400,app_error_500" ? "" : "app_error_400,app_error_500"
                        );
                        setCurrentPage(1);
                      }}
                    >
                      {zh ? "400/500 应用入口" : "400/500 Apps"}
                    </button>
                    {(snap.stats.public_listable_bucket_count ?? 0) > 0 && (
                      <button
                        type="button"
                        className={`disc-pill-toggle danger ${tagFilter === "public_listable_bucket" ? "active" : ""}`}
                        onClick={() => {
                          setTagFilter((prev) =>
                            prev === "public_listable_bucket" ? "" : "public_listable_bucket"
                          );
                          setCurrentPage(1);
                        }}
                      >
                        {zh
                          ? `可列目录桶 (${snap.stats.public_listable_bucket_count})`
                          : `Listable Buckets (${snap.stats.public_listable_bucket_count})`}
                      </button>
                    )}
                    {(snap.stats.takeover_lead_count ?? 0) > 0 && (
                      <button
                        type="button"
                        className={`disc-pill-toggle warn ${tagFilter === "takeover_lead,bucket_404_takeover_lead" ? "active" : ""}`}
                        onClick={() => {
                          setTagFilter((prev) =>
                            prev === "takeover_lead,bucket_404_takeover_lead"
                              ? ""
                              : "takeover_lead,bucket_404_takeover_lead"
                          );
                          setCurrentPage(1);
                        }}
                      >
                        {zh
                          ? `接管线索 (${snap.stats.takeover_lead_count})`
                          : `Takeover (${snap.stats.takeover_lead_count})`}
                      </button>
                    )}
                    {(snap.stats.sourcemap_or_spec_count ?? 0) > 0 && (
                      <button
                        type="button"
                        className={`disc-pill-toggle ${tagFilter === "sourcemap_exposed,openapi_exposed,oidc_discovered" ? "active" : ""}`}
                        onClick={() => {
                          setTagFilter((prev) =>
                            prev === "sourcemap_exposed,openapi_exposed,oidc_discovered"
                              ? ""
                              : "sourcemap_exposed,openapi_exposed,oidc_discovered"
                          );
                          setCurrentPage(1);
                        }}
                      >
                        {zh
                          ? `SourceMap/OpenAPI (${snap.stats.sourcemap_or_spec_count})`
                          : `Specs/Maps (${snap.stats.sourcemap_or_spec_count})`}
                      </button>
                    )}
                    {tagFilter && (
                      <button
                        type="button"
                        className="disc-pill-toggle active mono"
                        onClick={() => {
                          setTagFilter("");
                          setCurrentPage(1);
                        }}
                      >
                        #{tagFilter} ×
                      </button>
                    )}
                    {hasActiveFilters && (
                      <button
                        type="button"
                        className="btn-ghost-xs"
                        style={{ marginLeft: "auto" }}
                        onClick={resetAllFilters}
                      >
                        {zh ? "重置全部筛选" : "Reset filters"}
                      </button>
                    )}
                  </div>

                  {/* Compact Root-Domain Strip */}
                  {topRootDomains.length > 1 && (
                    <div className="disc-root-strip">
                      <span className="disc-root-label">{zh ? "根域:" : "Roots:"}</span>
                      <button
                        type="button"
                        className={`disc-pill-toggle mono ${!rootDomainFilter ? "active" : ""}`}
                        onClick={() => {
                          setRootDomainFilter("");
                          setCurrentPage(1);
                        }}
                      >
                        {zh ? "全部" : "All"}
                      </button>
                      {topRootDomains.map(([rd, cnt]) => (
                        <button
                          key={rd}
                          type="button"
                          className={`disc-pill-toggle mono ${rootDomainFilter === rd ? "active" : ""}`}
                          onClick={() => {
                            setRootDomainFilter((prev) => (prev === rd ? "" : rd));
                            setCurrentPage(1);
                          }}
                        >
                          {rd} ({cnt})
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {/* Contextual Selection Bar (Only shown when items are selected!) */}
                {selectedIdList.length > 0 && (
                  <div className="disc-selection-bar">
                    <div className="row" style={{ gap: 8 }}>
                      <span className="disc-selection-count">
                        {zh ? `已选 ${selectedIdList.length} 项` : `${selectedIdList.length} selected`}
                      </span>
                      <button
                        type="button"
                        className="disc-btn-cta"
                        style={{ height: 26, padding: "0 10px" }}
                        disabled={busyLaunchScan || selectedScannableIds.length === 0}
                        onClick={() =>
                          openLaunchPanel(selectedScannableIds, {
                            labels: triageAssetLabels,
                            campaignTitle: zh ? "基于台账已选资产新建 Case" : "Selected Inventory Assets",
                          })
                        }
                      >
                        <IconTarget />
                        <span>
                          {busyLaunchScan
                            ? zh
                              ? "创建中…"
                              : "Creating…"
                            : zh
                              ? `+ 新建 Case (${selectedScannableIds.length})`
                              : `+ New Case (${selectedScannableIds.length})`}
                        </span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyBatch || selectedScannableIds.length === 0}
                        onClick={() => void handleBatchDecision("approve")}
                      >
                        {zh
                          ? `入 Scope (${selectedScannableIds.length})`
                          : `Approve (${selectedScannableIds.length})`}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyBatch}
                        onClick={() => void handleMarkReviewed(selectedIdList)}
                      >
                        {zh ? "标已审" : "Reviewed"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyBatch}
                        onClick={() => void handleBatchDecision("reject")}
                      >
                        {zh ? "批量排除" : "Reject"}
                      </button>
                      {selectedRestorableIds.length > 0 && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busyBatch}
                          onClick={() => void handleBatchDecision("restore")}
                        >
                          {zh
                            ? `恢复 (${selectedRestorableIds.length})`
                            : `Restore (${selectedRestorableIds.length})`}
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn-ghost-xs"
                        onClick={() => setSelectedIds({})}
                      >
                        {zh ? "清空" : "Clear"}
                      </button>
                    </div>
                    <Switch
                      checked={asWildcard}
                      onChange={setAsWildcard}
                      label={zh ? "按 *.sub 入 Scope" : "Approve as *.sub"}
                    />
                  </div>
                )}

                {/* Main Inventory Table */}
                {pageAssets.length === 0 ? (
                  <div style={{ padding: "32px 16px", textAlign: "center" }}>
                    <p className="panel-subnote" style={{ marginBottom: 10 }}>
                      {snap.stats.total === 0
                        ? zh
                          ? "台账暂无资产。点击右上角「启动发现」或「外部导入」开始测绘。"
                          : "No assets yet. Start discovery or import from external sources."
                        : zh
                          ? "当前筛选条件下无匹配资产。"
                          : "No assets match the current filters."}
                    </p>
                    {hasActiveFilters && (
                      <button type="button" className="btn btn-sm" onClick={resetAllFilters}>
                        {zh ? "清除筛选条件" : "Clear Filters"}
                      </button>
                    )}
                  </div>
                ) : (
                  <>
                    <div className="table-wrap">
                      <table className="disc-table">
                        <thead>
                          <tr>
                            <th style={{ width: 32 }}>
                              <input
                                type="checkbox"
                                checked={allVisibleSelected}
                                onChange={toggleSelectAllVisible}
                                aria-label={zh ? "全选当前页" : "Select all visible"}
                              />
                            </th>
                            <th style={{ minWidth: 260 }}>{zh ? "资产 & 标签" : "Asset & Signals"}</th>
                            <th style={{ minWidth: 190 }}>{zh ? "存活 & 指纹" : "Liveness & Stack"}</th>
                            <th style={{ minWidth: 165 }}>{zh ? "端点 & 状态" : "Endpoints & State"}</th>
                            <th style={{ width: 205, textAlign: "right" }}>{zh ? "操作" : "Actions"}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {groupedPageAssets.flatMap((group) => {
                            const groupOpen = Boolean(expandedGroups[group.key]);
                            const visibleItems =
                              groupByFingerprint && group.siblings.length > 0 && !groupOpen
                                ? [group.rep]
                                : [group.rep, ...group.siblings];
                            return visibleItems.map((asset, idxInGroup) => {
                              const isRepWithSiblings =
                                groupByFingerprint && idxInGroup === 0 && group.siblings.length > 0;
                              const isChildSibling = groupByFingerprint && idxInGroup > 0;
                              const backed = hasBackedObservation(asset);
                              const checked = Boolean(selectedIds[asset.id]);
                              const rfBadge = reviewFlagBadge(asset.review_flag, zh);
                              const canApprove =
                                asset.lifecycle !== "approved" &&
                                asset.lifecycle !== "rejected" &&
                                asset.lifecycle !== "archived";
                              const canRestore =
                                asset.lifecycle === "rejected" || asset.lifecycle === "archived";
                              const canRevoke =
                                asset.lifecycle === "approved" || Boolean(asset.promoted_to_scope);
                              const canScan =
                                asset.lifecycle !== "rejected" && asset.lifecycle !== "archived";
                              const expanded = expandedAssetId === asset.id;
                              const epCount = asset.discovered_endpoints?.length ?? 0;
                              const histCount = asset.review_history?.length ?? 0;
                              const openHref =
                                asset.liveness?.url ||
                                (asset.kind === "url" ? asset.value : null);

                              return (
                                <Fragment key={asset.id}>
                                  <tr
                                    className={`${checked ? "is-selected" : ""} ${isChildSibling ? "is-sibling" : ""}`}
                                  >
                                    <td>
                                      <input
                                        type="checkbox"
                                        checked={checked}
                                        onChange={() => toggleSelectAsset(asset.id)}
                                        aria-label={asset.value}
                                      />
                                    </td>

                                    {/* Col 1: Host, Kind, Tags, Note, Linked Case */}
                                    <td style={isChildSibling ? { paddingLeft: 24 } : undefined}>
                                      <div className="disc-host-row">
                                        {isChildSibling && (
                                          <span className="muted mono">└</span>
                                        )}
                                        <span className="disc-host-name">{asset.value}</span>
                                        {openHref && (
                                          <a
                                            href={openHref}
                                            target="_blank"
                                            rel="noreferrer noopener"
                                            className="disc-ext-link"
                                            title={openHref}
                                            aria-label={`Open ${openHref}`}
                                          >
                                            <IconExternal />
                                          </a>
                                        )}
                                        <span className="badge">{asset.kind}</span>
                                        {isRepWithSiblings && (
                                          <button
                                            type="button"
                                            className="btn-ghost-xs mono"
                                            onClick={() =>
                                              setExpandedGroups((prev) => ({
                                                ...prev,
                                                [group.key]: !prev[group.key],
                                              }))
                                            }
                                          >
                                            {groupOpen
                                              ? zh
                                                ? `▾ 收起 ${group.siblings.length + 1}`
                                                : `▾ Hide ${group.siblings.length + 1}`
                                              : zh
                                                ? `▸ ×${group.siblings.length + 1} 同指纹`
                                                : `▸ ×${group.siblings.length + 1} similar`}
                                          </button>
                                        )}
                                      </div>

                                      {(asset.root_domain && asset.root_domain !== asset.value) ||
                                      asset.tls_org ? (
                                        <div className="disc-meta-line mono">
                                          {asset.root_domain && asset.root_domain !== asset.value
                                            ? asset.root_domain
                                            : ""}
                                          {asset.root_domain &&
                                          asset.root_domain !== asset.value &&
                                          asset.tls_org
                                            ? " · "
                                            : ""}
                                          {asset.tls_org ? `TLS: ${asset.tls_org}` : ""}
                                        </div>
                                      ) : null}

                                      {(asset.tags?.length ?? 0) > 0 && (
                                        <div className="row" style={{ gap: 4, marginTop: 4 }}>
                                          {asset.tags!.slice(0, 6).map((tg) => {
                                            const tagCls =
                                              tg === "public_listable_bucket" ||
                                              tg === "takeover_lead" ||
                                              tg === "bucket_404_takeover_lead"
                                                ? "badge b-red"
                                                : tg === "sourcemap_exposed" ||
                                                    tg === "openapi_exposed" ||
                                                    tg === "oidc_discovered"
                                                  ? "badge b-cyan"
                                                  : "badge b-amber";
                                            return (
                                              <button
                                                key={tg}
                                                type="button"
                                                className={tagCls}
                                                style={{ cursor: "pointer", border: "none" }}
                                                onClick={() => {
                                                  setTagFilter((prev) => (prev === tg ? "" : tg));
                                                  setCurrentPage(1);
                                                }}
                                                title={zh ? `按 #${tg} 筛选` : `Filter by #${tg}`}
                                              >
                                                #{tg}
                                              </button>
                                            );
                                          })}
                                          {asset.tags!.length > 6 && (
                                            <span className="badge mono">+{asset.tags!.length - 6}</span>
                                          )}
                                        </div>
                                      )}

                                      {asset.notes && (
                                        <div className="disc-note-preview disc-clamp-2" title={asset.notes}>
                                          {asset.notes}
                                        </div>
                                      )}

                                      {(asset.linked_case_ids?.length ?? 0) > 0 && (
                                        <div className="row" style={{ gap: 4, marginTop: 5 }}>
                                          {asset.linked_case_ids!.map((cid) => {
                                            const cs = snap?.case_summaries?.[cid];
                                            const hasFindings = (cs?.findings_total ?? 0) > 0;
                                            return (
                                              <button
                                                key={cid}
                                                type="button"
                                                className={`btn-ghost-xs mono ${hasFindings ? "b-green" : ""}`}
                                                onClick={() =>
                                                  onOpenCase?.(cid, hasFindings ? "findings" : "exec")
                                                }
                                                title={cs?.objective || cid}
                                              >
                                                Case: {cid}
                                                {cs
                                                  ? ` · ${cs.findings_verified}/${cs.findings_total} ${zh ? "漏洞" : "vulns"}`
                                                  : ""}
                                              </button>
                                            );
                                          })}
                                        </div>
                                      )}
                                    </td>

                                    {/* Col 2: Liveness, Title, Tech, CDN, Ports */}
                                    <td>
                                      <div className="row" style={{ gap: 5 }}>
                                        {asset.liveness?.probed ? (
                                          <span
                                            className={httpStatusToneClass(
                                              asset.liveness.status,
                                              Boolean(asset.liveness.alive)
                                            )}
                                          >
                                            {asset.liveness.status ??
                                              (asset.liveness.alive ? "alive" : "down")}
                                          </span>
                                        ) : (
                                          <span className="disc-status-pill s-down">unprobed</span>
                                        )}
                                        {asset.waf_or_cdn && (
                                          <span className="badge b-muted mono">
                                            {asset.waf_or_cdn}
                                          </span>
                                        )}
                                        {(asset.open_ports?.length ?? 0) > 0 && (
                                          <span className="badge b-cyan mono">
                                            :{asset.open_ports!.slice(0, 4).join(",")}
                                          </span>
                                        )}
                                      </div>

                                      {asset.liveness?.title && (
                                        <div
                                          className="disc-meta-line disc-clamp-2"
                                          style={{ color: "var(--text-secondary)" }}
                                          title={asset.liveness.title}
                                        >
                                          {asset.liveness.title}
                                        </div>
                                      )}

                                      {((asset.tech?.length ?? 0) > 0 || asset.liveness?.server) && (
                                        <div className="disc-meta-line mono">
                                          {[
                                            asset.liveness?.server,
                                            ...(asset.tech || []).slice(0, 4),
                                          ]
                                            .filter(Boolean)
                                            .join(" · ")}
                                        </div>
                                      )}

                                      {asset.dns &&
                                        ((asset.dns.ips?.length ?? 0) > 0 || asset.dns.cname) && (
                                          <div
                                            className="disc-meta-line mono"
                                            style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                                            title={`${(asset.dns.ips || []).join(", ")}${asset.dns.cname ? ` -> ${asset.dns.cname}` : ""}`}
                                          >
                                            {asset.dns.ips && asset.dns.ips.length > 0
                                              ? asset.dns.ips.slice(0, 2).join(", ")
                                              : ""}
                                            {asset.dns.cname ? ` → ${asset.dns.cname}` : ""}
                                          </div>
                                        )}
                                    </td>

                                    {/* Col 3: Endpoints, Lifecycle, Flags, Observation */}
                                    <td>
                                      <div className="row" style={{ gap: 4 }}>
                                        <span className={lifecycleBadgeClass(asset.lifecycle)}>
                                          {asset.lifecycle}
                                        </span>
                                        {rfBadge && <span className={rfBadge.cls}>{rfBadge.label}</span>}
                                        {backed ? (
                                          <span className="badge b-green" title={zh ? "有真实观测证据背书" : "Observation-backed"}>
                                            {zh ? "实测" : "obs"}
                                          </span>
                                        ) : (
                                          <span className="badge b-amber">{zh ? "待核" : "unv"}</span>
                                        )}
                                      </div>

                                      <div className="row" style={{ gap: 6, marginTop: 6 }}>
                                        <button
                                          type="button"
                                          className={`disc-pill-toggle mono ${expanded ? "active" : ""}`}
                                          style={{ height: 22, fontSize: 11 }}
                                          onClick={() => toggleExpandAsset(asset)}
                                        >
                                          <IconChevron open={expanded} />
                                          <span>
                                            {epCount > 0
                                              ? `${epCount} ${zh ? "端点" : "ep"}`
                                              : zh
                                                ? "详情 / 备注"
                                                : "Details"}
                                            {histCount > 0 ? ` · ${histCount}` : ""}
                                          </span>
                                        </button>
                                      </div>
                                    </td>

                                    {/* Col 4: Row Actions */}
                                    <td className="td-nowrap" style={{ textAlign: "right" }}>
                                      <div className="row" style={{ gap: 4, justifyContent: "flex-end", flexWrap: "nowrap" }}>
                                        {canScan && (
                                          <button
                                            type="button"
                                            className="btn btn-sm"
                                            disabled={busyLaunchScan}
                                            onClick={() =>
                                              openLaunchPanel([asset.id], {
                                                labels: { [asset.id]: asset.value },
                                                campaignTitle: asset.value,
                                              })
                                            }
                                          >
                                            {zh ? "建案扫描" : "New Case"}
                                          </button>
                                        )}
                                        {canApprove && (
                                          <>
                                            <button
                                              type="button"
                                              className="btn-ghost-xs"
                                              disabled={busyAsset === asset.id}
                                              onClick={() => void handleDecision(asset.id, "approve")}
                                            >
                                              {zh ? "入 Scope" : "Approve"}
                                            </button>
                                            <button
                                              type="button"
                                              className="btn-ghost-xs"
                                              disabled={busyAsset === asset.id}
                                              onClick={() => void handleDecision(asset.id, "reject")}
                                            >
                                              {zh ? "排除" : "Reject"}
                                            </button>
                                          </>
                                        )}
                                        {canRevoke && (
                                          <button
                                            type="button"
                                            className="btn-ghost-xs"
                                            disabled={busyAsset === asset.id}
                                            onClick={() =>
                                              void handleDecision(asset.id, "revoke_scope")
                                            }
                                          >
                                            {zh ? "撤出" : "Revoke"}
                                          </button>
                                        )}
                                        {canRestore && (
                                          <button
                                            type="button"
                                            className="btn btn-sm"
                                            disabled={busyAsset === asset.id}
                                            onClick={() => void handleDecision(asset.id, "restore")}
                                          >
                                            {zh ? "恢复" : "Restore"}
                                          </button>
                                        )}
                                      </div>
                                    </td>
                                  </tr>

                                  {/* Expanded Structured 2-Column Asset Inspector */}
                                  {expanded && (
                                    <tr>
                                      <td colSpan={5} className="disc-detail-cell">
                                        <div className="disc-detail-grid">
                                          <div className="disc-detail-box">
                                            <div className="disc-detail-heading">
                                              {zh
                                                ? "人工备注与标签（发起 PT 时自动注入 RECON_STATE）"
                                                : "Operator Notes & Tags"}
                                            </div>
                                            <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                                              <input
                                                className="input input-compact"
                                                placeholder={zh ? "标签（逗号分隔，如 sso,核心）" : "Tags (comma-separated)"}
                                                value={editTags}
                                                onChange={(e) => setEditTags(e.target.value)}
                                              />
                                              <textarea
                                                className="input"
                                                rows={3}
                                                style={{ fontSize: 12, lineHeight: 1.45 }}
                                                placeholder={
                                                  zh ? "记录测试线索、账号入口或业务归属备注…" : "Triage notes or business context…"
                                                }
                                                value={editNotes}
                                                onChange={(e) => setEditNotes(e.target.value)}
                                              />
                                              <div className="row-between">
                                                <span className="disc-meta-line mono" style={{ marginTop: 0 }}>
                                                  {asset.favicon_mmh3 ? `favicon:${asset.favicon_mmh3}` : ""}
                                                </span>
                                                <button
                                                  type="button"
                                                  className="btn btn-sm btn-primary"
                                                  disabled={busyMetaSave}
                                                  onClick={() => void handleSaveAssetMetadata(asset.id)}
                                                >
                                                  {busyMetaSave ? (zh ? "保存中…" : "Saving…") : zh ? "保存备注/标签" : "Save"}
                                                </button>
                                              </div>
                                            </div>

                                            {asset.attribution.length > 0 && (
                                              <div style={{ marginTop: 10, paddingTop: 8, borderTop: "1px solid var(--border-subtle)" }}>
                                                <div className="disc-detail-heading">
                                                  {zh ? "归属观测证据" : "Attribution Evidence"}
                                                </div>
                                                {asset.attribution.slice(0, 4).map((ev, i) => (
                                                  <div key={i} className="disc-meta-line mono">
                                                    [{ev.kind}] {ev.summary}
                                                  </div>
                                                ))}
                                              </div>
                                            )}

                                            {histCount > 0 && (
                                              <div style={{ marginTop: 10, paddingTop: 8, borderTop: "1px solid var(--border-subtle)" }}>
                                                <div className="disc-detail-heading">
                                                  {zh ? "可逆审核历史" : "Audit Trail"}
                                                </div>
                                                {asset.review_history!.map((ev, hidx) => (
                                                  <div key={hidx} className="disc-meta-line mono">
                                                    [{formatCompactTs(ev.timestamp_ms)}] {ev.actor} →{" "}
                                                    {ev.action} ({ev.from_lifecycle} → {ev.to_lifecycle})
                                                    {ev.reason ? ` · ${ev.reason}` : ""}
                                                  </div>
                                                ))}
                                              </div>
                                            )}
                                          </div>

                                          <div className="disc-detail-box">
                                            <div className="disc-detail-heading">
                                              {zh
                                                ? `预发现 API / Web 端点 (${epCount})`
                                                : `Discovered Endpoints (${epCount})`}
                                            </div>
                                            {epCount === 0 ? (
                                              <div className="disc-meta-line">
                                                {zh ? "暂未采集到 API 端点。" : "No discovered endpoints yet."}
                                              </div>
                                            ) : (
                                              <div
                                                className="mono"
                                                style={{
                                                  maxHeight: 190,
                                                  overflowY: "auto",
                                                  display: "flex",
                                                  flexWrap: "wrap",
                                                  gap: 5,
                                                }}
                                              >
                                                {asset.discovered_endpoints!.map((ep) => (
                                                  <span key={ep} className="badge mono">
                                                    {ep}
                                                  </span>
                                                ))}
                                              </div>
                                            )}

                                            {(asset.tls_sans?.length ?? 0) > 0 && (
                                              <div style={{ marginTop: 10, paddingTop: 8, borderTop: "1px solid var(--border-subtle)" }}>
                                                <div className="disc-detail-heading">
                                                  TLS SANs ({asset.tls_sans!.length})
                                                </div>
                                                <div
                                                  className="row mono"
                                                  style={{ gap: 4, maxHeight: 110, overflowY: "auto" }}
                                                >
                                                  {asset.tls_sans!.map((san) => (
                                                    <span key={san} className="badge mono">
                                                      {san}
                                                    </span>
                                                  ))}
                                                </div>
                                              </div>
                                            )}
                                          </div>
                                        </div>
                                      </td>
                                    </tr>
                                  )}
                                </Fragment>
                              );
                            });
                          })}
                        </tbody>
                      </table>
                    </div>

                    {/* Server-Side Pagination */}
                    {totalPages > 1 && (
                      <div className="disc-pagination">
                        <span className="disc-meta-line mono" style={{ marginTop: 0 }}>
                          {zh
                            ? `第 ${currentPage} / ${totalPages} 页 · 共 ${totalFiltered.toLocaleString()} 条`
                            : `Page ${currentPage} / ${totalPages} · ${totalFiltered.toLocaleString()} total`}
                        </span>
                        <span className="row" style={{ gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={currentPage <= 1}
                            onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                          >
                            {zh ? "上一页" : "Prev"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={currentPage >= totalPages}
                            onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                          >
                            {zh ? "下一页" : "Next"}
                          </button>
                        </span>
                      </div>
                    )}
                  </>
                )}
              </div>
            </>
          )}

          {/* =============================================================== */}
          {/* TAB 2: DEDICATED RED-TEAM AI STRATEGY BOARD                     */}
          {/* =============================================================== */}
          {activeTab === "triage" && (
            <>
              {!triageReport ? (
                <div className="disc-empty-state">
                  <IconSparkles />
                  <strong style={{ fontSize: 14 }}>
                    {zh ? "尚未生成红队 AI 作战梳理报告" : "No Red-Team AI Triage Report Yet"}
                  </strong>
                  <p className="panel-subnote" style={{ maxWidth: 480, marginBottom: 4 }}>
                    {zh
                      ? "由红队 AI 策展官对当前存量资产台账做单轮精简研判（约 15k Token），自动提炼 P0/P1/P2 渗透战役、生产⇄影子对照、攻击面分层与一键边界降噪。"
                      : "Analyze existing inventory in a single compact turn to produce P0/P1/P2 PT campaigns, prod-shadow pairs, attack-surface clusters, and safe noise exclusions."}
                  </p>
                  <button
                    type="button"
                    className="disc-btn-cta"
                    disabled={busyTriage || triageRunning || snap.stats.total === 0}
                    onClick={() => toggleDrawer("triage")}
                  >
                    <IconSparkles />
                    <span>{zh ? "立即生成红队梳理与推荐" : "Generate Red-Team Strategy"}</span>
                  </button>
                </div>
              ) : (
                <>
                  {/* Hero Executive Brief */}
                  <section className="disc-triage-hero">
                    <div className="row-between">
                      <div className="row" style={{ gap: 8 }}>
                        <strong style={{ fontSize: 14 }}>
                          {zh ? "红队作战总览与核心突破口" : "Red-Team Executive Strategy Brief"}
                        </strong>
                        <span className="badge b-cyan mono">
                          {triageReport.model || "AI"} ·{" "}
                          {(triageReport.input_tokens + triageReport.output_tokens).toLocaleString()}{" "}
                          tok
                        </span>
                        <span className="disc-meta-line mono" style={{ marginTop: 0 }}>
                          {formatCompactTs(triageReport.generated_at_ms)}
                          {(triageReport.auto_annotated_count ?? 0) > 0
                            ? zh
                              ? ` · 已追加 ${triageReport.auto_annotated_count} 条 [AI] 标注`
                              : ` · ${triageReport.auto_annotated_count} [AI] notes`
                            : ""}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyTriage || triageRunning}
                        onClick={() => toggleDrawer("triage")}
                      >
                        <IconSparkles />
                        <span>{triageRunning ? (zh ? "梳理中…" : "Triaging…") : zh ? "重新梳理" : "Re-run"}</span>
                      </button>
                    </div>
                    <div className="disc-triage-brief">{triageReport.executive_brief}</div>
                  </section>

                  {/* Recommended Campaigns (2-col Bento Cards) */}
                  {(triageReport.recommended_campaigns?.length ?? 0) > 0 && (
                    <section>
                      <div className="disc-section-head">
                        <h4 className="disc-section-title">
                          <IconTarget />
                          <span>
                            {zh
                              ? `推荐渗透战役 (${triageReport.recommended_campaigns!.length})`
                              : `Recommended PT Campaigns (${triageReport.recommended_campaigns!.length})`}
                          </span>
                        </h4>
                        <span className="disc-meta-line" style={{ marginTop: 0 }}>
                          {zh
                            ? "点击「一键建案」零表单全自动创建 Case（自动注入目标、战术指令、攻击向量 Goals 与预发现端点）"
                            : "1-click auto-create Case directly from AI campaign intelligence (zero form input)"}
                        </span>
                      </div>
                      <div className="disc-campaign-grid">
                        {triageReport.recommended_campaigns!.map((camp) => {
                          const prioTone =
                            camp.priority === "P0"
                              ? "prio-p0"
                              : camp.priority === "P1"
                                ? "prio-p1"
                                : "prio-p2";
                          const prioCls =
                            camp.priority === "P0"
                              ? "badge b-red mono"
                              : camp.priority === "P1"
                                ? "badge b-amber mono"
                                : "badge b-cyan mono";
                          const ids = camp.asset_ids || [];
                          const vals = camp.asset_values || [];
                          const labelMap: Record<string, string> = {};
                          ids.forEach((id, idx) => {
                            if (vals[idx]) labelMap[id] = vals[idx];
                          });
                          const campCases = linkedCasesForAssetIds(ids);
                          const isBusyCreate = busyQuickKey === `camp:${camp.id}:create`;
                          const isBusyStart = busyQuickKey === `camp:${camp.id}:start`;
                          const isBusyAny = Boolean(busyQuickKey || busyLaunchScan);
                          return (
                            <article key={camp.id} className={`disc-campaign-card ${prioTone}`}>
                              <div>
                                <div className="row-between" style={{ gap: 8, marginBottom: 6 }}>
                                  <div className="row" style={{ gap: 6, minWidth: 0 }}>
                                    <span className={prioCls}>{camp.priority}</span>
                                    <strong style={{ fontSize: 13 }}>{camp.title}</strong>
                                  </div>
                                  <div className="row" style={{ gap: 5, flexShrink: 0, flexWrap: "nowrap" }}>
                                    <button
                                      type="button"
                                      className="disc-btn-cta"
                                      style={{ height: 26, padding: "0 10px", fontSize: 11.5 }}
                                      disabled={ids.length === 0 || isBusyAny}
                                      title={
                                        zh
                                          ? "零表单自动读取此战役目标、攻击向量与预发现端点直接新建 Case（暂不启动，便于先查凭证或继续建案）"
                                          : "Auto-create Case directly from this campaign (paused)"
                                      }
                                      onClick={() =>
                                        void handleQuickCreateCase(
                                          `camp:${camp.id}:create`,
                                          {
                                            campaign_id: camp.id,
                                            asset_ids: ids,
                                            auto_start: false,
                                          },
                                          false
                                        )
                                      }
                                    >
                                      <IconPlus />
                                      <span>
                                        {isBusyCreate
                                          ? zh
                                            ? "建案中…"
                                            : "Creating…"
                                          : zh
                                            ? `一键建案 (${ids.length})`
                                            : `Create Case (${ids.length})`}
                                      </span>
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      style={{ height: 26, padding: "0 8px", fontSize: 11.5 }}
                                      disabled={ids.length === 0 || isBusyAny}
                                      title={
                                        zh
                                          ? "零表单自动新建 Case 并立即启动渗透测试"
                                          : "Auto-create Case and immediately start Mission"
                                      }
                                      onClick={() =>
                                        void handleQuickCreateCase(
                                          `camp:${camp.id}:start`,
                                          {
                                            campaign_id: camp.id,
                                            asset_ids: ids,
                                            auto_start: true,
                                          },
                                          true
                                        )
                                      }
                                    >
                                      <IconPlay />
                                      <span>
                                        {isBusyStart
                                          ? zh
                                            ? "启动中…"
                                            : "Starting…"
                                          : zh
                                            ? "并启动"
                                            : "Start"}
                                      </span>
                                    </button>
                                    <button
                                      type="button"
                                      className="disc-icon-btn"
                                      style={{ width: 26, height: 26 }}
                                      disabled={ids.length === 0 || isBusyAny}
                                      aria-label={zh ? "自定义参数后建案" : "Customize before creating Case"}
                                      title={zh ? "自定义 Case ID / 沙箱 / 并发数后建案" : "Customize Case options"}
                                      onClick={() =>
                                        openLaunchPanel(ids, {
                                          objective: camp.suggested_objective,
                                          labels: labelMap,
                                          campaignTitle: camp.title,
                                          priorityBadge: camp.priority,
                                          initialGoals: camp.attack_vectors || [],
                                          preconditions: camp.preconditions || [],
                                        })
                                      }
                                    >
                                      <IconSliders />
                                    </button>
                                  </div>
                                </div>
                                <p className="panel-subnote" style={{ marginBottom: 8, lineHeight: 1.5 }}>
                                  {camp.rationale}
                                </p>
                                {vals.length > 0 && (
                                  <div className="row" style={{ gap: 4, marginBottom: 6 }}>
                                    {vals.slice(0, 6).map((h) => (
                                      <span key={h} className="badge b-cyan mono">
                                        {h}
                                      </span>
                                    ))}
                                    {vals.length > 6 && (
                                      <span className="badge mono">+{vals.length - 6}</span>
                                    )}
                                  </div>
                                )}
                              </div>
                              <div>
                                {(camp.attack_vectors?.length ?? 0) > 0 && (
                                  <div className="row" style={{ gap: 4, marginBottom: 4 }}>
                                    {camp.attack_vectors!.map((vec) => (
                                      <span key={vec} className="badge b-amber">
                                        {vec}
                                      </span>
                                    ))}
                                  </div>
                                )}
                                {(camp.preconditions?.length ?? 0) > 0 && (
                                  <div className="disc-meta-line">
                                    {zh ? "前置建议：" : "Preconditions: "}
                                    {camp.preconditions!.join(" · ")}
                                  </div>
                                )}
                                {campCases.length > 0 && (
                                  <div className="disc-linked-cases-row">
                                    <span className="disc-meta-line" style={{ marginTop: 0 }}>
                                      {zh ? "已建 Case：" : "Cases:"}
                                    </span>
                                    {campCases.map((cid) => {
                                      const cs = snap?.case_summaries?.[cid];
                                      const hasFindings = (cs?.findings_total ?? 0) > 0;
                                      return (
                                        <button
                                          key={cid}
                                          type="button"
                                          className={`btn-ghost-xs mono ${hasFindings ? "b-green" : ""}`}
                                          onClick={() =>
                                            onOpenCase?.(cid, hasFindings ? "findings" : "exec")
                                          }
                                        >
                                          {cid}
                                          {cs
                                            ? ` · ${cs.findings_verified}/${cs.findings_total} ${zh ? "漏洞" : "vulns"} · ${cs.operational_state}`
                                            : ""}{" "}
                                          →
                                        </button>
                                      );
                                    })}
                                  </div>
                                )}
                              </div>
                            </article>
                          );
                        })}
                      </div>
                    </section>
                  )}

                  {/* Prod <-> Non-Prod Shadow Pairs */}
                  {(triageReport.shadow_env_pairs?.length ?? 0) > 0 && (
                    <section>
                      <div className="disc-section-head">
                        <h4 className="disc-section-title">
                          {zh
                            ? `生产 ⇄ 非生产影子环境对照 (${triageReport.shadow_env_pairs!.length})`
                            : `Prod ⇄ Non-Prod Shadow Pairs (${triageReport.shadow_env_pairs!.length})`}
                        </h4>
                        <span className="disc-meta-line" style={{ marginTop: 0 }}>
                          {zh ? "点击「一键建案」零表单自动创建影子⇄生产联合对照 Case" : "1-click auto-create shadow-vs-prod paired PT Case"}
                        </span>
                      </div>
                      <div className="disc-shadow-grid">
                        {triageReport.shadow_env_pairs!.slice(0, 10).map((pair) => {
                          const pairKey = `${pair.non_prod_asset_id}-${pair.prod_asset_id || "none"}`;
                          const pairIds = pair.prod_asset_id
                            ? [pair.non_prod_asset_id, pair.prod_asset_id]
                            : [pair.non_prod_asset_id];
                          const lbls: Record<string, string> = {
                            [pair.non_prod_asset_id]: pair.non_prod_host,
                            ...(pair.prod_asset_id && pair.prod_host
                              ? { [pair.prod_asset_id]: pair.prod_host }
                              : {}),
                          };
                          const pairObjective = zh
                            ? `优先对非生产影子节点 ${pair.non_prod_host} 探测弱鉴权/调试接口/越权，再对照验证生产节点 ${pair.prod_host || "(同源生产)"}。${pair.rationale}`
                            : `Probe non-prod shadow ${pair.non_prod_host} first, then compare/replay against prod ${pair.prod_host || "(counterpart)"}.`;
                          const pairTitle = `${pair.non_prod_host}${pair.prod_host ? ` ⇄ ${pair.prod_host}` : ""}`;
                          const pairGoals = zh
                            ? [
                                `测绘非生产影子节点 ${pair.non_prod_host} 的弱鉴权、调试接口与鉴权差异`,
                                pair.prod_host
                                  ? `验证影子凭据/接口缺陷在生产节点 ${pair.prod_host} 上的可复用性`
                                  : `排查影子节点 ${pair.non_prod_host} 的横向越权与凭据泄露`,
                              ]
                            : [
                                `Audit non-prod shadow ${pair.non_prod_host} for weaker auth and debug endpoints`,
                                pair.prod_host
                                  ? `Replay confirmed shadow flaws/tokens against prod ${pair.prod_host}`
                                  : `Check BOLA and credential leaks on ${pair.non_prod_host}`,
                              ];
                          const pairCases = linkedCasesForAssetIds(pairIds);
                          const isPairBusy = busyQuickKey === `shadow:${pairKey}`;
                          const isAnyBusy = Boolean(busyQuickKey || busyLaunchScan);
                          return (
                            <div key={pairKey} className="disc-shadow-card" style={{ cursor: "default" }}>
                              <div className="row-between" style={{ gap: 8 }}>
                                <div className="disc-shadow-pair-row" style={{ flex: 1, minWidth: 0 }}>
                                  <span className="badge b-amber">shadow</span>
                                  <strong>{pair.non_prod_host}</strong>
                                  {pair.prod_host && (
                                    <>
                                      <span className="muted">⇄</span>
                                      <span style={{ color: "var(--text-secondary)" }}>
                                        {pair.prod_host}
                                      </span>
                                    </>
                                  )}
                                </div>
                                <div className="row" style={{ gap: 4, flexShrink: 0, flexWrap: "nowrap" }}>
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-primary"
                                    style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                                    disabled={isAnyBusy}
                                    onClick={() =>
                                      void handleQuickCreateCase(
                                        `shadow:${pairKey}`,
                                        {
                                          asset_ids: pairIds,
                                          objective: pairObjective,
                                          campaign_title: `[Shadow Pair] ${pairTitle}`,
                                          initial_goals: pairGoals.map((title, idx) => ({
                                            title,
                                            priority: 95 - idx * 5,
                                          })),
                                          auto_start: false,
                                        },
                                        false
                                      )
                                    }
                                  >
                                    {isPairBusy
                                      ? zh
                                        ? "建案中…"
                                        : "Creating…"
                                      : zh
                                        ? "+ 一键建案"
                                        : "+ Auto Case"}
                                  </button>
                                  <button
                                    type="button"
                                    className="disc-icon-btn"
                                    style={{ width: 24, height: 24 }}
                                    disabled={isAnyBusy}
                                    aria-label={zh ? "自定义参数" : "Customize"}
                                    title={zh ? "自定义参数后建案" : "Customize Case options"}
                                    onClick={() =>
                                      openLaunchPanel(pairIds, {
                                        objective: pairObjective,
                                        labels: lbls,
                                        campaignTitle: pairTitle,
                                        priorityBadge: "shadow",
                                        initialGoals: pairGoals,
                                      })
                                    }
                                  >
                                    <IconSliders />
                                  </button>
                                </div>
                              </div>
                              <div className="disc-meta-line disc-clamp-2" style={{ marginTop: 0 }}>
                                {pair.rationale}
                              </div>
                              {pairCases.length > 0 && (
                                <div className="row" style={{ gap: 4, marginTop: 2 }}>
                                  {pairCases.map((cid) => (
                                    <button
                                      key={cid}
                                      type="button"
                                      className="btn-ghost-xs mono"
                                      onClick={() => onOpenCase?.(cid, "exec")}
                                    >
                                      {cid} →
                                    </button>
                                  ))}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </section>
                  )}

                  {/* Attack Surface Clusters */}
                  {(triageReport.surface_clusters?.length ?? 0) > 0 && (
                    <section>
                      <div className="disc-section-head">
                        <h4 className="disc-section-title">
                          {zh
                            ? `攻击面业务分层 (${triageReport.surface_clusters!.length})`
                            : `Attack Surface Clusters (${triageReport.surface_clusters!.length})`}
                        </h4>
                        <div className="row" style={{ gap: 6 }}>
                          {selectedScannableIds.length > 0 ? (
                            <>
                              <button
                                type="button"
                                className="disc-btn-cta"
                                style={{ height: 24, padding: "0 9px", fontSize: 11.5 }}
                                disabled={Boolean(busyQuickKey || busyLaunchScan)}
                                onClick={() =>
                                  void handleQuickCreateCase(
                                    "cluster:selected",
                                    {
                                      asset_ids: selectedScannableIds,
                                      campaign_title: zh
                                        ? "攻击面业务分层勾选资产"
                                        : "Selected Attack Surface Cluster",
                                      auto_start: false,
                                    },
                                    false
                                  )
                                }
                              >
                                <IconPlus />
                                <span>
                                  {busyQuickKey === "cluster:selected"
                                    ? zh
                                      ? "建案中…"
                                      : "Creating…"
                                    : zh
                                      ? `一键建案 (${selectedScannableIds.length})`
                                      : `Auto Case (${selectedScannableIds.length})`}
                                </span>
                              </button>
                              <button
                                type="button"
                                className="disc-icon-btn"
                                style={{ width: 24, height: 24 }}
                                title={zh ? "自定义参数后建案" : "Customize Case options"}
                                onClick={() =>
                                  openLaunchPanel(selectedScannableIds, {
                                    labels: triageAssetLabels,
                                    campaignTitle: zh ? "攻击面分层勾选资产" : "Selected Surface Cluster",
                                    priorityBadge: "cluster",
                                  })
                                }
                              >
                                <IconSliders />
                              </button>
                            </>
                          ) : (
                            <span className="disc-meta-line" style={{ marginTop: 0 }}>
                              {zh ? "点击分组勾选后可一键建案" : "Select clusters to auto-create Case"}
                            </span>
                          )}
                        </div>
                      </div>
                      <div className="row" style={{ gap: 7 }}>
                        {triageReport.surface_clusters!.map((cls) => {
                          const riskCls =
                            cls.risk_tier === "critical" || cls.risk_tier === "high"
                              ? "b-red"
                              : cls.risk_tier === "medium"
                                ? "b-amber"
                                : "b-muted";
                          const cIds = cls.asset_ids || [];
                          const clusterAllSelected =
                            cIds.length > 0 && cIds.every((id) => Boolean(selectedIds[id]));
                          return (
                            <button
                              key={cls.id}
                              type="button"
                              className={`disc-pill-toggle ${clusterAllSelected ? "active" : ""}`}
                              style={{ height: 30, padding: "0 11px", borderRadius: 6 }}
                              title={`${cls.summary}${cls.sample_hosts?.length ? ` (${cls.sample_hosts.join(", ")})` : ""}`}
                              onClick={() => {
                                if (cIds.length === 0) return;
                                setSelectedIds((prev) => {
                                  const next = { ...prev };
                                  if (clusterAllSelected) {
                                    for (const id of cIds) delete next[id];
                                  } else {
                                    for (const id of cIds) next[id] = true;
                                  }
                                  return next;
                                });
                                setNotice(
                                  clusterAllSelected
                                    ? zh
                                      ? `已取消勾选分组「${cls.name}」的 ${cIds.length} 项资产`
                                      : `Deselected ${cIds.length} asset(s) from "${cls.name}"`
                                    : zh
                                      ? `已选中分组「${cls.name}」的全部 ${cIds.length} 项资产，可点击右上角发起 PT 或切到台账处理`
                                      : `Selected ${cIds.length} asset(s) from "${cls.name}"`
                                );
                              }}
                            >
                              <span className={`badge ${riskCls}`}>{cls.risk_tier}</span>
                              <span>{cls.name}</span>
                              <span className="mono muted">({cIds.length})</span>
                            </button>
                          );
                        })}
                      </div>
                    </section>
                  )}

                  {/* Noise Exclusions + Expansion Leads (2-Column Bento) */}
                  {((triageReport.noise_exclusions?.length ?? 0) > 0 ||
                    (triageReport.expansion_leads?.length ?? 0) > 0) && (
                    <section className="disc-two-col">
                      {(triageReport.noise_exclusions?.length ?? 0) > 0 && (
                        <div>
                          <div className="disc-section-head">
                            <h4 className="disc-section-title">
                              {zh ? "边界降噪 & 内网 VPC 隔离" : "Noise Exclusions & VPC SSRF Intel"}
                            </h4>
                          </div>
                          {triageReport.noise_exclusions!.map((ex, eidx) => {
                            const exIds = ex.asset_ids || [];
                            const isSsrfVpc =
                              ex.category === "internal_vpc_ssrf_wordlist" ||
                              ex.recommended_action === "keep_as_ssrf_intel";
                            return (
                              <div key={`${ex.label}-${eidx}`} className="disc-hygiene-row">
                                <div style={{ minWidth: 0, flex: 1 }}>
                                  <div className="row" style={{ gap: 6, marginBottom: 4 }}>
                                    <span
                                      className={
                                        isSsrfVpc
                                          ? "badge b-cyan"
                                          : ex.recommended_action === "reject"
                                            ? "badge b-red"
                                            : "badge b-muted"
                                      }
                                    >
                                      {isSsrfVpc
                                        ? zh
                                          ? "SSRF 字典保留"
                                          : "SSRF Intel"
                                        : ex.recommended_action === "reject"
                                          ? zh
                                            ? "建议排除"
                                            : "Reject"
                                          : zh
                                            ? "建议标已审"
                                            : "Reviewed"}
                                    </span>
                                    <strong style={{ fontSize: 12.5 }}>{ex.label}</strong>
                                    {exIds.length > 0 && (
                                      <span className="disc-meta-line mono" style={{ marginTop: 0 }}>
                                        ({exIds.length})
                                      </span>
                                    )}
                                  </div>
                                  <div className="disc-meta-line" style={{ marginTop: 0 }}>
                                    {ex.reason}
                                  </div>
                                </div>
                                {exIds.length > 0 && !isSsrfVpc && (
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    style={{ flexShrink: 0 }}
                                    disabled={busyBatch}
                                    onClick={() =>
                                      ex.recommended_action === "reject"
                                        ? void handleBatchRejectNoise(exIds, ex.label)
                                        : void handleMarkReviewed(exIds)
                                    }
                                  >
                                    {ex.recommended_action === "reject"
                                      ? zh
                                        ? `一键排除 (${exIds.length})`
                                        : `Reject (${exIds.length})`
                                      : zh
                                        ? `一键标已审 (${exIds.length})`
                                        : `Reviewed (${exIds.length})`}
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}

                      {(triageReport.expansion_leads?.length ?? 0) > 0 && (
                        <div>
                          <div className="disc-section-head">
                            <h4 className="disc-section-title">
                              {zh ? "推荐扩面跨根域" : "Cross-Domain Expansion Seeds"}
                            </h4>
                          </div>
                          {triageReport.expansion_leads!.map((lead) => {
                            const alreadySeed = existingSeedDomains.has(
                              lead.root_domain.toLowerCase()
                            );
                            return (
                              <div key={lead.root_domain} className="disc-hygiene-row">
                                <div style={{ minWidth: 0, flex: 1 }}>
                                  <div className="row mono" style={{ gap: 6, marginBottom: 4 }}>
                                    <strong>*.{lead.root_domain}</strong>
                                    <span className="badge">{lead.confidence}</span>
                                  </div>
                                  <div className="disc-meta-line" style={{ marginTop: 0 }}>
                                    {lead.reason}
                                    {lead.evidence ? ` · ${lead.evidence}` : ""}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  className={`btn btn-sm mono ${alreadySeed ? "" : "btn-primary"}`}
                                  style={{ flexShrink: 0 }}
                                  disabled={alreadySeed || busyPromoteRoot === lead.root_domain}
                                  onClick={() => void handlePromoteCrossDomainRoot(lead.root_domain)}
                                >
                                  {alreadySeed
                                    ? zh
                                      ? "已在种子"
                                      : "In Seeds"
                                    : zh
                                      ? "+ 加入种子"
                                      : "+ Add Seed"}
                                </button>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </section>
                  )}
                </>
              )}
            </>
          )}

          {/* =============================================================== */}
          {/* TAB 3: RUN HISTORY, DIFF INSPECTOR, SAN LEADS & CRON SCHEDULES  */}
          {/* =============================================================== */}
          {activeTab === "ops" && (
            <>
              {/* Delta Diff Inspector */}
              {diffView && diffView.diff && (
                <section className="disc-drawer accent-sky">
                  <div className="disc-drawer-head">
                    <span className="disc-drawer-title mono">
                      {zh ? "运行增量 Diff：" : "Run Delta Diff: "}
                      {diffView.diff.run_id} ({zh ? "高信号变化" : "high-signal"}:{" "}
                      {diffView.diff.high_signal_changes})
                    </span>
                    <button type="button" className="btn-ghost-xs" onClick={() => setDiffView(null)}>
                      <IconX />
                    </button>
                  </div>
                  <div className="row" style={{ gap: 6, marginBottom: 10 }}>
                    <span className="badge b-cyan">
                      +{diffView.diff.new_asset_ids?.length ?? 0} {zh ? "新增" : "new"}
                    </span>
                    <span className="badge b-green">
                      {diffView.diff.newly_alive_ids?.length ?? 0} {zh ? "新存活" : "newly alive"}
                    </span>
                    <span className="badge b-amber">
                      {diffView.diff.changed_asset_ids?.length ?? 0} {zh ? "高信号变化" : "changed"}
                    </span>
                    <span className="badge b-red">
                      {diffView.diff.went_offline_ids?.length ?? 0} {zh ? "连续离线" : "went offline"}
                    </span>
                    <span className="badge b-green">
                      {diffView.diff.promoted_verified_ids?.length ?? 0} {zh ? "新认证" : "verified"}
                    </span>
                  </div>
                  {diffView.previews && (
                    <div className="disc-two-col">
                      {(
                        [
                          ["new_assets", zh ? "新增资产" : "New Assets"],
                          ["newly_alive", zh ? "新存活资产" : "Newly Alive"],
                          ["changed_assets", zh ? "指纹/端口/端点变化" : "High-Signal Changed"],
                          ["went_offline", zh ? "连续离线" : "Went Offline"],
                        ] as const
                      ).map(([key, label]) => {
                        const list = diffView.previews?.[key] || [];
                        if (list.length === 0) return null;
                        return (
                          <div key={key} className="disc-detail-box">
                            <div className="disc-detail-heading">
                              {label} ({list.length})
                            </div>
                            <div className="mono" style={{ maxHeight: 150, overflowY: "auto", fontSize: 11.5 }}>
                              {list.slice(0, 40).map((item) => (
                                <div key={item.id} style={{ padding: "1px 0" }}>
                                  {item.value}
                                  {item.status ? ` [${item.status}]` : ""}
                                  {item.discovered_endpoints_count
                                    ? ` · ${item.discovered_endpoints_count} ep`
                                    : ""}
                                </div>
                              ))}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              )}

              {/* Recent Discovery Runs (2-line clamped summaries, top-aligned, scrollable!) */}
              <section className="disc-surface">
                <div className="disc-toolbar" style={{ padding: "10px 13px" }}>
                  <div className="row-between">
                    <h4 className="disc-section-title">
                      <IconClock />
                      <span>
                        {zh
                          ? `最近发现任务 (${snap.runs.length})`
                          : `Recent Discovery Runs (${snap.runs.length})`}
                      </span>
                    </h4>
                    <span className="disc-meta-line" style={{ marginTop: 0 }}>
                      {zh
                        ? "点击「详情 / 阶段」展开完整摘要、流水线阶段与工具日志"
                        : "Expand any run to view full narrative, stages & tool logs"}
                    </span>
                  </div>
                </div>

                {snap.runs.length === 0 ? (
                  <div style={{ padding: 24, textAlign: "center" }}>
                    <span className="disc-meta-line">{zh ? "暂无发现任务记录。" : "No discovery runs yet."}</span>
                  </div>
                ) : (
                  <div className="table-wrap">
                    <table className="disc-table">
                      <thead>
                        <tr>
                          <th style={{ width: 170 }}>{zh ? "运行 ID / 时间" : "Run / Time"}</th>
                          <th style={{ width: 155 }}>{zh ? "状态 / 策略" : "Status / Mode"}</th>
                          <th style={{ width: 150 }}>{zh ? "增量 / Token" : "Delta / Tokens"}</th>
                          <th style={{ minWidth: 260 }}>{zh ? "摘要 / 错误（2 行预览）" : "Summary / Error"}</th>
                          <th style={{ width: 175, textAlign: "right" }}>{zh ? "操作" : "Actions"}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {snap.runs.slice(0, 12).map((run) => {
                          const logs = run.tool_log || [];
                          const stages = run.pipeline_stages || [];
                          const expanded = expandedRunId === run.id;
                          const isActive = run.status === "queued" || run.status === "running";
                          const diff = run.diff_summary;
                          const summaryText = run.error || run.summary || "-";
                          return (
                            <Fragment key={run.id}>
                              <tr>
                                <td className="mono td-nowrap">
                                  <div style={{ fontWeight: 600 }}>{run.id}</div>
                                  <div className="disc-meta-line">{formatCompactTs(run.created_at_ms)}</div>
                                  {run.schedule_id && (
                                    <div className="disc-meta-line">cron: {run.schedule_id}</div>
                                  )}
                                </td>
                                <td className="td-nowrap">
                                  <span className={runStatusBadgeClass(run.status)}>
                                    {isActive && <span className="pulse-dot live" style={{ marginRight: 5 }} />}
                                    {run.status}
                                  </span>
                                  <div className="disc-meta-line mono">
                                    {run.policy.run_profile || "full"} · {run.policy.ai_mode || "ai_on_delta"}
                                  </div>
                                  <div className="disc-meta-line mono">
                                    wl:{run.policy.wordlist_tier || "quick"}
                                  </div>
                                </td>
                                <td className="mono td-nowrap">
                                  {diff ? (
                                    <div className="row" style={{ gap: 4 }}>
                                      <span className="badge b-cyan">
                                        +{diff.new_count ?? diff.new_asset_ids?.length ?? 0}
                                      </span>
                                      {(diff.newly_alive_count ?? diff.newly_alive_ids?.length ?? 0) > 0 && (
                                        <span className="badge b-green">
                                          ↑{diff.newly_alive_count ?? diff.newly_alive_ids?.length ?? 0}
                                        </span>
                                      )}
                                      {(diff.changed_count ?? diff.changed_asset_ids?.length ?? 0) > 0 && (
                                        <span className="badge b-amber">
                                          Δ{diff.changed_count ?? diff.changed_asset_ids?.length ?? 0}
                                        </span>
                                      )}
                                    </div>
                                  ) : (
                                    <span className="disc-meta-line">-</span>
                                  )}
                                  <div className="disc-meta-line">
                                    {run.used_tool_calls}/{run.policy.max_tool_calls} tools ·{" "}
                                    {(run.input_tokens + run.output_tokens).toLocaleString()} tok
                                  </div>
                                </td>
                                <td>
                                  <div
                                    className="disc-clamp-2"
                                    style={{
                                      color: run.error ? "#FCA5A5" : "var(--text-secondary)",
                                      fontSize: 12,
                                      cursor: "pointer",
                                    }}
                                    onClick={() => setExpandedRunId(expanded ? null : run.id)}
                                    title={zh ? "点击展开完整摘要与日志" : "Click to expand full summary"}
                                  >
                                    {summaryText}
                                  </div>
                                  {run.spawned_case_id && (
                                    <div style={{ marginTop: 4 }}>
                                      <button
                                        type="button"
                                        className="btn-ghost-xs mono"
                                        onClick={() => onOpenCase?.(run.spawned_case_id!, "exec")}
                                      >
                                        {zh ? "已拉起 Case：" : "Spawned: "}
                                        {run.spawned_case_id}
                                      </button>
                                    </div>
                                  )}
                                </td>
                                <td className="td-nowrap" style={{ textAlign: "right" }}>
                                  <div className="row" style={{ gap: 5, justifyContent: "flex-end" }}>
                                    <button
                                      type="button"
                                      className="btn-ghost-xs"
                                      onClick={() => setExpandedRunId(expanded ? null : run.id)}
                                    >
                                      {expanded
                                        ? zh
                                          ? "收起"
                                          : "Hide"
                                        : zh
                                          ? `详情 (${stages.length}/${logs.length})`
                                          : `Details (${stages.length}/${logs.length})`}
                                    </button>
                                    {diff && (
                                      <button
                                        type="button"
                                        className="btn-ghost-xs"
                                        disabled={busyDiff}
                                        onClick={() => void handleLoadDiff(run.id)}
                                      >
                                        Diff
                                      </button>
                                    )}
                                    {isActive && (
                                      <button
                                        type="button"
                                        className="btn-ghost-xs"
                                        onClick={() => void handleCancel(run.id)}
                                      >
                                        {zh ? "取消" : "Cancel"}
                                      </button>
                                    )}
                                  </div>
                                </td>
                              </tr>

                              {expanded && (
                                <tr>
                                  <td colSpan={5} className="disc-detail-cell">
                                    {summaryText !== "-" && (
                                      <div className="disc-detail-box" style={{ marginBottom: 10 }}>
                                        <div className="disc-detail-heading">
                                          {run.error ? (zh ? "完整错误信息" : "Error Detail") : zh ? "完整运行摘要" : "Full Run Summary"}
                                        </div>
                                        <div
                                          style={{
                                            fontSize: 12,
                                            lineHeight: 1.55,
                                            color: run.error ? "#FCA5A5" : "var(--text-primary)",
                                            whiteSpace: "pre-wrap",
                                            wordBreak: "break-word",
                                          }}
                                        >
                                          {summaryText}
                                        </div>
                                      </div>
                                    )}

                                    {stages.length > 0 && (
                                      <div className="disc-detail-box" style={{ marginBottom: logs.length > 0 ? 10 : 0 }}>
                                        <div className="disc-detail-heading">
                                          {zh ? "0-Token 本地流水线阶段" : "0-Token Pipeline Stages"}
                                        </div>
                                        <div className="row" style={{ gap: 5 }}>
                                          {stages.map((st, sidx) => (
                                            <span
                                              key={`${run.id}-st-${sidx}`}
                                              className={
                                                st.status === "completed"
                                                  ? "badge b-green mono"
                                                  : st.status === "failed"
                                                    ? "badge b-red mono"
                                                    : "badge mono"
                                              }
                                              title={st.detail || ""}
                                            >
                                              {st.stage} ({st.tool}): {st.count} · {st.status}
                                            </span>
                                          ))}
                                        </div>
                                      </div>
                                    )}

                                    {logs.length > 0 && (
                                      <div className="disc-detail-box">
                                        <div className="disc-detail-heading">
                                          {zh ? `工具调用记录 (${logs.length})` : `Tool Call Log (${logs.length})`}
                                        </div>
                                        <div style={{ maxHeight: 240, overflowY: "auto" }}>
                                          <table className="compact-table">
                                            <thead>
                                              <tr>
                                                <th>{zh ? "步" : "Step"}</th>
                                                <th>{zh ? "工具" : "Tool"}</th>
                                                <th>{zh ? "状态" : "OK"}</th>
                                                <th>{zh ? "观测摘要" : "Detail"}</th>
                                              </tr>
                                            </thead>
                                            <tbody>
                                              {logs.map((entry, idx) => (
                                                <tr key={`${run.id}-log-${idx}`}>
                                                  <td className="mono td-nowrap">{entry.step}</td>
                                                  <td className="mono td-nowrap">{entry.tool}</td>
                                                  <td className="td-nowrap">
                                                    <span className={entry.ok ? "badge b-green" : "badge b-red"}>
                                                      {entry.ok ? "ok" : "err"}
                                                    </span>
                                                  </td>
                                                  <td className="mono" style={{ wordBreak: "break-all" }}>
                                                    {entry.detail}
                                                  </td>
                                                </tr>
                                              ))}
                                            </tbody>
                                          </table>
                                        </div>
                                      </div>
                                    )}
                                  </td>
                                </tr>
                              )}
                            </Fragment>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* Filtered TLS SAN Cross-Domain Leads */}
              {latestCrossDomainLeads.length > 0 && (
                <section className="disc-drawer">
                  <div className="row-between" style={{ marginBottom: 8 }}>
                    <h4 className="disc-section-title">
                      {zh
                        ? `证书 SAN / 归属关联跨根域候选 (${latestCrossDomainLeads.length})`
                        : `TLS SAN Cross-Domain Leads (${latestCrossDomainLeads.length})`}
                    </h4>
                    <span className="disc-meta-line" style={{ marginTop: 0 }}>
                      {zh ? "已自动过滤多租户云 LB 噪音，点击即可一键加入种子范围" : "Multi-tenant LB noise filtered"}
                    </span>
                  </div>
                  <div className="row" style={{ gap: 6 }}>
                    {latestCrossDomainLeads.slice(0, 14).map((lead) => {
                      const alreadySeed = existingSeedDomains.has(lead.root_domain.toLowerCase());
                      return (
                        <button
                          key={lead.root_domain}
                          type="button"
                          className={`disc-pill-toggle mono ${alreadySeed ? "active" : ""}`}
                          disabled={alreadySeed || busyPromoteRoot === lead.root_domain}
                          onClick={() => void handlePromoteCrossDomainRoot(lead.root_domain)}
                          title={`${lead.evidence_kind}: ${lead.detail}`}
                        >
                          {alreadySeed
                            ? `✓ *.${lead.root_domain}`
                            : busyPromoteRoot === lead.root_domain
                              ? `… *.${lead.root_domain}`
                              : `+ *.${lead.root_domain}`}
                        </button>
                      );
                    })}
                  </div>
                </section>
              )}

              {/* Recurring Cron Schedules */}
              <section className="disc-surface">
                <div className="disc-toolbar">
                  <div className="row-between">
                    <h4 className="disc-section-title">
                      {zh
                        ? `定时增量巡检计划 (${schedules.length} · 连续失败 3 次自动熔断)`
                        : `Recurring Cron Schedules (${schedules.length})`}
                    </h4>
                    <div className="row" style={{ gap: 5 }}>
                      {[
                        { label: zh ? "每日 03:00" : "Daily 03:00", expr: "0 3 * * *" },
                        { label: zh ? "每 6 小时" : "Every 6h", expr: "0 */6 * * *" },
                        { label: zh ? "每周一 02:00" : "Mon 02:00", expr: "0 2 * * 1" },
                      ].map((p) => (
                        <button
                          key={p.expr}
                          type="button"
                          className="disc-pill-toggle mono"
                          onClick={() => setSchedCron(p.expr)}
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="disc-toolbar-row">
                    <input
                      className="input input-compact"
                      style={{ width: 165 }}
                      placeholder={zh ? "调度名称" : "Schedule name"}
                      value={schedName}
                      onChange={(e) => setSchedName(e.target.value)}
                    />
                    <input
                      className="input input-compact mono"
                      style={{ width: 130 }}
                      placeholder="0 3 * * *"
                      value={schedCron}
                      onChange={(e) => setSchedCron(e.target.value)}
                    />
                    <select
                      className="disc-select-sm"
                      value={schedProfile}
                      onChange={(e) => setSchedProfile(e.target.value as DiscoveryRunProfile)}
                    >
                      <option value="incremental">incremental</option>
                      <option value="reprobe_existing">reprobe_existing</option>
                      <option value="full">full</option>
                    </select>
                    <select
                      className="disc-select-sm"
                      value={schedTier}
                      onChange={(e) => setSchedTier(e.target.value as WordlistTier)}
                    >
                      <option value="off">wl: off</option>
                      <option value="quick">wl: quick</option>
                      <option value="standard">wl: standard</option>
                      <option value="deep">wl: deep</option>
                    </select>
                    <select
                      className="disc-select-sm"
                      value={schedAiMode}
                      onChange={(e) => setSchedAiMode(e.target.value as DiscoveryAiMode)}
                    >
                      <option value="ai_on_delta">ai_on_delta</option>
                      <option value="pipeline_only">pipeline_only</option>
                      <option value="always_ai">always_ai</option>
                    </select>
                    <select
                      className="disc-select-sm"
                      value={schedOverlap}
                      onChange={(e) => setSchedOverlap(e.target.value as OverlapPolicy)}
                    >
                      <option value="skip_if_running">skip_if_running</option>
                      <option value="queue_next">queue_next</option>
                      <option value="cancel_previous">cancel_previous</option>
                    </select>
                    <Switch checked={schedSpaJs} onChange={setSchedSpaJs} label="SPA JS" />
                    <Switch checked={schedKatana} onChange={setSchedKatana} label="katana" />
                    <Switch checked={schedGau} onChange={setSchedGau} label="gau" />
                    <button
                      type="button"
                      className="disc-btn-cta"
                      style={{ marginLeft: "auto" }}
                      disabled={busySched}
                      onClick={() => void handleCreateSchedule()}
                    >
                      {zh ? "新增调度" : "Add Schedule"}
                    </button>
                  </div>
                </div>

                {schedules.length === 0 ? (
                  <div style={{ padding: 20, textAlign: "center" }}>
                    <span className="disc-meta-line">{zh ? "暂无定时巡检计划。" : "No schedules configured."}</span>
                  </div>
                ) : (
                  <div className="table-wrap">
                    <table className="disc-table">
                      <thead>
                        <tr>
                          <th>{zh ? "名称 / Cron" : "Name / Cron"}</th>
                          <th>{zh ? "策略" : "Profile"}</th>
                          <th>{zh ? "下次触发 / 健康度" : "Next / Health"}</th>
                          <th style={{ textAlign: "right" }}>{zh ? "操作" : "Actions"}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {schedules.map((s) => (
                          <tr key={s.id}>
                            <td>
                              <strong>{s.name}</strong>
                              <div className="disc-meta-line mono">{s.cron_expr}</div>
                            </td>
                            <td className="mono">
                              <span className="badge">{s.run_profile}</span>{" "}
                              <span className="badge">wl:{s.wordlist_tier}</span>{" "}
                              <span className="badge b-cyan">{s.ai_mode}</span>
                            </td>
                            <td>
                              <div className="disc-meta-line mono" style={{ marginTop: 0 }}>
                                next: {formatTs(s.next_run_ms)}
                              </div>
                              {s.consecutive_failures > 0 && (
                                <div className="disc-meta-line" style={{ color: "#FCA5A5" }}>
                                  fail {s.consecutive_failures}/{s.max_consecutive_failures}:{" "}
                                  {s.last_error}
                                </div>
                              )}
                            </td>
                            <td className="td-nowrap" style={{ textAlign: "right" }}>
                              <div className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
                                <Switch
                                  checked={s.enabled}
                                  onChange={(checked) => void handleToggleSchedule(s, checked)}
                                  label=""
                                />
                                <button
                                  type="button"
                                  className="btn-ghost-xs"
                                  disabled={busySched}
                                  onClick={() => void handleRunScheduleNow(s.id)}
                                >
                                  {zh ? "立即跑" : "Run now"}
                                </button>
                                <button
                                  type="button"
                                  className="btn-ghost-xs"
                                  disabled={busySched}
                                  onClick={() => void handleDeleteSchedule(s.id)}
                                >
                                  {zh ? "删除" : "Delete"}
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}
        </>
      )}

      {/* =================================================================== */}
      {/* CENTERED CREATE-CASE MODAL (Works from any scroll position / tab)   */}
      {/* =================================================================== */}
      {launchDraftIds && launchDraftIds.length > 0 && (
        <div
          className="disc-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="disc-create-case-title"
          onClick={() => {
            if (!busyLaunchScan) setLaunchDraftIds(null);
          }}
        >
          <div className="disc-modal" onClick={(e) => e.stopPropagation()}>
            <div className="disc-modal-head">
              <div className="disc-modal-title" id="disc-create-case-title">
                <IconTarget />
                <span>{zh ? "新建渗透测试 Case" : "Create Penetration Test Case"}</span>
                {launchPriorityBadge && (
                  <span
                    className={
                      launchPriorityBadge === "P0"
                        ? "badge b-red mono"
                        : launchPriorityBadge === "P1" || launchPriorityBadge === "shadow"
                          ? "badge b-amber mono"
                          : "badge b-cyan mono"
                    }
                  >
                    {launchPriorityBadge}
                  </span>
                )}
                {launchCampaignTitle && (
                  <span
                    className="disc-meta-line"
                    style={{
                      marginTop: 0,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                    title={launchCampaignTitle}
                  >
                    · {launchCampaignTitle}
                  </span>
                )}
              </div>
              <button
                type="button"
                className="btn-ghost-xs"
                disabled={busyLaunchScan}
                onClick={() => setLaunchDraftIds(null)}
                aria-label={zh ? "关闭弹窗" : "Close modal"}
              >
                <IconX />
              </button>
            </div>

            <div className="disc-modal-body">
              {launchError && <div className="alert-strip alert-error">{launchError}</div>}

              {/* Target Asset Pills */}
              <div className="disc-modal-field">
                <div className="disc-modal-label">
                  <span>
                    {zh
                      ? `聚焦资产 (${launchDraftIds.length} 项 · 将自动批准入 Program Scope)`
                      : `Focus Assets (${launchDraftIds.length} · auto-approved into Scope)`}
                  </span>
                  {launchDraftEndpointsTotal > 0 && (
                    <span className="badge b-cyan mono">
                      {launchDraftEndpointsTotal} {zh ? "条预发现端点自动移交" : "pre-discovered APIs"}
                    </span>
                  )}
                </div>
                <div className="row" style={{ gap: 5 }}>
                  {launchDraftIds.slice(0, 12).map((id) => {
                    const a = allAssetsMap[id];
                    const label = a?.value || launchDraftFallbackLabels[id] || id;
                    const epCnt = a?.discovered_endpoints?.length ?? 0;
                    return (
                      <span key={id} className="badge b-cyan mono">
                        {label}
                        {epCnt > 0 ? ` (${epCnt} ep)` : ""}
                      </span>
                    );
                  })}
                  {launchDraftIds.length > 12 && (
                    <span className="badge mono">+{launchDraftIds.length - 12}</span>
                  )}
                </div>
              </div>

              {/* Campaign Preconditions Reminder */}
              {launchPreconditions.length > 0 && (
                <div className="disc-modal-precond">
                  <strong>{zh ? "战役前置建议：" : "Campaign Preconditions: "}</strong>
                  {launchPreconditions.join(" · ")}
                  <div style={{ fontSize: 11, opacity: 0.88, marginTop: 2 }}>
                    {zh
                      ? "提示：如需先录入测试账号 Cookie / Token，可点击左下角「仅新建 Case（先配凭证）」，建案后在凭证库补充再启动。"
                      : "Tip: Use 'Create Only' below if you want to add test credentials before starting the Mission."}
                  </div>
                </div>
              )}

              {/* Objective */}
              <div className="disc-modal-field">
                <label className="disc-modal-label" htmlFor="disc-launch-objective">
                  <span>{zh ? "任务核心目标 (Objective)" : "Mission Objective"}</span>
                  <span className="muted">{zh ? "留空则按所选资产自动生成" : "Blank = auto-generated"}</span>
                </label>
                <textarea
                  id="disc-launch-objective"
                  className="input"
                  rows={3}
                  style={{ fontSize: 12.5, lineHeight: 1.5 }}
                  placeholder={
                    zh
                      ? "输入专项渗透测试指令（已从红队推荐方案自动预填，可自由修改）…"
                      : "Enter focused pentest objective…"
                  }
                  value={launchObjective}
                  onChange={(e) => setLaunchObjective(e.target.value)}
                />
              </div>

              {/* Initial Goals (Pre-filled from Campaign Attack Vectors) */}
              <div className="disc-modal-field">
                <label className="disc-modal-label" htmlFor="disc-launch-goals">
                  <span>{zh ? "初始作战目标 (Initial Goals · 每行一条)" : "Initial Goals (one per line)"}</span>
                  <span className="muted">
                    {zh ? "已预填红队攻击向量，将按优先级写入 Case Goal" : "Pre-filled from attack vectors"}
                  </span>
                </label>
                <textarea
                  id="disc-launch-goals"
                  className="input mono"
                  rows={3}
                  style={{ fontSize: 12, lineHeight: 1.5 }}
                  placeholder={
                    zh
                      ? "可选：每行一条测试目标，例如：\n未授权调用 /open/ListApiKeys 枚举租户 API Key\nconsole_proxy 参数篡改实现跨账号 BOLA"
                      : "Optional: one initial goal per line…"
                  }
                  value={launchGoalsText}
                  onChange={(e) => setLaunchGoalsText(e.target.value)}
                />
              </div>

              {/* Config 2-Column Grid */}
              <div className="disc-modal-grid">
                <div className="disc-modal-field">
                  <label className="disc-modal-label" htmlFor="disc-launch-case-id">
                    <span>{zh ? "Case ID（可选）" : "Case ID (optional)"}</span>
                  </label>
                  <input
                    id="disc-launch-case-id"
                    className="input input-compact mono"
                    placeholder={zh ? "留空自动生成（如 case-xxxx）" : "Leave blank to auto-generate"}
                    value={launchCaseId}
                    onChange={(e) => setLaunchCaseId(e.target.value)}
                  />
                </div>

                <div className="disc-modal-field">
                  <label className="disc-modal-label" htmlFor="disc-launch-provider">
                    <span>{zh ? "LLM Provider" : "LLM Provider"}</span>
                  </label>
                  <select
                    id="disc-launch-provider"
                    className="disc-select-sm"
                    style={{ width: "100%" }}
                    value={selectedProviderId}
                    onChange={(e) => setSelectedProviderId(e.target.value)}
                  >
                    <option value="">{zh ? "默认（首个已配置）" : "Default provider"}</option>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.default_model})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="disc-modal-field">
                  <label className="disc-modal-label" htmlFor="disc-launch-sandbox">
                    <span>{zh ? "沙箱后端" : "Sandbox Backend"}</span>
                  </label>
                  <select
                    id="disc-launch-sandbox"
                    className="disc-select-sm"
                    style={{ width: "100%" }}
                    value={launchSandbox}
                    onChange={(e) =>
                      setLaunchSandbox(e.target.value as "local_workspace" | "docker")
                    }
                  >
                    <option value="local_workspace">{zh ? "本地隔离工作区（默认）" : "Local isolated workspace"}</option>
                    <option value="docker">{zh ? "Docker 容器沙箱" : "Docker container sandbox"}</option>
                  </select>
                </div>

                <div className="disc-modal-field">
                  <label className="disc-modal-label" htmlFor="disc-launch-workers">
                    <span>{zh ? "并发 Swarm Worker 数" : "Concurrent Workers"}</span>
                  </label>
                  <input
                    id="disc-launch-workers"
                    type="number"
                    min={1}
                    max={8}
                    className="input input-compact mono"
                    value={launchWorkers}
                    onChange={(e) => setLaunchWorkers(Number(e.target.value) || 2)}
                  />
                </div>
              </div>

              {launchSandbox === "docker" && (
                <div className="disc-modal-field">
                  <label className="disc-modal-label" htmlFor="disc-launch-docker-img">
                    <span>{zh ? "Docker 镜像" : "Docker Image"}</span>
                  </label>
                  <input
                    id="disc-launch-docker-img"
                    className="input input-compact mono"
                    value={launchDockerImg}
                    onChange={(e) => setLaunchDockerImg(e.target.value)}
                  />
                </div>
              )}

              {/* Switch Toggles */}
              <div className="disc-modal-switches">
                <Switch
                  checked={launchSeedHandoff}
                  onChange={setLaunchSeedHandoff}
                  label={zh ? "注入 RECON_STATE / 预发现端点" : "Seed RECON_STATE & endpoints"}
                />
                <Switch
                  checked={launchWebIntel}
                  onChange={setLaunchWebIntel}
                  label={zh ? "启用 Web 漏洞情报检索" : "Enable Web Vuln Intel"}
                />
                <Switch
                  checked={launchIsolateScope}
                  onChange={setLaunchIsolateScope}
                  label={zh ? "单点独立 Scope（不共享跨案）" : "Isolate Case Scope"}
                />
                <Switch
                  checked={launchIgnoreRisk}
                  onChange={setLaunchIgnoreRisk}
                  label={zh ? "自动放行高危操作审批" : "Auto-approve risk gates"}
                />
                <Switch
                  checked={asWildcard}
                  onChange={setAsWildcard}
                  label={zh ? "子域按 *.sub 泛域名入 Scope" : "Approve subdomains as *.sub"}
                />
                <Switch
                  checked={launchOpenAfterCreate}
                  onChange={setLaunchOpenAfterCreate}
                  label={zh ? "建案后立即跳转进入作战台" : "Open Case immediately after create"}
                />
              </div>
            </div>

            <div className="disc-modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                disabled={busyLaunchScan}
                onClick={() => setLaunchDraftIds(null)}
              >
                {zh ? "取消" : "Cancel"}
              </button>
              <div className="row" style={{ gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busyLaunchScan}
                  onClick={() => void handleLaunchScan(false)}
                >
                  {busyLaunchScan
                    ? zh
                      ? "正在创建…"
                      : "Creating…"
                    : zh
                      ? "仅新建 Case（先配凭证）"
                      : "Create Case Only"}
                </button>
                <button
                  type="button"
                  className="disc-btn-cta"
                  disabled={busyLaunchScan}
                  onClick={() => void handleLaunchScan(true)}
                >
                  <IconPlay />
                  <span>
                    {busyLaunchScan
                      ? zh
                        ? "建案启动中…"
                        : "Starting…"
                      : zh
                        ? "新建 Case 并启动扫描"
                        : "Create & Start Mission"}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
