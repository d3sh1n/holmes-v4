import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import {
  MAX_REPO_ZIP_BYTES,
  api,
  downloadTextFile,
  formatByteSize,
  subscribeCaseStream,
} from "../api";
import { t, type Lang } from "../i18n";
import {
  formatTargetLabel,
  normalizeTargetInputPaste,
  parseTargetSpecs,
} from "../targetUtils";
import {
  DEFAULT_WEB_INTEL_POLICY,
  type AssetProgramOverview,
  type AuthProfileEntry,
  type BoundaryPolicy,
  type CaseExecutionPhase,
  type CaseOverview,
  type CaseSnapshot,
  type CaseTelemetrySummary,
  type CaseTraceReport,
  type Finding,
  type Goal,
  type GoalStatus,
  type MissionMode,
  type ProviderConfig,
  type RepoZipUploadProgress,
  type RiskCoverageResponse,
  type RiskTier,
  type TargetSpec,
  type TokenUsageSnapshot,
  type TrafficSearchResult,
  type VerificationAssurance,
  type WhiteboxCaseCoverage,
  type CodeProofSpan,
} from "../types";
import { ArtifactDrawer } from "./ArtifactDrawer";
import { AttackGraph } from "./AttackGraph";
import { BrowserTakeoverPanel } from "./BrowserTakeoverPanel";
import { EndpointLedger } from "./EndpointLedger";
import {
  IconActivity,
  IconAlertTriangle,
  IconArrowLeft,
  IconBrainCircuit,
  IconCheck,
  IconChevronRight,
  IconCode,
  IconCompass,
  IconCopy,
  IconCornerDownRight,
  IconFileText,
  IconFolderGit,
  IconGitBranch,
  IconGlobe,
  IconLayers,
  IconLock,
  IconPause,
  IconPlay,
  IconPlus,
  IconRefresh,
  IconSearch,
  IconSend,
  IconShieldAlert,
  IconSliders,
  IconSparkles,
  IconSquare,
  IconTerminal,
  IconUpload,
  IconX,
  Switch,
} from "./Icons";
import { MarkdownView } from "./MarkdownView";
import { OperatorActionInbox } from "./OperatorActionInbox";
import {
  ProxyConfigEditor,
  formatMaskedProxyConfig,
  maskRawProxyUrl,
} from "./ProxyConfigEditor";
import { WebIntelPolicyEditor } from "./WebIntelPolicyEditor";

export type WorkbenchTab =
  | "exec"
  | "browser"
  | "traffic"
  | "trace"
  | "workspace"
  | "cognition"
  | "graph"
  | "findings"
  | "operator_actions"
  | "approvals"
  | "endpoints";

type Tab = WorkbenchTab;

const RISK_ACTION_CLASSES = [
  "local_analysis",
  "osint_query",
  "network_read",
  "network_write",
  "exploit_delivery",
  "credential_use",
  "out_of_scope_egress",
  "destructive_op",
] as const;

function severityDotClass(sev?: string): string {
  const s = (sev || "").toLowerCase();
  if (s === "critical" || s === "high") return s;
  if (s === "medium") return "medium";
  if (s === "low") return "low";
  return "info";
}

function providerHasExternalWebSearch(p: ProviderConfig): boolean {
  const wi: unknown = p.web_intel;
  if (!wi) return false;
  if (typeof wi === "string") return wi.trim().length > 0;
  if (typeof wi === "object" && "enabled" in wi) {
    return Boolean((wi as { enabled?: unknown }).enabled);
  }
  return false;
}

/**
 * Derive a safe `METHOD https://host/*` approval pattern from an approval summary (#19, #41.2).
 * Strips `verification replay ` / `redirect hop ` prefixes and refuses non-HTTP / shell-command
 * summaries so shell commands can never become wildcard auto-approvals.
 */
function deriveSafeApprovalPattern(summary: string): string | null {
  const cleaned = summary
    .trim()
    .replace(/^(?:verification replay|redirect hop)\s+/i, "")
    .trim();
  if (/[*;&|`$<>\\\r\n]/.test(cleaned)) {
    return null;
  }
  const m = cleaned.match(/^([A-Z]+)\s+(https?:\/\/[^/\s?#]+)(\/.*)?$/i);
  if (!m) return null;
  return `${m[1].toUpperCase()} ${m[2]}/*`;
}

function inferProjectedHeaderName(obj: Record<string, unknown>): string {
  if (typeof obj.header_name === "string" && obj.header_name.trim()) {
    return obj.header_name.trim();
  }
  if (obj.headers && typeof obj.headers === "object" && !Array.isArray(obj.headers)) {
    const keys = Object.keys(obj.headers as Record<string, unknown>).filter((k) => k.trim());
    if (keys.length > 0) return keys[0];
  }
  const kind = typeof obj.auth_kind === "string" ? obj.auth_kind.trim().toLowerCase() : "";
  if (kind === "bearer" || kind === "basic") return "Authorization";
  if (kind === "cookie") return "Cookie";
  if (kind === "api_key") return "X-API-Key";
  if (kind === "custom_header") return "Custom-Header";
  return obj.bearer || obj.token ? "Authorization" : "Cookie";
}

export function resolveSubmittedAuthHeader(
  kind: "Cookie" | "Authorization" | "Custom",
  customHeaderName: string,
  rawValue: string
): { headerName: string; headerValue: string } | { errorZh: string; errorEn: string } {
  const trimmedVal = rawValue.trim();
  if (!trimmedVal) {
    return {
      errorZh: "请填写 Header 凭证值后再点击添加",
      errorEn: "Please enter a header credential value before adding",
    };
  }
  let effHeaderName =
    kind === "Custom" ? customHeaderName.trim().replace(/:+$/, "").trim() : kind;
  let effHeaderVal = trimmedVal;

  const pastedLine = trimmedVal.match(/^([!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}):\s+([\s\S]+)$/);
  if (pastedLine) {
    const pName = pastedLine[1].trim();
    const pVal = pastedLine[2].trim();
    if (kind === "Custom") {
      if (!effHeaderName || effHeaderName.toLowerCase() === pName.toLowerCase()) {
        effHeaderName = effHeaderName || pName;
        effHeaderVal = pVal;
      }
    } else if (pName.toLowerCase() === kind.toLowerCase()) {
      effHeaderVal = pVal;
    } else {
      effHeaderName = pName;
      effHeaderVal = pVal;
    }
  }

  if (!effHeaderName) {
    return {
      errorZh: "请填写自定义 Header 名称（如 X-Token / ssoSessionId / X-API-Key）",
      errorEn: "Please enter a custom HTTP header name (e.g. X-Token / X-API-Key)",
    };
  }
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(effHeaderName)) {
    return {
      errorZh: `非法 HTTP Header 名称 "${effHeaderName}"（不可包含空格、冒号或中文）`,
      errorEn: `Invalid HTTP header name "${effHeaderName}" (no spaces or colons allowed)`,
    };
  }
  if (!effHeaderVal) {
    return {
      errorZh: "解析后的 Header 凭证值不能为空",
      errorEn: "Header credential value cannot be empty",
    };
  }
  return { headerName: effHeaderName, headerValue: effHeaderVal };
}

function parseCaseAuthProfilesSafe(raw?: string | null): AuthProfileEntry[] {
  if (!raw || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed
        .filter((item) => item && typeof item === "object")
        .map((item) => {
          const obj = item as Record<string, unknown>;
          const role = String(obj.role || obj.name || obj.id || "").trim();
          const hdrName = inferProjectedHeaderName(obj);
          const hdrVal = String(
            obj.header_value ||
              (obj.bearer ? `Bearer ${String(obj.bearer)}` : obj.cookies || obj.token || "")
          );
          const fp =
            typeof obj.secret_fingerprint === "string" && obj.secret_fingerprint.trim()
              ? obj.secret_fingerprint.trim()
              : undefined;
          return {
            id: String(obj.id || role),
            role,
            header_name: hdrName,
            header_value: hdrVal,
            secret_fingerprint: fp,
            auth_kind: typeof obj.auth_kind === "string" ? obj.auth_kind : undefined,
            verified: typeof obj.verified === "boolean" ? obj.verified : undefined,
            notes: typeof obj.notes === "string" ? obj.notes : undefined,
          };
        })
        .filter((e) => Boolean(e.role) && !e.role.startsWith("_"));
    }
    if (parsed && typeof parsed === "object") {
      return Object.entries(parsed as Record<string, unknown>)
        .filter(([k]) => Boolean(k.trim()) && !k.trim().startsWith("_"))
        .map(([k, v]) => {
          const obj = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
          const hdrVal =
            typeof v === "string"
              ? v
              : String(
                  obj.header_value ||
                    (obj.bearer ? `Bearer ${String(obj.bearer)}` : obj.cookies || "")
                );
          return {
            id: k,
            role: k,
            header_name: inferProjectedHeaderName(obj),
            header_value: hdrVal,
            secret_fingerprint:
              typeof obj.secret_fingerprint === "string" && obj.secret_fingerprint.trim()
                ? obj.secret_fingerprint.trim()
                : undefined,
            notes: typeof obj.notes === "string" ? obj.notes : undefined,
          };
        })
        .filter((e) => Boolean(e.role));
    }
  } catch {
    // ignore malformed vault JSON
  }
  return [];
}

function formatCompactTokens(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(Math.round(n));
}

function formatGoalRoleBadge(role?: string): { label: string; cls: string } | null {
  if (!role) return null;
  const lc = role.trim().toLowerCase();
  if (!lc) return null;
  if (lc === "operator") return { label: "Operator", cls: "b-amber" };
  if (lc === "lead") return { label: "Lead", cls: "b-cyan" };
  if (lc === "strategist" || lc === "architect") {
    return { label: "Architect", cls: "b-violet" };
  }
  return {
    label: lc.charAt(0).toUpperCase() + lc.slice(1),
    cls: "b-muted",
  };
}

function resolveFindingAssurance(f: Finding): VerificationAssurance | null {
  if (f.status !== "verified" && f.status !== "signed") return null;
  const verifs = f.verifications || [];
  for (let i = verifs.length - 1; i >= 0; i -= 1) {
    if (verifs[i].outcome === "verified") {
      if (verifs[i].assurance_level) return verifs[i].assurance_level!;
      break;
    }
  }
  return (f.verification as Record<string, unknown>)?.kind === "static_code_proof"
    ? "static_verified"
    : "dynamic_reproduced";
}

function assuranceBadgeLabel(level: VerificationAssurance): string {
  switch (level) {
    case "dynamic_reproduced":
      return "Dynamic";
    case "static_verified":
      return "Static";
    case "static_conditional":
      return "Static (Conditional)";
  }
}

function assuranceBadgeClass(level: VerificationAssurance): string {
  switch (level) {
    case "dynamic_reproduced":
      return "b-green";
    case "static_verified":
      return "";
    case "static_conditional":
      return "b-amber";
  }
}

export function CaseWorkbench({
  caseId,
  providers,
  programs,
  lang,
  initialTab,
  focusFindingId,
  returnToLabel,
  onFocusFindingChange,
  onTabChange,
  onCaseSync,
  onOpenProgram,
  onOpenSettings,
  onBack,
}: {
  caseId: string;
  providers: ProviderConfig[];
  programs?: AssetProgramOverview[];
  lang: Lang;
  initialTab?: Tab;
  focusFindingId?: string | null;
  returnToLabel?: string | null;
  onFocusFindingChange?: (findingId: string | null) => void;
  onTabChange?: (tab: Tab) => void;
  onCaseSync?: (overview: CaseOverview, missionRunning: boolean) => void;
  onOpenProgram?: (programId: string) => void;
  onOpenSettings?: () => void;
  onBack: () => void;
}) {
  const [snap, setSnap] = useState<CaseSnapshot | null>(null);
  const [tab, setTabState] = useState<Tab>(initialTab || "exec");
  const selectTab = useCallback(
    (next: Tab) => {
      setTabState(next);
      onTabChange?.(next);
    },
    [onTabChange]
  );
  const [liveConnected, setLiveConnected] = useState(false);
  const [livePulse, setLivePulse] = useState<string>("idle");
  const [streamingText, setStreamingText] = useState<string>("");
  const [activeTool, setActiveTool] = useState<string | null>(null);
  const [showRejectedFindings, setShowRejectedFindings] = useState(false);
  const [findingSev, setFindingSev] = useState<string>("all");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    focusFindingId || null
  );
  const selectFinding = useCallback(
    (fid: string | null) => {
      setSelectedFindingId(fid);
      onFocusFindingChange?.(fid);
      if (tabBodyRef.current) {
        tabBodyRef.current.scrollTop = 0;
      }
    },
    [onFocusFindingChange]
  );
  const [curatingFindings, setCuratingFindings] = useState(false);
  const [tokenUsage, setTokenUsage] = useState<TokenUsageSnapshot>({
    input_tokens: 0,
    output_tokens: 0,
    cached_input_tokens: 0,
    llm_calls: 0,
  });
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Draggable 1px split handle state
  const [chatPaneWidth, setChatPaneWidth] = useState<number>(332);
  const [splitDragging, setSplitDragging] = useState<boolean>(false);
  const splitStartRef = useRef<{ x: number; w: number }>({ x: 0, w: 332 });

  useEffect(() => {
    if (!splitDragging) return;
    const onMove = (e: MouseEvent) => {
      const next = Math.min(620, Math.max(270, splitStartRef.current.w + (e.clientX - splitStartRef.current.x)));
      setChatPaneWidth(next);
    };
    const onUp = () => setSplitDragging(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [splitDragging]);

  // 3D Mission Control Pod state (synced with snap.state.policy & snap.active_mission)
  const [selectedProvider, setSelectedProvider] = useState<string>(providers[0]?.id || "");
  const [selectedMode, setSelectedMode] = useState<MissionMode>("autonomous");
  const selectedModeRef = useRef<MissionMode>("autonomous");
  selectedModeRef.current = selectedMode;
  const [selectedWorkers, setSelectedWorkers] = useState<number>(4);
  const selectedWorkersRef = useRef<number>(4);
  selectedWorkersRef.current = selectedWorkers;
  const [missionApplying, setMissionApplying] = useState<boolean>(false);
  const missionCtrlDirtyRef = useRef<{ provider: boolean; mode: boolean; workers: boolean }>({
    provider: false,
    mode: false,
    workers: false,
  });
  const wasMissionRunningRef = useRef<boolean>(false);
  const quickPolicyQueueRef = useRef<Promise<void>>(Promise.resolve());

  // Chat / Steering / Hint state + smart auto-scroll
  const [chatInput, setChatInput] = useState("");
  const [steeringMode, setSteeringMode] = useState(false);
  const chatScrollRef = useRef<HTMLDivElement | null>(null);
  const stickBottomRef = useRef(true);
  const [showJumpBottom, setShowJumpBottom] = useState(false);

  // Direct sandbox shell + Exec / Traffic filters
  const [shellCmd, setShellCmd] = useState("");
  const [shellBusy, setShellBusy] = useState(false);
  const [execQuery, setExecQuery] = useState("");
  const [execStatusFilter, setExecStatusFilter] = useState<"all" | "succeeded" | "failed" | "denied">("all");
  const [execSignalOnly, setExecSignalOnly] = useState(true);
  const [trafficQuery, setTrafficQuery] = useState("");
  const [trafficCodeFilter, setTrafficCodeFilter] = useState<"all" | "2xx" | "3xx" | "4xx" | "5xx">("all");
  const [trafficSignalOnly, setTrafficSignalOnly] = useState(true);

  // Artifact Drawer & Workspace state
  const [artifactView, setArtifactView] = useState<{
    hash: string;
    byte_len?: number;
    content: string;
    truncated?: boolean;
    envelope?: unknown;
  } | null>(null);
  const [wsScope, setWsScope] = useState<string>("");
  const [wsFiles, setWsFiles] = useState<string[]>([]);
  const [wsFileQuery, setWsFileQuery] = useState<string>("");
  const [wsPreview, setWsPreview] = useState<{
    path: string;
    content: string;
    byte_len?: number;
    truncated?: boolean;
    binary?: boolean;
  } | null>(null);
  const [wsEditText, setWsEditText] = useState<string>("");
  const [wsEditing, setWsEditing] = useState<boolean>(false);
  const [wsSaving, setWsSaving] = useState<boolean>(false);
  const [approvingIds, setApprovingIds] = useState<Record<string, boolean>>({});

  // Trace, Credential Vault & RECON_STATE.md panel state
  const [traceData, setTraceData] = useState<CaseTraceReport | null>(null);
  const [traceLoaded, setTraceLoaded] = useState(false);
  const [traceKindFilter, setTraceKindFilter] = useState<"all" | "llm" | "tool" | "err">("all");
  const [traceQuery, setTraceQuery] = useState("");
  const [reconText, setReconText] = useState<string>("");
  const [reconBaseText, setReconBaseText] = useState<string>("");
  const reconTextRef = useRef<string>("");
  reconTextRef.current = reconText;
  const [reconDirty, setReconDirty] = useState(false);
  const reconDirtyRef = useRef(false);
  reconDirtyRef.current = reconDirty;
  const [reconSaving, setReconSaving] = useState(false);
  const [authProfiles, setAuthProfiles] = useState<AuthProfileEntry[]>([]);
  const [authDirty, setAuthDirty] = useState(false);
  const authDirtyRef = useRef(false);
  authDirtyRef.current = authDirty;
  const [authSaving, setAuthSaving] = useState(false);
  const [newRoleName, setNewRoleName] = useState("");
  const [newRoleKind, setNewRoleKind] = useState<"Cookie" | "Authorization" | "Custom">("Cookie");
  const [newCustomHeaderName, setNewCustomHeaderName] = useState("");
  const [newRoleVal, setNewRoleVal] = useState("");
  const [newRoleNotes, setNewRoleNotes] = useState("");
  const [authFeedback, setAuthFeedback] = useState<{ kind: "error" | "ok"; text: string } | null>(
    null
  );

  // Traffic Search & HAR Import + 2D Risk Coverage state (#95 Steps 2 & 3)
  const [tsKeyword, setTsKeyword] = useState("");
  const [tsMethod, setTsMethod] = useState("");
  const [tsStatus, setTsStatus] = useState("");
  const [tsHeader, setTsHeader] = useState("");
  const [tsOffset, setTsOffset] = useState(0);
  const [tsData, setTsData] = useState<TrafficSearchResult | null>(null);
  const [tsLoading, setTsLoading] = useState(false);
  const [harImporting, setHarImporting] = useState(false);
  const harInputRef = useRef<HTMLInputElement | null>(null);
  const [riskCoverageData, setRiskCoverageData] = useState<RiskCoverageResponse | null>(null);

  // Verification & Report export state
  const [verifyingIds, setVerifyingIds] = useState<Record<string, boolean>>({});
  const [verifyingAll, setVerifyingAll] = useState(false);
  const [exportIncludeSecrets, setExportIncludeSecrets] = useState(false);
  const [reportState, setReportState] = useState<{ format: "md" | "json" | "sarif"; text: string } | null>(
    null
  );

  // Dynamic Target, Goal & Policy Editor state
  const [addTargetKind, setAddTargetKind] = useState<TargetSpec["kind"]>("organization");
  const [addTargetVal, setAddTargetVal] = useState("");
  const [addTargetId, setAddTargetId] = useState("");
  const [addOrgAliases, setAddOrgAliases] = useState("");
  const [addOrgIcp, setAddOrgIcp] = useState("");
  const [addWildcardExcl, setAddWildcardExcl] = useState("");
  const repoZipInputRef = useRef<HTMLInputElement | null>(null);
  const wsRepoZipInputRef = useRef<HTMLInputElement | null>(null);
  const repoZipAbortRef = useRef<AbortController | null>(null);
  const [repoZipUploading, setRepoZipUploading] = useState(false);
  const [repoZipDragOver, setRepoZipDragOver] = useState(false);
  const [repoZipBoundOrigin, setRepoZipBoundOrigin] = useState("");
  const [repoZipPassword, setRepoZipPassword] = useState("");
  const [repoZipUnwrapRoot, setRepoZipUnwrapRoot] = useState(true);
  const [wsShowZipUpload, setWsShowZipUpload] = useState(false);
  const [repoZipProgress, setRepoZipProgress] = useState<RepoZipUploadProgress | null>(null);
  const [repoZipName, setRepoZipName] = useState("");
  const [goalTitle, setGoalTitle] = useState("");
  const [goalParentId, setGoalParentId] = useState("");
  const [goalPriority, setGoalPriority] = useState(70);
  const [telemetryCollapsed, setTelemetryCollapsed] = useState(false);
  const [policyDraft, setPolicyDraft] = useState<BoundaryPolicy | null>(null);
  const [policyDirty, setPolicyDirty] = useState(false);
  const policyDirtyRef = useRef(false);
  const policyBaseRef = useRef<BoundaryPolicy | null>(null);
  const approvalCooldownUntilRef = useRef<number>(0);
  const patternsEditedRef = useRef(false);
  const [osintHostsText, setOsintHostsText] = useState<string>("");
  const [banPathInput, setBanPathInput] = useState("");
  const tabBodyRef = useRef<HTMLDivElement | null>(null);
  const activeCaseRef = useRef(caseId);
  activeCaseRef.current = caseId;
  policyDirtyRef.current = policyDirty;

  const updatePolicyDraft = (next: BoundaryPolicy, patternsEdited = false) => {
    if (!policyDirtyRef.current && snap) {
      policyBaseRef.current = snap.state.policy;
    }
    setPolicyDraft(next);
    setPolicyDirty(true);
    policyDirtyRef.current = true;
    if (patternsEdited) {
      patternsEditedRef.current = true;
    }
  };

  const flashNotice = useCallback((msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((prev) => (prev === msg ? null : prev));
    }, 3000);
  }, []);

  const refreshTimerRef = useRef<number | null>(null);
  const refreshInFlightRef = useRef(false);
  const refreshQueuedRef = useRef(false);
  const refreshLatestRef = useRef<() => Promise<void>>(async () => {});
  const traceInFlightRef = useRef(false);

  const refresh = useCallback(async () => {
    if (refreshInFlightRef.current) {
      refreshQueuedRef.current = true;
      return;
    }
    const reqCaseId = caseId;
    refreshInFlightRef.current = true;
    try {
      const data = await api.getCase(reqCaseId);
      if (activeCaseRef.current !== reqCaseId) return;
      setSnap(data);
      onCaseSync?.(data.overview, data.mission_running);
      if (!policyDirtyRef.current) {
        setPolicyDraft(data.state.policy);
        policyBaseRef.current = data.state.policy;
        setOsintHostsText((data.state.policy.osint_allowed_hosts || []).join(", "));
      }
      if (data.token_usage) {
        setTokenUsage(data.token_usage);
      }
      if (!data.mission_running) {
        setActiveTool(null);
        setStreamingText("");
      }
    } catch (e) {
      if (activeCaseRef.current === reqCaseId) {
        setError((e as Error).message);
      }
    } finally {
      refreshInFlightRef.current = false;
      if (refreshQueuedRef.current) {
        refreshQueuedRef.current = false;
        void refreshLatestRef.current();
      }
    }
  }, [caseId, onCaseSync]);
  refreshLatestRef.current = refresh;

  const scheduleRefresh = useCallback(() => {
    if (refreshTimerRef.current !== null) return;
    refreshTimerRef.current = window.setTimeout(() => {
      refreshTimerRef.current = null;
      void refreshLatestRef.current();
    }, 250);
  }, []);

  const loadTraceAndRecon = useCallback(async () => {
    if (traceInFlightRef.current) return;
    const reqCaseId = caseId;
    traceInFlightRef.current = true;
    try {
      const tr = await api.getTrace(reqCaseId);
      if (activeCaseRef.current !== reqCaseId) return;
      setTraceData(tr);
      setTraceLoaded(true);
      if (!reconDirtyRef.current) {
        const nextRecon = tr.recon_state ?? "";
        setReconText(nextRecon);
        setReconBaseText(nextRecon);
      }
      if (!authDirtyRef.current) {
        setAuthProfiles(parseCaseAuthProfilesSafe(tr.auth_profiles));
      }
    } catch {
      // ignore transient trace poll failure
    } finally {
      traceInFlightRef.current = false;
    }
  }, [caseId]);

  const loadTrafficIndexAndRisk = useCallback(
    async (customOffset?: number) => {
      const reqCaseId = caseId;
      const effOffset = customOffset ?? tsOffset;
      setTsLoading(true);
      try {
        const parsedStatus = tsStatus.trim() ? Number(tsStatus.trim()) : undefined;
        const [trRes, rcRes] = await Promise.all([
          api.searchTraffic(reqCaseId, {
            body_contains: tsKeyword.trim() || undefined,
            method: tsMethod || undefined,
            status:
              parsedStatus !== undefined && Number.isFinite(parsedStatus) && parsedStatus >= 100
                ? parsedStatus
                : undefined,
            header_name: tsHeader.trim() || undefined,
            limit: 20,
            offset: effOffset,
          }),
          api.getRiskCoverage(reqCaseId),
        ]);
        if (activeCaseRef.current !== reqCaseId) return;
        setTsData(trRes);
        setRiskCoverageData(rcRes);
      } catch {
        // ignore transient fetch errors
      } finally {
        if (activeCaseRef.current === reqCaseId) {
          setTsLoading(false);
        }
      }
    },
    [caseId, tsKeyword, tsMethod, tsStatus, tsHeader, tsOffset]
  );

  const handleImportHarFile = useCallback(
    async (file: File) => {
      setHarImporting(true);
      try {
        const rawText = await file.text();
        const parsed = JSON.parse(rawText) as unknown;
        const rep = await api.importTraffic(caseId, {
          har: parsed,
          source_label: file.name,
        });
        await refresh();
        setTsOffset(0);
        await loadTrafficIndexAndRisk(0);
        flashNotice(
          lang === "zh"
            ? `已导入 ${rep.imported_count} 条流量（跳过静态 ${rep.skipped_static_count}，越界剥离 ${rep.stripped_out_of_scope_count + rep.stripped_denied_count}）`
            : `Imported ${rep.imported_count} exchanges (${rep.skipped_static_count} static skipped, ${rep.stripped_out_of_scope_count + rep.stripped_denied_count} stripped)`
        );
      } catch (e) {
        setError((e as Error).message);
      } finally {
        setHarImporting(false);
        if (harInputRef.current) {
          harInputRef.current.value = "";
        }
      }
    },
    [caseId, flashNotice, lang, loadTrafficIndexAndRisk, refresh]
  );

  useEffect(() => {
    setRepoZipBoundOrigin("");
    setRepoZipPassword("");
    setWsShowZipUpload(false);
    return () => {
      repoZipAbortRef.current?.abort();
    };
  }, [caseId]);

  const handleUploadRepoZip = useCallback(
    async (file: File) => {
      if (repoZipUploading) return;
      if (!file.name.toLowerCase().endsWith(".zip")) {
        setError(
          lang === "zh"
            ? `仅支持 .zip 格式压缩包（当前文件：${file.name}）。`
            : `Only .zip archives are supported (got: ${file.name}).`
        );
        return;
      }
      if (file.size <= 0) {
        setError(lang === "zh" ? `文件 ${file.name} 为空。` : `File ${file.name} is empty.`);
        return;
      }
      if (file.size > MAX_REPO_ZIP_BYTES) {
        setError(
          lang === "zh"
            ? `文件超过 5 GiB 上限（当前 ${formatByteSize(file.size)}）。`
            : `File exceeds the 5 GiB limit (got ${formatByteSize(file.size)}).`
        );
        return;
      }
      const trimmedId = addTargetId.trim();
      if (trimmedId && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(trimmedId)) {
        setError(
          lang === "zh"
            ? "仓库 ID 需为 1–64 位 ASCII 字母、数字、- 或 _，且不能以 - 开头。"
            : "Repo ID must be 1–64 ASCII letters, digits, '-' or '_', not starting with '-'."
        );
        return;
      }
      const reqCaseId = caseId;
      const ctrl = new AbortController();
      repoZipAbortRef.current = ctrl;
      setRepoZipUploading(true);
      setRepoZipName(file.name);
      setRepoZipProgress({ loaded: 0, total: file.size, percent: 0, phase: "uploading" });
      try {
        const res = await api.uploadCaseRepoZip(reqCaseId, {
          file,
          id: trimmedId || undefined,
          bound_web_origin: repoZipBoundOrigin.trim() || undefined,
          unwrap_single_root: repoZipUnwrapRoot,
          password: repoZipPassword || undefined,
          onProgress: (p) => {
            if (activeCaseRef.current === reqCaseId) setRepoZipProgress(p);
          },
          signal: ctrl.signal,
        });
        if (activeCaseRef.current !== reqCaseId) return;
        setAddTargetId("");
        setAddTargetVal("");
        setRepoZipPassword("");
        setWsShowZipUpload(false);
        const skipNote =
          res.skipped_symlinks > 0
            ? lang === "zh"
              ? `，跳过 ${res.skipped_symlinks} 个符号链接`
              : `, skipped ${res.skipped_symlinks} symlink(s)`
            : "";
        flashNotice(
          lang === "zh"
            ? `已上传并挂载 repo:${res.repo_id}（${res.extracted_files} 个文件，${formatByteSize(res.extracted_bytes)}${skipNote}）`
            : `Uploaded & mounted repo:${res.repo_id} (${res.extracted_files} files, ${formatByteSize(res.extracted_bytes)}${skipNote})`
        );
        await refresh();
      } catch (e) {
        if (activeCaseRef.current === reqCaseId) {
          if (e instanceof DOMException && e.name === "AbortError") {
            flashNotice(lang === "zh" ? "已取消上传" : "Upload cancelled");
          } else {
            setError((e as Error).message);
          }
        }
      } finally {
        if (activeCaseRef.current === reqCaseId) {
          setRepoZipUploading(false);
          setRepoZipProgress(null);
          setRepoZipName("");
        }
        repoZipAbortRef.current = null;
        if (repoZipInputRef.current) {
          repoZipInputRef.current.value = "";
        }
      }
    },
    [
      addTargetId,
      caseId,
      flashNotice,
      lang,
      refresh,
      repoZipBoundOrigin,
      repoZipPassword,
      repoZipUnwrapRoot,
      repoZipUploading,
    ]
  );

  useEffect(() => {
    if (initialTab) {
      setTabState(initialTab);
    }
  }, [initialTab]);

  useEffect(() => {
    setSelectedFindingId(focusFindingId || null);
  }, [focusFindingId, caseId]);

  useEffect(() => {
    if (tabBodyRef.current) {
      tabBodyRef.current.scrollTop = 0;
    }
  }, [tab, caseId]);

  useEffect(() => {
    if (!snap) {
      wasMissionRunningRef.current = false;
      if (!missionCtrlDirtyRef.current.provider && !selectedProvider && providers.length > 0) {
        setSelectedProvider(providers[0].id);
      }
      return;
    }
    if (wasMissionRunningRef.current && !snap.mission_running) {
      missionCtrlDirtyRef.current = { provider: false, mode: false, workers: false };
    }
    wasMissionRunningRef.current = snap.mission_running;

    const authMode: MissionMode =
      snap.state.policy.mission_mode ?? snap.active_mission?.mode ?? "autonomous";
    const authWorkers: number = snap.state.policy.max_concurrent_workers ?? 4;
    const rawProv =
      snap.active_mission?.provider_id || snap.state.policy.preferred_provider_id || "";
    const authProvider =
      rawProv && (providers.length === 0 || providers.some((p) => p.id === rawProv))
        ? rawProv
        : providers[0]?.id || "";

    if (!missionCtrlDirtyRef.current.mode) {
      setSelectedMode(authMode);
      selectedModeRef.current = authMode;
    }
    if (!missionCtrlDirtyRef.current.workers) {
      setSelectedWorkers(authWorkers);
      selectedWorkersRef.current = authWorkers;
    }
    if (!missionCtrlDirtyRef.current.provider) {
      setSelectedProvider(authProvider);
    }
  }, [snap, providers, selectedProvider]);

  useEffect(() => {
    if (!snap?.curator_status?.running && !curatingFindings) return;
    const timer = window.setInterval(() => {
      void refresh();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [snap?.curator_status?.running, curatingFindings, refresh]);

  useEffect(() => {
    refreshInFlightRef.current = false;
    refreshQueuedRef.current = false;
    traceInFlightRef.current = false;
    setSnap(null);
    setStreamingText("");
    setActiveTool(null);
    setArtifactView(null);
    setReportState(null);
    setWsPreview(null);
    setWsEditing(false);
    setWsEditText("");
    setWsScope("");
    setWsFiles([]);
    setWsFileQuery("");
    setFindingSev("all");
    setTraceData(null);
    setTraceLoaded(false);
    setReconText("");
    setReconBaseText("");
    setReconDirty(false);
    reconDirtyRef.current = false;
    setApprovingIds({});
    setAuthProfiles([]);
    setAuthDirty(false);
    authDirtyRef.current = false;
    setNewRoleName("");
    setNewRoleVal("");
    setNewRoleNotes("");
    setTsKeyword("");
    setTsMethod("");
    setTsStatus("");
    setTsHeader("");
    setTsOffset(0);
    setTsData(null);
    setRiskCoverageData(null);
    setShellCmd("");
    setChatInput("");
    setGoalParentId("");
    setAddTargetId("");
    setPolicyDraft(null);
    setPolicyDirty(false);
    policyDirtyRef.current = false;
    patternsEditedRef.current = false;
    missionCtrlDirtyRef.current = { provider: false, mode: false, workers: false };
    wasMissionRunningRef.current = false;
    setMissionApplying(false);
    setOsintHostsText("");
    setError(null);
    setNotice(null);
    setTokenUsage({ input_tokens: 0, output_tokens: 0, llm_calls: 0 });
    void refresh();
    const stop = subscribeCaseStream(
      caseId,
      (ev) => {
        const kind = String(ev.event || "update");
        if (kind === "chat_delta") {
          const delta = String(ev.delta || "");
          if (delta) {
            setStreamingText((prev) => prev + delta);
            setLivePulse(`${ev.actor_id || "lead"}: streaming…`);
          }
        } else if (kind === "tool_call_started") {
          const preview = String(ev.args_preview || "");
          setActiveTool(`${ev.actor_id || "agent"}: ${ev.tool_name}(${preview})`);
          setLivePulse(`tool: ${ev.tool_name}`);
        } else if (kind === "token_usage_updated") {
          setTokenUsage({
            input_tokens: Number(ev.input_tokens || 0),
            output_tokens: Number(ev.output_tokens || 0),
            cached_input_tokens: Number(ev.cached_input_tokens || 0),
            llm_calls: Number(ev.llm_calls || 0),
          });
        } else if (kind === "agent_progress") {
          const progressLabel = `${ev.actor_id}: ${ev.phase} (${ev.detail})`;
          setLivePulse(progressLabel);
          if (ev.actor_id === "lead-1" || ev.actor_id === "curator-1") {
            setActiveTool(progressLabel);
          }
          if (ev.actor_id === "curator-1") {
            scheduleRefresh();
          }
        } else if (kind === "chat_message") {
          setStreamingText("");
          setActiveTool(null);
          setLivePulse("chat_message");
          scheduleRefresh();
        } else if (kind === "execution_finished") {
          setActiveTool(null);
          setLivePulse(kind);
          scheduleRefresh();
        } else {
          setLivePulse(kind);
          scheduleRefresh();
        }
      },
      (connected) => {
        setLiveConnected(connected);
        if (connected) {
          scheduleRefresh();
        }
      }
    );
    return () => {
      stop();
      if (refreshTimerRef.current !== null) {
        window.clearTimeout(refreshTimerRef.current);
        refreshTimerRef.current = null;
      }
    };
  }, [caseId, refresh, scheduleRefresh]);

  // Fallback sync while SSE is transiently reconnecting during an active mission.
  useEffect(() => {
    if (!snap?.mission_running || snap.overview.operational_state !== "active" || liveConnected) {
      return;
    }
    const timer = window.setInterval(() => {
      void refresh();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [snap?.mission_running, snap?.overview.operational_state, liveConnected, refresh]);

  useEffect(() => {
    if (snap && tab === "approvals" && !policyDirtyRef.current) {
      setPolicyDraft(snap.state.policy);
      policyBaseRef.current = snap.state.policy;
      setOsintHostsText((snap.state.policy.osint_allowed_hosts || []).join(", "));
    }
  }, [snap?.overview.revision, tab]);

  useEffect(() => {
    if (tab !== "workspace") return;
    const reqCaseId = caseId;
    api
      .listWorkspace(reqCaseId, wsScope || undefined)
      .then((r) => {
        if (activeCaseRef.current === reqCaseId) setWsFiles(r.files);
      })
      .catch(() => {
        if (activeCaseRef.current === reqCaseId) setWsFiles([]);
      });
  }, [tab, wsScope, caseId, snap?.overview.revision]);

  // Decouple Trace & Vault polling from every Case revision event (#5): load on tab open and poll
  // calmly every 4s only while a mission is actively running.
  useEffect(() => {
    if (tab !== "trace") return;
    void loadTraceAndRecon();
    if (!snap?.mission_running) return;
    const timer = window.setInterval(() => {
      void loadTraceAndRecon();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [tab, caseId, snap?.mission_running, loadTraceAndRecon]);

  useEffect(() => {
    if (tab !== "trace" && tab !== "endpoints") return;
    void loadTrafficIndexAndRisk();
  }, [tab, caseId, snap?.overview.revision, loadTrafficIndexAndRisk]);

  // Smart auto-scroll chat container to bottom when new messages or streaming deltas arrive.
  useEffect(() => {
    const el = chatScrollRef.current;
    if (!el || !stickBottomRef.current) return;
    el.scrollTop = el.scrollHeight;
  }, [snap?.state.chat_messages.length, streamingText]);

  const evidenceHashes = useMemo(() => {
    const set = new Set<string>();
    if (!snap) return set;
    for (const f of Object.values(snap.state.findings || {})) {
      for (const h of f.artifact_hashes || []) set.add(h);
      for (const v of f.verifications || []) {
        for (const h of v.artifact_hashes || []) set.add(h);
      }
    }
    for (const p of Object.values(snap.state.primitives || {})) {
      for (const h of p.artifact_hashes || []) set.add(h);
    }
    for (const tObj of Object.values(snap.state.crystallized_tools || {})) {
      if (tObj.content_hash) set.add(tObj.content_hash);
    }
    return set;
  }, [snap]);

  const executions = useMemo(
    () =>
      snap
        ? Object.values(snap.state.executions).sort((a, b) => b.started_at_ms - a.started_at_ms)
        : [],
    [snap]
  );

  const isStaticAssetUrl = (preview: string) =>
    /\.(js|mjs|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot)(\?|$|\s)/i.test(preview);

  const isSignalTraffic = useCallback(
    (ex: (typeof executions)[number]) => {
      if (ex.artifact_hashes.some((h) => evidenceHashes.has(h))) return true;
      if (ex.status === "denied") return true;
      const code = ex.exit_code ?? 0;
      if (code === 0 || code === 404 || code === 502 || code === 504) return false;
      if (isStaticAssetUrl(ex.args_preview) && code >= 200 && code < 400) return false;
      if (/__holmes_404_|__probe_nonexistent__|soft[-_]?404/i.test(ex.args_preview)) return false;
      return true;
    },
    [evidenceHashes]
  );

  const isSignalExec = useCallback(
    (ex: (typeof executions)[number]) => {
      if (ex.tool === "proxy_connect") return false;
      if (ex.tool === "http_request" || ex.tool === "proxy_http") {
        return isSignalTraffic(ex);
      }
      if (ex.artifact_hashes.some((h) => evidenceHashes.has(h))) return true;
      if (ex.status === "denied") return true;
      if (ex.status === "failed" && ex.tool === "http_request") return false;
      return true;
    },
    [evidenceHashes, isSignalTraffic]
  );

  const filteredExecs = useMemo(() => {
    const q = execQuery.trim().toLowerCase();
    return executions.filter((ex) => {
      if (execSignalOnly && !q && !isSignalExec(ex)) return false;
      if (execStatusFilter !== "all" && ex.status !== execStatusFilter) return false;
      if (!q) return true;
      return (
        ex.args_preview.toLowerCase().includes(q) ||
        ex.tool.toLowerCase().includes(q) ||
        ex.actor_id.toLowerCase().includes(q)
      );
    });
  }, [executions, execQuery, execStatusFilter, execSignalOnly, isSignalExec]);

  const trafficExecs = useMemo(
    () => executions.filter((e) => e.tool === "http_request" || e.tool === "proxy_http"),
    [executions]
  );

  const signalTrafficCount = useMemo(
    () => trafficExecs.filter(isSignalTraffic).length,
    [trafficExecs, isSignalTraffic]
  );

  const signalExecCount = useMemo(
    () => executions.filter(isSignalExec).length,
    [executions, isSignalExec]
  );

  const filteredTraffic = useMemo(() => {
    const q = trafficQuery.trim().toLowerCase();
    return trafficExecs.filter((ex) => {
      if (trafficSignalOnly && !q && !isSignalTraffic(ex)) return false;
      const code = ex.exit_code ?? 0;
      if (trafficCodeFilter === "2xx" && (code < 200 || code >= 300)) return false;
      if (trafficCodeFilter === "3xx" && (code < 300 || code >= 400)) return false;
      if (trafficCodeFilter === "4xx" && (code < 400 || code >= 500)) return false;
      if (trafficCodeFilter === "5xx" && code < 500) return false;
      if (!q) return true;
      return ex.args_preview.toLowerCase().includes(q) || ex.actor_id.toLowerCase().includes(q);
    });
  }, [trafficExecs, trafficQuery, trafficCodeFilter, trafficSignalOnly, isSignalTraffic]);

  const telemetrySummary: CaseTelemetrySummary = useMemo(() => {
    if (snap?.telemetry_summary) {
      return snap.telemetry_summary;
    }
    const inp = tokenUsage.input_tokens || 0;
    const out = tokenUsage.output_tokens || 0;
    const cached = Math.min(tokenUsage.cached_input_tokens || 0, inp);
    const uncached = Math.max(0, inp - cached);
    const audit = snap?.overview.completion_audit;
    const gList = Object.values(snap?.state.goals || {});
    const gComp = gList.filter((g) => g.status === "completed").length;
    const gClosed = gList.filter(
      (g) => g.status === "completed" || g.status === "abandoned"
    ).length;
    return {
      total_tokens: inp + out,
      input_tokens: inp,
      cached_input_tokens: cached,
      uncached_input_tokens: uncached,
      output_tokens: out,
      cache_hit_pct: inp > 0 ? Math.round((cached / inp) * 1000) / 10 : 0,
      llm_calls: tokenUsage.llm_calls || 0,
      read_only_turn_pct: traceData?.read_only_turn_pct ?? 0,
      budget_target_tokens: 3_700_000,
      unprobed_ops: audit?.unprobed_operations_count ?? 0,
      outer_gated_ops: audit?.outer_gated_operations_count ?? 0,
      schema_rejected_ops: audit?.schema_rejected_operations_count ?? 0,
      handler_evaluated_ops: audit?.handler_evaluated_operations_count ?? 0,
      blocked_edges_count: audit?.explicit_blocked_edges?.length ?? 0,
      wire_requests_total: 0,
      wire_requests_duplicate: 0,
      wire_duplicate_pct: 0,
      anomaly_leads_total: audit?.open_anomaly_leads_count ?? 0,
      anomaly_leads_resolved: 0,
      verified_findings_count: snap?.overview.findings_verified ?? 0,
      total_findings_count: snap?.overview.findings_total ?? 0,
      goals_total: gList.length,
      goals_closed: gClosed,
      goals_completed: gComp,
    };
  }, [snap, tokenUsage, traceData]);

  // `v4.6.4` / `v4.6.8`: White-box & Greybox repository coverage state & span navigation (strictly above `if (!snap)`).
  const [wbCoverage, setWbCoverage] = useState<WhiteboxCaseCoverage | null>(null);
  const hasRepoTargetForWb = useMemo(() => {
    const targets = Object.values(snap?.state.targets || {});
    return targets.some((tgt) => tgt.kind === "repo_path");
  }, [snap?.state.targets]);
  const snapRevForWb = snap?.overview.revision ?? -1;
  useEffect(() => {
    if (!hasRepoTargetForWb || snapRevForWb < 0) {
      setWbCoverage(null);
      return;
    }
    const reqCaseId = caseId;
    let cancelled = false;
    api
      .getWhiteboxCoverage(reqCaseId)
      .then((cov) => {
        if (!cancelled && activeCaseRef.current === reqCaseId) {
          setWbCoverage(cov);
        }
      })
      .catch(() => {
        // Ignore transient fetch errors during mission shutdown.
      });
    return () => {
      cancelled = true;
    };
  }, [caseId, hasRepoTargetForWb, snapRevForWb]);
  const openCodeSpanInWorkspace = useCallback(
    async (repoId: string, filePath: string) => {
      const reqCaseId = caseId;
      const cleanRepo = repoId.replace(/^repo:/, "").trim();
      const cleanPath = filePath.replace(/^\/+/, "").trim();
      if (!cleanRepo || !cleanPath) return;
      const fullPath = `repo:${cleanRepo}/${cleanPath}`;
      setWsScope(`repo:${cleanRepo}`);
      selectTab("workspace");
      try {
        const r = await api.readWorkspaceFile(reqCaseId, fullPath);
        if (activeCaseRef.current !== reqCaseId) return;
        setWsPreview(r);
        setWsEditing(false);
        setWsEditText(r.content);
      } catch (err) {
        if (activeCaseRef.current === reqCaseId) {
          setError((err as Error).message);
        }
      }
    },
    [caseId, selectTab]
  );

  if (!snap) {
    return (
      <div className="content">
        <button type="button" className="btn btn-sm" onClick={onBack}>
          <IconArrowLeft size={14} />
          {t(lang, "backToCases")}
        </button>
        <p className="text-secondary" style={{ marginTop: 14 }}>
          {error ? `Error: ${error}` : t(lang, "loadingCase")}
        </p>
      </div>
    );
  }

  const pendingApprovals = Object.values(snap.state.approvals).filter(
    (a) => a.status.state === "pending"
  );
  const allOperatorActions = Object.values(snap.state.operator_actions || {});
  const pendingOperatorActions = allOperatorActions.filter(
    (a) => a.status === "open" || a.status === "needs_retry" || a.status === "expired"
  );
  const pendingOperatorActionsCount = Math.max(
    pendingOperatorActions.length,
    snap.overview.pending_operator_actions_count ?? 0
  );
  const hasRepoTarget = Object.values(snap.state.targets || {}).some(
    (t) => t.kind === "repo_path"
  );
  const discoveredAssets = Object.values(snap.state.discovered_assets || {}).sort(
    (a, b) => b.discovered_at_revision - a.discovered_at_revision
  );
  const pendingAssets = discoveredAssets.filter((a) => a.status === "pending");
  const goals = Object.values(snap.state.goals || {}).sort(
    (a, b) => b.priority - a.priority || a.id.localeCompare(b.id)
  );
  const goalTreeRows: Array<{ goal: Goal; depth: number }> = (() => {
    const byId = new Map(goals.map((g) => [g.id, g]));
    const childrenMap = new Map<string, Goal[]>();
    const roots: Goal[] = [];
    for (const g of goals) {
      if (g.parent_id && byId.has(g.parent_id) && g.parent_id !== g.id) {
        const arr = childrenMap.get(g.parent_id) || [];
        arr.push(g);
        childrenMap.set(g.parent_id, arr);
      } else {
        roots.push(g);
      }
    }
    const out: Array<{ goal: Goal; depth: number }> = [];
    const visited = new Set<string>();
    const visit = (node: Goal, depth: number) => {
      if (visited.has(node.id)) return;
      visited.add(node.id);
      out.push({ goal: node, depth });
      const kids = childrenMap.get(node.id) || [];
      for (const child of kids) {
        visit(child, depth + 1);
      }
    };
    for (const r of roots) {
      visit(r, 0);
    }
    for (const g of goals) {
      if (!visited.has(g.id)) {
        visit(g, 0);
      }
    }
    return out;
  })();

  const filteredTraceRecent = (() => {
    if (!traceData || !traceData.exists) return [];
    const q = traceQuery.trim().toLowerCase();
    return [...traceData.recent].reverse().filter((ev) => {
      const isErr = Boolean(ev.error || ev.is_error || ev.error_preview);
      if (traceKindFilter === "llm" && ev.kind !== "llm_call") return false;
      if (traceKindFilter === "tool" && ev.kind === "llm_call") return false;
      if (traceKindFilter === "err" && !isErr) return false;
      if (!q) return true;
      const hay = `${ev.actor_id || ""} ${ev.model || ""} ${ev.tool_name || ""} ${
        ev.args_preview || ""
      } ${ev.error || ""} ${ev.error_preview || ""}`.toLowerCase();
      return hay.includes(q);
    });
  })();

  const allCaseFindings = Object.values(snap.state.findings).sort(
    (a, b) => b.proposed_at_revision - a.proposed_at_revision
  );
  const activeFindings = allCaseFindings.filter((f) => f.status !== "rejected");
  const rejectedFindings = allCaseFindings.filter((f) => f.status === "rejected");
  const findings = showRejectedFindings ? allCaseFindings : activeFindings;
  const filteredFindings =
    findingSev === "all"
      ? findings
      : findings.filter((f) => f.severity_candidate === findingSev);
  const repoTargets = Object.entries(snap.state.targets).filter(
    ([, tSpec]) => tSpec.kind === "repo_path"
  );
  const filteredWsFiles = wsFiles.filter((f) =>
    wsFileQuery.trim() ? f.toLowerCase().includes(wsFileQuery.trim().toLowerCase()) : true
  );

  async function handleExportFormat(fmt: "md" | "json" | "sarif") {
    const reqCaseId = caseId;
    try {
      const txt = await api.exportReport(reqCaseId, fmt, {
        includeSecrets: exportIncludeSecrets,
        includeRejected: showRejectedFindings,
      });
      if (activeCaseRef.current !== reqCaseId) return;
      setReportState({
        format: fmt,
        text: typeof txt === "string" ? txt : JSON.stringify(txt, null, 2),
      });
    } catch (e) {
      if (activeCaseRef.current === reqCaseId) {
        setError((e as Error).message);
      }
    }
  }

  async function handleSendChat() {
    if (!chatInput.trim()) return;
    try {
      await api.sendChat(caseId, chatInput.trim(), steeringMode);
      setChatInput("");
      stickBottomRef.current = true;
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleSendHint() {
    if (!chatInput.trim()) return;
    try {
      await api.sendHint(caseId, null, chatInput.trim());
      setChatInput("");
      flashNotice(
        lang === "zh" ? "已广播全局线索给所有 Worker" : "OperatorHint broadcast to Swarm"
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleShellRun() {
    if (shellBusy || !shellCmd.trim()) return;
    setShellBusy(true);
    setError(null);
    try {
      const res = await api.runShell(caseId, "sh", ["-c", shellCmd]);
      setShellCmd("");
      await refresh();
      await openArtifact(res.artifact_hash);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setShellBusy(false);
    }
  }

  async function openArtifact(hash: string) {
    const reqCaseId = caseId;
    try {
      const res = await api.getArtifact(reqCaseId, hash);
      if (activeCaseRef.current !== reqCaseId) return;
      setArtifactView({
        hash: res.hash,
        byte_len: res.byte_len,
        content: res.content,
        truncated: res.truncated,
        envelope: res.envelope,
      });
    } catch (e) {
      if (activeCaseRef.current === reqCaseId) {
        setError((e as Error).message);
      }
    }
  }

  function handlePersistMissionControlsQuick(patch: {
    mission_mode?: MissionMode;
    max_concurrent_workers?: number;
  }): Promise<void> {
    const reqCaseId = caseId;
    setError(null);
    quickPolicyQueueRef.current = quickPolicyQueueRef.current
      .catch(() => {})
      .then(async () => {
        if (activeCaseRef.current !== reqCaseId) return;
        try {
          const latestSnap = await api.getCase(reqCaseId);
          if (activeCaseRef.current !== reqCaseId) return;
          const nextPolicy: BoundaryPolicy = {
            ...latestSnap.state.policy,
            ...(patch.mission_mode !== undefined ? { mission_mode: patch.mission_mode } : {}),
            ...(patch.max_concurrent_workers !== undefined
              ? { max_concurrent_workers: patch.max_concurrent_workers }
              : {}),
          };
          const reasonParts: string[] = [];
          if (patch.mission_mode !== undefined) {
            reasonParts.push(`mode=${patch.mission_mode}`);
          }
          if (patch.max_concurrent_workers !== undefined) {
            reasonParts.push(`workers=${patch.max_concurrent_workers}`);
          }
          await api.updatePolicy(
            reqCaseId,
            latestSnap.overview.revision,
            nextPolicy,
            `Operator updated mission controls (${reasonParts.join(", ")})`,
            false,
            latestSnap.state.policy
          );
          if (activeCaseRef.current !== reqCaseId) return;
          if (!policyDirtyRef.current) {
            setPolicyDraft(nextPolicy);
            policyBaseRef.current = nextPolicy;
          } else {
            setPolicyDraft((prev) =>
              prev
                ? {
                    ...prev,
                    ...(patch.mission_mode !== undefined
                      ? { mission_mode: patch.mission_mode }
                      : {}),
                    ...(patch.max_concurrent_workers !== undefined
                      ? { max_concurrent_workers: patch.max_concurrent_workers }
                      : {}),
                  }
                : nextPolicy
            );
          }
          if (
            patch.mission_mode !== undefined &&
            selectedModeRef.current === patch.mission_mode
          ) {
            missionCtrlDirtyRef.current.mode = false;
          }
          if (
            patch.max_concurrent_workers !== undefined &&
            selectedWorkersRef.current === patch.max_concurrent_workers
          ) {
            missionCtrlDirtyRef.current.workers = false;
          }
          await refresh();
        } catch (e) {
          if (activeCaseRef.current === reqCaseId) {
            setError((e as Error).message);
          }
        }
      });
    return quickPolicyQueueRef.current;
  }

  function handleSelectMissionMode(nextMode: MissionMode) {
    if (nextMode === selectedMode) return;
    setSelectedMode(nextMode);
    selectedModeRef.current = nextMode;
    if (snap?.mission_running) {
      const curActiveMode =
        snap.active_mission?.mode ?? snap.state.policy.mission_mode ?? "autonomous";
      missionCtrlDirtyRef.current.mode = nextMode !== curActiveMode;
    } else {
      missionCtrlDirtyRef.current.mode = true;
      void handlePersistMissionControlsQuick({ mission_mode: nextMode });
    }
  }

  function handleSelectWorkerCount(nextWorkers: number) {
    if (nextWorkers === selectedWorkers) return;
    const clamped = Math.max(1, Math.min(8, nextWorkers));
    setSelectedWorkers(clamped);
    selectedWorkersRef.current = clamped;
    if (snap?.mission_running) {
      const curActiveWorkers =
        snap.active_mission && snap.active_mission.mode !== "solo"
          ? snap.active_mission.worker_count
          : (snap.state.policy.max_concurrent_workers ?? 4);
      missionCtrlDirtyRef.current.workers = clamped !== curActiveWorkers;
    } else {
      missionCtrlDirtyRef.current.workers = true;
      void handlePersistMissionControlsQuick({ max_concurrent_workers: clamped });
    }
  }

  async function handleStartMission() {
    if (!snap || missionApplying) return;
    setMissionApplying(true);
    setError(null);
    try {
      await quickPolicyQueueRef.current.catch(() => {});
      await api.startMission(caseId, {
        provider_id: selectedProvider || providers[0]?.id || undefined,
        mission_mode: selectedMode,
        max_concurrent_workers: selectedWorkers,
        enable_sandbox_proxy: snap.state.policy.enable_sandbox_proxy ?? true,
      });
      missionCtrlDirtyRef.current = { provider: false, mode: false, workers: false };
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setMissionApplying(false);
    }
  }

  async function handleToggleWebIntelQuick(nextEnabled: boolean) {
    if (!snap) return;
    setError(null);
    try {
      const latestSnap = await api.getCase(caseId);
      const curWebIntel = latestSnap.state.policy.web_intel ?? DEFAULT_WEB_INTEL_POLICY;
      const nextPolicy: BoundaryPolicy = {
        ...latestSnap.state.policy,
        web_intel: { ...curWebIntel, enabled: nextEnabled },
      };
      await api.updatePolicy(
        caseId,
        latestSnap.overview.revision,
        nextPolicy,
        `Operator ${nextEnabled ? "enabled" : "disabled"} Web Intel`,
        false,
        latestSnap.state.policy
      );
      if (!policyDirtyRef.current) {
        setPolicyDraft(nextPolicy);
        policyBaseRef.current = nextPolicy;
      } else {
        setPolicyDraft((prev) =>
          prev
            ? {
                ...prev,
                web_intel: { ...(prev.web_intel ?? DEFAULT_WEB_INTEL_POLICY), enabled: nextEnabled },
              }
            : nextPolicy
        );
      }
      flashNotice(t(lang, "policySaved"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleToggleIgnoreRiskQuick(nextEnabled: boolean) {
    if (!snap) return;
    setError(null);
    try {
      const latestSnap = await api.getCase(caseId);
      const nextPolicy: BoundaryPolicy = {
        ...latestSnap.state.policy,
        ignore_risk_approvals: nextEnabled,
      };
      const res = await api.updatePolicy(
        caseId,
        latestSnap.overview.revision,
        nextPolicy,
        `Operator ${nextEnabled ? "enabled" : "disabled"} Ignore Risk mode`,
        false,
        latestSnap.state.policy
      );
      if (!policyDirtyRef.current) {
        setPolicyDraft(nextPolicy);
        policyBaseRef.current = nextPolicy;
      } else {
        setPolicyDraft((prev) =>
          prev ? { ...prev, ignore_risk_approvals: nextEnabled } : nextPolicy
        );
      }
      const autoCount = res.auto_approved_count ?? 0;
      if (nextEnabled && autoCount > 0) {
        flashNotice(
          lang === "zh"
            ? `${t(lang, "ignoreRiskEnabledNotice")}（已自动放行 ${autoCount} 项挂起请求）`
            : `${t(lang, "ignoreRiskEnabledNotice")} (${autoCount} pending request(s) auto-approved)`
        );
      } else {
        flashNotice(
          nextEnabled ? t(lang, "ignoreRiskEnabledNotice") : t(lang, "ignoreRiskDisabledNotice")
        );
      }
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleApprove(reqId: string, mode: "once" | "pattern" | "deny", summary: string) {
    if (!snap || approvingIds[reqId] || Date.now() < approvalCooldownUntilRef.current) return;
    setApprovingIds((prev) => ({ ...prev, [reqId]: true }));
    setError(null);
    try {
      const safePat = deriveSafeApprovalPattern(summary);
      if (mode === "pattern" && !safePat) {
        setError(
          lang === "zh"
            ? "仅标准 HTTP 请求支持按源站通配放行；Shell 命令请使用「批准本次」。"
            : "Wildcard pattern approval is only available for HTTP origin requests; use Approve Once for shell commands."
        );
        return;
      }
      const decision =
        mode === "once"
          ? ({ decision: "approved_once" } as const)
          : mode === "pattern"
            ? ({ decision: "approved_pattern", pattern: safePat! } as const)
            : ({ decision: "denied", reason: "Denied by operator from Web UI" } as const);
      await api.resolveApproval(caseId, reqId, snap.overview.revision, decision);
      await refresh();
    } catch (e) {
      setError((e as Error).message);
      await refresh();
    } finally {
      approvalCooldownUntilRef.current = Date.now() + 350;
      setApprovingIds((prev) => {
        const next = { ...prev };
        delete next[reqId];
        return next;
      });
    }
  }

  async function handleSaveRecon() {
    if (!reconDirty || reconSaving) return;
    const textSent = reconText;
    const baseSent = reconBaseText;
    setReconSaving(true);
    setError(null);
    try {
      await api.writeWorkspaceFile(caseId, "RECON_STATE.md", textSent, false, false, {
        baseContent: baseSent,
      });
      setReconBaseText(textSent);
      if (reconTextRef.current === textSent) {
        setReconDirty(false);
        reconDirtyRef.current = false;
        await loadTraceAndRecon();
      }
      flashNotice(t(lang, "reconSaved"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setReconSaving(false);
    }
  }

  async function persistAuthProfiles(
    entriesToWrite: AuthProfileEntry[],
    replace: boolean
  ): Promise<boolean> {
    setAuthSaving(true);
    setError(null);
    setAuthFeedback(null);
    try {
      await api.writeWorkspaceFile(
        caseId,
        "auth_profiles.json",
        JSON.stringify(entriesToWrite, null, 2),
        false,
        replace
      );
      setAuthDirty(false);
      authDirtyRef.current = false;
      flashNotice(t(lang, "credSaved"));
      await loadTraceAndRecon();
      await refresh();
      return true;
    } catch (e) {
      const msg = (e as Error).message;
      setError(msg);
      setAuthFeedback({ kind: "error", text: msg });
      return false;
    } finally {
      setAuthSaving(false);
    }
  }

  async function handleAddAuthProfile() {
    const role = newRoleName.trim();
    if (!role) {
      const msg =
        lang === "zh"
          ? "请先填写角色名（如 user_a / user_b / admin）"
          : "Please enter a role name (e.g. user_a / user_b / admin)";
      setAuthFeedback({ kind: "error", text: msg });
      setError(msg);
      return;
    }
    const resolved = resolveSubmittedAuthHeader(newRoleKind, newCustomHeaderName, newRoleVal);
    if ("errorZh" in resolved) {
      const msg = lang === "zh" ? resolved.errorZh : resolved.errorEn;
      setAuthFeedback({ kind: "error", text: msg });
      setError(msg);
      return;
    }
    const entry: AuthProfileEntry = {
      id: role,
      role,
      header_name: resolved.headerName,
      header_value: resolved.headerValue,
      notes: newRoleNotes.trim() || undefined,
    };
    const ok = await persistAuthProfiles([entry], false);
    if (ok) {
      setNewRoleName("");
      setNewRoleVal("");
      setNewRoleNotes("");
      if (newRoleKind === "Custom") {
        setNewCustomHeaderName("");
      }
      setAuthFeedback({
        kind: "ok",
        text:
          lang === "zh"
            ? `已保存凭证角色 "${role}"（Header: ${resolved.headerName}）并同步至安全凭据库`
            : `Saved credential role "${role}" (Header: ${resolved.headerName}) to vault`,
      });
    }
  }

  async function handleRemoveAuthProfile(idx: number) {
    if (!traceLoaded || authSaving) return;
    const target = authProfiles[idx];
    if (!target?.role) return;
    setAuthSaving(true);
    setError(null);
    try {
      await api.writeWorkspaceFile(caseId, "auth_profiles.json", "[]", false, false, {
        deleteRole: target.role,
      });
      setAuthDirty(false);
      authDirtyRef.current = false;
      flashNotice(t(lang, "credSaved"));
      await loadTraceAndRecon();
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAuthSaving(false);
    }
  }

  async function handlePublishFindingToPalace(f: Finding) {
    setError(null);
    try {
      const cardId = `card-${f.id.toLowerCase().replace(/[^a-z0-9._:-]+/g, "-")}`;
      const vKind = String((f.verification as Record<string, unknown>)?.kind || "http_replay");
      await api.publishMindPalace({
        id: cardId,
        title: f.title,
        class: f.class,
        mechanism: f.summary,
        invariant_pattern: f.impact,
        verification_hint: `Reproduce via deterministic ${vKind} VerificationSpec`,
        tags: [f.class, f.severity_candidate],
        source_case_id: caseId,
        ttl_days: 180,
      });
      flashNotice(t(lang, "publishedToPalace"));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleAddTarget() {
    if (!snap) return;
    const parsed = parseTargetSpecs(addTargetKind, addTargetVal, addTargetId, {
      aliasesRaw: addOrgAliases,
      icpOrAsn: addOrgIcp,
      excludeHostsRaw: addWildcardExcl,
    });
    if (parsed.error || !parsed.targets?.length) {
      setError(parsed.error || "Invalid target");
      return;
    }
    try {
      await api.updateTargets(
        caseId,
        snap.overview.revision,
        parsed.targets,
        [],
        "Operator added target from Web Console"
      );
      setAddTargetVal("");
      setAddTargetId("");
      setAddOrgAliases("");
      setAddOrgIcp("");
      setAddWildcardExcl("");
      flashNotice(t(lang, "targetAdded"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleAddGoal() {
    if (!goalTitle.trim()) return;
    try {
      await api.upsertGoal(caseId, {
        title: goalTitle.trim(),
        parent_id: goalParentId || undefined,
        priority: goalPriority,
        status: "open",
      });
      setGoalTitle("");
      setGoalParentId("");
      flashNotice(t(lang, "goalSaved"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleSetGoalStatus(g: Goal, status: GoalStatus) {
    try {
      await api.upsertGoal(caseId, {
        id: g.id,
        parent_id: g.parent_id,
        title: g.title,
        target: g.target,
        assigned_to: g.assigned_to,
        priority: g.priority,
        status,
      });
      flashNotice(t(lang, "goalSaved"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleDecideAsset(assetId: string, approve: boolean) {
    if (!snap) return;
    try {
      await api.decideDiscoveredAsset(
        caseId,
        assetId,
        snap.overview.revision,
        approve,
        approve
          ? "Approved by operator into Case Scope"
          : "Rejected / removed by operator from Web Console"
      );
      flashNotice(t(lang, "assetDecisionSaved"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleRemoveTarget(key: string) {
    if (!snap) return;
    try {
      await api.updateTargets(
        caseId,
        snap.overview.revision,
        [],
        [key],
        `Operator removed target ${key} from Web Console`
      );
      flashNotice(t(lang, "targetAdded"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  /**
   * Bans are written straight to the server (not through the policy draft), so pull the
   * authoritative rule list back into the draft even while it has unsaved edits — otherwise
   * a later "Save Policy" would resend stale rules and undo the ban change.
   */
  async function syncBanRulesIntoDraft() {
    const reqCaseId = caseId;
    try {
      const data = await api.getCase(reqCaseId);
      if (activeCaseRef.current !== reqCaseId) return;
      const rules = data.state.policy.deny_rules ?? [];
      setPolicyDraft((prev) => (prev ? { ...prev, deny_rules: rules } : prev));
    } catch {
      // the next refresh reconciles the draft
    }
  }

  function parseBanSpec(raw: string): { host?: string; path_pattern: string } | null {
    const s = raw.trim();
    if (!s) return null;
    if (s.startsWith("/")) {
      return { path_pattern: s };
    }
    const withoutScheme = s.replace(/^https?:\/\//i, "");
    const slashIdx = withoutScheme.indexOf("/");
    if (slashIdx <= 0) return null;
    const rawHostPort = withoutScheme.slice(0, slashIdx).trim();
    // Strip explicit `:port` from pasted URLs (`https://uat.acme.com:8443/sso/sendSms` -> `uat.acme.com`) (#49.2).
    const host = rawHostPort.startsWith("[")
      ? rawHostPort.slice(1, rawHostPort.indexOf("]") > 0 ? rawHostPort.indexOf("]") : undefined)
      : rawHostPort.replace(/:\d+$/, "");
    const path_pattern = withoutScheme.slice(slashIdx).trim();
    if (!host || host.includes("*") || host.includes(":") || !path_pattern.startsWith("/")) {
      return null;
    }
    return { host, path_pattern };
  }

  async function handleAddBan() {
    const parsed = parseBanSpec(banPathInput);
    if (!snap || !parsed) return;
    setError(null);
    try {
      await api.addBan(caseId, parsed);
      setBanPathInput("");
      flashNotice(t(lang, "banAdded"));
      await refresh();
      await syncBanRulesIntoDraft();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleLiftBan(ruleId: string) {
    if (!snap) return;
    setError(null);
    try {
      await api.liftBan(caseId, ruleId);
      flashNotice(t(lang, "banLifted"));
      await refresh();
      await syncBanRulesIntoDraft();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function handleSavePolicy() {
    if (!snap || !policyDraft) return;
    setError(null);
    const osintHosts = osintHostsText
      .split(/[,，\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const replacePatterns = patternsEditedRef.current;
    try {
      // Pull authoritative latest `deny_rules` & `approved_patterns` before saving dirty draft (#18).
      const latestSnap = await api.getCase(caseId);
      const mergedPatterns = replacePatterns
        ? policyDraft.approved_patterns
        : Array.from(
            new Set([
              ...policyDraft.approved_patterns,
              ...(latestSnap.state.policy.approved_patterns || []),
            ])
          );
      const nextPolicy: BoundaryPolicy = {
        ...policyDraft,
        deny_rules: latestSnap.state.policy.deny_rules ?? policyDraft.deny_rules,
        approved_patterns: mergedPatterns,
        osint_allowed_hosts: osintHosts,
      };
      await api.updatePolicy(
        caseId,
        latestSnap.overview.revision,
        nextPolicy,
        "Operator updated BoundaryPolicy from Web Console",
        replacePatterns,
        policyBaseRef.current ?? snap.state.policy
      );
      setPolicyDraft(nextPolicy);
      policyBaseRef.current = nextPolicy;
      setPolicyDirty(false);
      policyDirtyRef.current = false;
      patternsEditedRef.current = false;
      missionCtrlDirtyRef.current.mode = false;
      missionCtrlDirtyRef.current.workers = false;
      flashNotice(t(lang, "policySaved"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const webIntelEnabled = Boolean(
    (policyDraft ?? snap.state.policy).web_intel?.enabled
  );
  const hasExternalWebSearch = providers.some(providerHasExternalWebSearch);
  const ignoreRiskEnabled = Boolean(snap.state.policy.ignore_risk_approvals);
  const upstreamProxy = (() => {
    const cfg = snap.state.policy.upstream_proxy_config;
    if (cfg) {
      return cfg.enabled ? (formatMaskedProxyConfig(cfg) ?? "") : "";
    }
    const raw = (snap.state.policy.upstream_proxy ?? "").trim();
    if (raw) {
      return maskRawProxyUrl(raw);
    }
    const globalMasked = (snap.effective_global_proxy_masked ?? "").trim();
    if (globalMasked) {
      return `${globalMasked} (${lang === "zh" ? "全局" : "Global"})`;
    }
    return "";
  })();
  const defaultProxyTestUrl = (() => {
    for (const spec of Object.values(snap.state.targets)) {
      if (spec.kind === "web_origin" && spec.origin) {
        return spec.origin;
      }
      if (spec.kind === "domain_wildcard" && spec.pattern) {
        const clean = spec.pattern.replace(/^\*\./, "");
        if (clean) return `https://${clean}`;
      }
    }
    return "https://example.com";
  })();

  const activeMode: MissionMode =
    snap.active_mission?.mode ?? snap.state.policy.mission_mode ?? "autonomous";
  const activeProvider: string =
    snap.active_mission?.provider_id ||
    snap.state.policy.preferred_provider_id ||
    providers[0]?.id ||
    "";
  const activeWorkers: number =
    snap.active_mission && snap.active_mission.mode !== "solo"
      ? snap.active_mission.worker_count
      : (snap.state.policy.max_concurrent_workers ?? 4);
  const policySandboxProxy = snap.state.policy.enable_sandbox_proxy ?? true;

  const hasMissionChanges =
    snap.mission_running &&
    (selectedMode !== activeMode ||
      (selectedMode !== "solo" && selectedWorkers !== activeWorkers) ||
      Boolean(selectedProvider && activeProvider && selectedProvider !== activeProvider) ||
      (snap.active_mission != null &&
        snap.active_mission.sandbox_proxy_enabled !== policySandboxProxy));

  const workerTierOptions = [1, 2, 4, 8].includes(selectedWorkers)
    ? [1, 2, 4, 8]
    : [1, 2, 4, 8, selectedWorkers].sort((a, b) => a - b);

  return (
    <div className="wb-root">
      {/* Slim 2-Row Obsidian Workbench Header */}
      <div className="wb-header">
        {/* Row 1: Breadcrumb & Live Telemetry + Export + Refresh */}
        <div className="wb-header-row">
          <div className="wb-breadcrumb" title={`${snap.overview.case_id} · ${snap.overview.objective}`}>
            <button
              type="button"
              className="btn btn-sm td-nowrap"
              onClick={() => {
                if (returnToLabel) {
                  onBack();
                } else if (snap.program && !snap.program.id.startsWith("solo-") && onOpenProgram) {
                  onOpenProgram(snap.program.id);
                } else {
                  onBack();
                }
              }}
            >
              <IconArrowLeft size={13} />
              {returnToLabel
                ? returnToLabel
                : snap.program && !snap.program.id.startsWith("solo-")
                  ? snap.program.name
                  : t(lang, "backToCases")}
            </button>

            {programs && programs.length > 0 && !snap.state.program_id?.startsWith("solo-") && (
              <>
                <span className="wb-sep">/</span>
                <select
                  className="select select-compact"
                  style={{ width: 132, maxWidth: 132 }}
                  title={t(lang, "moveProgramLabel")}
                  value={snap.state.program_id || ""}
                  onChange={async (e) => {
                    const nextPid = e.target.value;
                    if (!nextPid || nextPid === snap.state.program_id) return;
                    try {
                      await api.bindCaseProgram(
                        caseId,
                        nextPid,
                        snap.state.focus_targets || []
                      );
                      await refresh();
                    } catch (err) {
                      setError((err as Error).message);
                    }
                  }}
                >
                  {programs.map((pr) => (
                    <option key={pr.id} value={pr.id}>
                      {pr.name}
                    </option>
                  ))}
                </select>
              </>
            )}

            <span className="wb-sep">/</span>
            <span className="wb-case-id">{snap.overview.case_id}</span>
            {snap.state.policy.isolate_case_scope && (
              <span
                className="badge b-cyan mono"
                title={
                  lang === "zh"
                    ? "单点独立 Scope：已隔离其他 Case 资产、共享凭证、跨案图谱与经验卡"
                    : "Isolated Single-Point Scope: isolated from sibling Case assets, shared Vault, EstateGraph, and EpisodicCards"
                }
              >
                {lang === "zh" ? "单点独立 Scope" : "Isolated Scope"}
              </span>
            )}
            {snap.state.focus_targets && snap.state.focus_targets.length > 0 && (
              <span
                className="badge mono"
                title={snap.state.focus_targets.join(", ")}
              >
                {snap.state.focus_targets[0]}
                {snap.state.focus_targets.length > 1
                  ? ` +${snap.state.focus_targets.length - 1}`
                  : ""}
              </span>
            )}
            <span className="wb-sep">·</span>
            <span className="wb-objective">{snap.overview.objective}</span>
          </div>

          <div className="wb-telemetry-group">
            <span className="badge mono">r{snap.overview.revision}</span>
            {(() => {
              const effPhase: CaseExecutionPhase =
                snap.overview.execution_phase ?? snap.overview.operational_state;
              const audit = snap.overview.completion_audit;
              const badgeClass =
                effPhase === "completed" || effPhase === "active"
                  ? "b-green"
                  : effPhase === "blocked_on_prerequisites" ||
                      effPhase === "waiting_async_oob" ||
                      effPhase === "needs_operator_review" ||
                      effPhase === "paused"
                    ? "b-amber"
                    : "b-red";
              const badgeLabel =
                effPhase === "completed"
                  ? t(lang, "phaseCompleted")
                  : effPhase === "waiting_async_oob"
                    ? t(lang, "phaseWaitingAsyncOob")
                    : effPhase === "needs_operator_review"
                      ? t(lang, "phaseNeedsReview")
                      : effPhase === "blocked_on_prerequisites"
                        ? t(lang, "phaseBlocked")
                        : effPhase === "stalled"
                          ? t(lang, "phaseStalled")
                          : effPhase === "paused"
                            ? t(lang, "phasePaused")
                            : effPhase === "stopped"
                              ? t(lang, "phaseStopped")
                              : snap.mission_running
                                ? t(lang, "phaseActive")
                                : t(lang, "phaseReady");
              const badgeTitle =
                effPhase === "completed"
                  ? lang === "zh"
                    ? `完测结项 · 已结项 Intent: ${audit?.settled_intents_count ?? 0} · 漏洞(已验证/总计): ${snap.overview.findings_verified}/${snap.overview.findings_total} · 覆盖门禁: ${audit?.is_coverage_satisfied !== false ? "已满足" : "未满足"}`
                    : `Completed · Settled intents: ${audit?.settled_intents_count ?? 0} · Findings (verified/total): ${snap.overview.findings_verified}/${snap.overview.findings_total} · Coverage gate: ${audit?.is_coverage_satisfied !== false ? "satisfied" : "incomplete"}`
                  : effPhase === "waiting_async_oob"
                    ? lang === "zh"
                      ? `等待异步 OOB 回调 · 待回调漏洞: ${audit?.pending_async_oob_findings_count ?? 0} · 已结项 Intent: ${audit?.settled_intents_count ?? 0}`
                      : `Waiting for async OOB callbacks · Pending OOB findings: ${audit?.pending_async_oob_findings_count ?? 0} · Settled intents: ${audit?.settled_intents_count ?? 0}`
                    : effPhase === "needs_operator_review"
                    ? lang === "zh"
                      ? `阶段性收敛(待人工复核) · 已结项 Intent: ${audit?.settled_intents_count ?? 0} · 不透明受阻面: ${audit?.opaque_surfaces?.length ?? 0} · 前置受阻: ${audit?.gate_blocked_intents?.length ?? 0} · 审计存疑: ${audit?.critic_inconclusive ? "是" : "否"}`
                      : `Needs Operator Review · Settled intents: ${audit?.settled_intents_count ?? 0} · Opaque surfaces: ${audit?.opaque_surfaces?.length ?? 0} · Gate-blocked: ${audit?.gate_blocked_intents?.length ?? 0} · Critic inconclusive: ${audit?.critic_inconclusive ? "yes" : "no"}`
                    : effPhase === "blocked_on_prerequisites"
                      ? lang === "zh"
                        ? `前置阻塞 · 挂起 Intent: ${audit?.parked_intents_count ?? 0} · 前置受阻: ${audit?.gate_blocked_intents?.length ?? 0} · 待审批: ${snap.overview.pending_approvals_count}`
                        : `Blocked on prerequisites · Parked intents: ${audit?.parked_intents_count ?? 0} · Gate-blocked: ${audit?.gate_blocked_intents?.length ?? 0} · Pending approvals: ${snap.overview.pending_approvals_count}`
                      : effPhase === "stalled"
                        ? lang === "zh"
                          ? `停滞熔断 · StallGuard 泊车 Intent: ${audit?.guard_parked_intents_count ?? 0}`
                          : `StallGuard tripped · Guard-parked intents: ${audit?.guard_parked_intents_count ?? 0}`
                        : audit
                          ? lang === "zh"
                            ? `阶段: ${effPhase} · 已结项 Intent: ${audit.settled_intents_count} · 活跃 Intent: ${audit.active_or_claimed_intents}`
                            : `Phase: ${effPhase} · Settled intents: ${audit.settled_intents_count} · Active intents: ${audit.active_or_claimed_intents}`
                          : effPhase;
              return (
                <span
                  className={`badge ${badgeClass}`}
                  style={
                    effPhase === "completed"
                      ? { fontWeight: 600, boxShadow: "0 0 0 1px var(--sem-emerald-border)" }
                      : undefined
                  }
                  title={badgeTitle}
                >
                  {effPhase === "completed" && (
                    <IconCheck size={11} style={{ marginRight: 3, verticalAlign: "-1px" }} />
                  )}
                  {effPhase === "needs_operator_review" && (
                    <IconAlertTriangle size={11} style={{ marginRight: 3, verticalAlign: "-1px" }} />
                  )}
                  {badgeLabel}
                </span>
              );
            })()}
            {(tokenUsage.llm_calls > 0 || snap.mission_running) && (() => {
              const cachedIn = tokenUsage.cached_input_tokens ?? 0;
              const cachePct =
                cachedIn > 0 && tokenUsage.input_tokens > 0
                  ? Math.round((Math.min(cachedIn, tokenUsage.input_tokens) / tokenUsage.input_tokens) * 1000) / 10
                  : 0;
              return (
                <span
                  className="badge mono"
                  title={`Input: ${tokenUsage.input_tokens} · Cached: ${cachedIn} (${cachePct.toFixed(1)}%) · Output: ${tokenUsage.output_tokens} · Calls: ${tokenUsage.llm_calls}`}
                >
                  {tokenUsage.input_tokens.toLocaleString()} in
                  {cachedIn > 0 && tokenUsage.input_tokens > 0 ? ` (${cachePct.toFixed(1)}% cached)` : ""} /{" "}
                  {tokenUsage.output_tokens.toLocaleString()} out · {tokenUsage.llm_calls}c
                </span>
              );
            })()}
            <span className="status-chip">
              <span className={`pulse-dot ${liveConnected ? "live" : ""}`} />
              <span>{liveConnected ? t(lang, "sseLive") : t(lang, "sseOffline")}</span>
            </span>
            <span className="wb-divider-v" />
            <Switch
              size="sm"
              checked={exportIncludeSecrets}
              onChange={setExportIncludeSecrets}
              label={lang === "zh" ? "含凭证" : "Secrets"}
              title={
                lang === "zh"
                  ? "默认脱敏 Cookie/Bearer/密钥；开启后在导出报告中保留原始凭证"
                  : "Credentials are redacted by default; enable to include raw secrets in exported reports"
              }
            />
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void handleExportFormat("md")}
            >
              MD
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void handleExportFormat("json")}
            >
              JSON
            </button>
            <button
              type="button"
              className="btn btn-sm btn-icon"
              title={t(lang, "refresh")}
              aria-label={t(lang, "refresh")}
              onClick={() => void refresh()}
            >
              <IconRefresh size={14} />
            </button>
          </div>
        </div>

        {/* Row 2: 3D Mission Control Pod */}
        <div className="wb-header-row wb-controls-row">
          <div className="row" style={{ gap: 8 }}>
            {/* Zone 1: Lifecycle + Provider + Hot-Swap Apply */}
            {!snap.mission_running ? (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={missionApplying}
                onClick={() => void handleStartMission()}
              >
                <IconPlay size={12} />
                {t(lang, "startMission")}
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-danger btn-sm"
                onClick={async () => {
                  try {
                    setStreamingText("");
                    setActiveTool(null);
                    missionCtrlDirtyRef.current = {
                      provider: false,
                      mode: false,
                      workers: false,
                    };
                    await api.stopMission(caseId);
                    await refresh();
                  } catch (e) {
                    setError((e as Error).message);
                  }
                }}
              >
                <IconSquare size={12} />
                {t(lang, "stopMission")}
              </button>
            )}
            {providers.length > 0 ? (
              <select
                className="select select-compact"
                style={{ width: 196 }}
                title={
                  snap.mission_running && snap.active_mission
                    ? `${snap.active_mission.provider_name} · ${snap.active_mission.model}`
                    : undefined
                }
                value={selectedProvider}
                onChange={(e) => {
                  const nextProv = e.target.value;
                  setSelectedProvider(nextProv);
                  missionCtrlDirtyRef.current.provider = snap.mission_running
                    ? nextProv !== activeProvider
                    : true;
                }}
              >
                {providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {snap.mission_running && snap.active_mission?.provider_id === p.id
                      ? `● ${p.name} (${snap.active_mission.model || p.default_model})`
                      : `${p.name} (${p.default_model})`}
                  </option>
                ))}
              </select>
            ) : snap.mission_running && snap.active_mission ? (
              <span className="badge b-green mono">
                {snap.active_mission.provider_name} ({snap.active_mission.model})
              </span>
            ) : (
              onOpenSettings && (
                <button className="btn btn-sm" type="button" onClick={onOpenSettings}>
                  {t(lang, "goConfigureProvider")}
                </button>
              )
            )}
            {hasMissionChanges && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={missionApplying}
                onClick={() => void handleStartMission()}
              >
                <IconRefresh size={12} />
                {t(lang, "applyMissionChanges")}
              </button>
            )}

            <span className="wb-divider-v" />

            {/* Zone 2: Tactical Posture + Worker Concurrency */}
            <div className="seg-control seg-control-sm" role="group">
              {(
                [
                  {
                    id: "autonomous" as const,
                    label: t(lang, "modeAutonomous"),
                    hint: t(lang, "modeAutonomousHint"),
                  },
                  {
                    id: "directed" as const,
                    label: t(lang, "modeDirected"),
                    hint: t(lang, "modeDirectedHint"),
                  },
                  {
                    id: "solo" as const,
                    label: t(lang, "modeSolo"),
                    hint: t(lang, "modeSoloHint"),
                  },
                ]
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className={`seg-btn ${selectedMode === m.id ? "active" : ""}`}
                  title={m.hint}
                  aria-pressed={selectedMode === m.id}
                  onClick={() => handleSelectMissionMode(m.id)}
                >
                  {m.label}
                </button>
              ))}
            </div>

            {selectedMode !== "solo" && (
              <div className="seg-control seg-control-sm" role="group">
                {workerTierOptions.map((n) => (
                  <button
                    key={n}
                    type="button"
                    className={`seg-btn mono ${selectedWorkers === n ? "active" : ""}`}
                    aria-pressed={selectedWorkers === n}
                    title={`${t(lang, "workersLabel")}: ${n}`}
                    onClick={() => handleSelectWorkerCount(n)}
                  >
                    {n}x
                  </button>
                ))}
              </div>
            )}

            <span className="wb-divider-v" />

            {/* Zone 3: Always-Live Hot-Swappable Boundary Gates & Upstream Proxy Pill */}
            <Switch
              size="sm"
              checked={webIntelEnabled}
              onChange={(next) => void handleToggleWebIntelQuick(next)}
              label={lang === "zh" ? "漏洞情报" : "Web Intel"}
            />
            {webIntelEnabled && !hasExternalWebSearch &&
              (onOpenSettings ? (
                <button
                  type="button"
                  className="badge b-cyan mono wb-pill-btn"
                  title={t(lang, "webIntelBuiltInHint")}
                  onClick={onOpenSettings}
                >
                  OSV
                </button>
              ) : (
                <span className="badge b-cyan mono" title={t(lang, "webIntelBuiltInHint")}>
                  OSV
                </span>
              ))}
            <Switch
              size="sm"
              checked={ignoreRiskEnabled}
              onChange={(next) => void handleToggleIgnoreRiskQuick(next)}
              label={t(lang, "ignoreRiskShort")}
              title={t(lang, "ignoreRiskHint")}
            />
            {ignoreRiskEnabled && (
              <span className="badge b-amber mono" title={t(lang, "ignoreRiskHint")}>
                AUTO
              </span>
            )}
            {upstreamProxy && (
              <button
                type="button"
                className="badge b-cyan mono wb-pill-btn"
                title={t(lang, "upstreamProxyBadgeTitle")}
                onClick={() => selectTab("approvals")}
              >
                <span className="wb-proxy-pill-text">Proxy: {upstreamProxy}</span>
              </button>
            )}
          </div>

          <div className="row" style={{ gap: 6 }}>
            {pendingApprovals.length > 0 && (
              <button
                type="button"
                className="btn btn-sm btn-amber"
                onClick={() => selectTab("approvals")}
              >
                <IconAlertTriangle size={13} />
                {pendingApprovals.length} {t(lang, "approvalAlert")}
              </button>
            )}
            {pendingAssets.length > 0 && (
              <button
                type="button"
                className="btn btn-sm btn-amber"
                onClick={() => selectTab("approvals")}
              >
                <IconCompass size={13} />
                {pendingAssets.length} {t(lang, "pendingAssetsAlert")}
              </button>
            )}
            {snap.overview.operational_state === "active" ? (
              <button
                type="button"
                className="btn btn-sm"
                onClick={async () => {
                  try {
                    setStreamingText("");
                    setActiveTool(null);
                    await api.controlCase(caseId, "pause", "Operator paused from console");
                    await refresh();
                  } catch (e) {
                    setError((e as Error).message);
                  }
                }}
              >
                <IconPause size={12} />
                {t(lang, "pauseCase")}
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-sm btn-ok"
                onClick={async () => {
                  try {
                    await api.controlCase(
                      caseId,
                      snap.overview.operational_state === "paused" ? "resume" : "reopen",
                      "Operator resumed from console"
                    );
                    if (!snap.mission_running && providers.length > 0) {
                      await api.startMission(caseId, {
                        provider_id: selectedProvider || providers[0]?.id,
                        mission_mode: selectedMode,
                        max_concurrent_workers: selectedWorkers,
                        enable_sandbox_proxy: snap.state.policy.enable_sandbox_proxy ?? true,
                      });
                      missionCtrlDirtyRef.current = {
                        provider: false,
                        mode: false,
                        workers: false,
                      };
                    }
                    await refresh();
                  } catch (e) {
                    setError((e as Error).message);
                  }
                }}
              >
                <IconPlay size={12} />
                {t(lang, "resumeCase")}
              </button>
            )}
            {snap.overview.operational_state !== "stopped" && (
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={async () => {
                  try {
                    setStreamingText("");
                    setActiveTool(null);
                    await api.controlCase(caseId, "stop", "Operator stopped case from console");
                    await refresh();
                  } catch (e) {
                    setError((e as Error).message);
                  }
                }}
              >
                {t(lang, "stopCase")}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Holmes v4.1: Live 5-D Efficiency & Penetration Telemetry Strip */}
      <div className={`wb-v41-strip ${telemetryCollapsed ? "collapsed" : ""}`}>
        <button
          type="button"
          className="wb-v41-toggle"
          onClick={() => setTelemetryCollapsed((prev) => !prev)}
          title={
            lang === "zh"
              ? telemetryCollapsed
                ? "展开 v4.1 五维效率与穿透遥测条"
                : "折叠 v4.1 五维效率与穿透遥测条"
              : telemetryCollapsed
                ? "Expand v4.1 5-D Efficiency & Penetration Strip"
                : "Collapse v4.1 5-D Efficiency & Penetration Strip"
          }
          aria-expanded={!telemetryCollapsed}
        >
          <IconChevronRight
            size={12}
            style={{
              transform: telemetryCollapsed ? "rotate(0deg)" : "rotate(90deg)",
              transition: "transform 0.14s ease",
            }}
          />
          <span className="mono">5-D</span>
        </button>

        {telemetryCollapsed ? (
          <div className="wb-v41-mini mono" onClick={() => setTelemetryCollapsed(false)}>
            <span>
              {formatCompactTokens(telemetrySummary.total_tokens)} tok (
              {telemetrySummary.cache_hit_pct.toFixed(1)}% cache)
            </span>
            <span className="wb-sep">·</span>
            <span>
              Eval {telemetrySummary.handler_evaluated_ops} / Unprobed{" "}
              {telemetrySummary.unprobed_ops}
            </span>
            <span className="wb-sep">·</span>
            <span>
              Wire {telemetrySummary.wire_requests_total} (
              {telemetrySummary.wire_duplicate_pct.toFixed(1)}% dup)
            </span>
            <span className="wb-sep">·</span>
            <span>
              {telemetrySummary.anomaly_leads_total} Leads →{" "}
              {telemetrySummary.verified_findings_count} Verified
            </span>
            <span className="wb-sep">·</span>
            <span>
              Goals {telemetrySummary.goals_completed}/{telemetrySummary.goals_total}
            </span>
          </div>
        ) : (
          <div className="wb-v41-segments">
            {/* 1. Token & Cache Economy */}
            <button
              type="button"
              className="wb-v41-seg"
              onClick={() => selectTab("trace")}
              title={
                lang === "zh"
                  ? `总计: ${telemetrySummary.total_tokens.toLocaleString()} / 预算目标 ${telemetrySummary.budget_target_tokens.toLocaleString()} Tokens · 未缓存输入: ${telemetrySummary.uncached_input_tokens.toLocaleString()} · 缓存命中: ${telemetrySummary.cached_input_tokens.toLocaleString()} (${telemetrySummary.cache_hit_pct.toFixed(1)}%) · 输出: ${telemetrySummary.output_tokens.toLocaleString()} · LLM 调用: ${telemetrySummary.llm_calls} 次 · 纯只读轮次占比: ${telemetrySummary.read_only_turn_pct.toFixed(1)}%`
                  : `Total: ${telemetrySummary.total_tokens.toLocaleString()} / Target ${telemetrySummary.budget_target_tokens.toLocaleString()} Tokens · Uncached in: ${telemetrySummary.uncached_input_tokens.toLocaleString()} · Cached in: ${telemetrySummary.cached_input_tokens.toLocaleString()} (${telemetrySummary.cache_hit_pct.toFixed(1)}%) · Out: ${telemetrySummary.output_tokens.toLocaleString()} · LLM calls: ${telemetrySummary.llm_calls} · Read-only turns: ${telemetrySummary.read_only_turn_pct.toFixed(1)}%`
              }
            >
              <span className="wb-v41-label">
                <IconActivity size={11} />
                {lang === "zh" ? "Tokens" : "Tokens"}
              </span>
              <span
                className={`badge mono ${
                  telemetrySummary.total_tokens > telemetrySummary.budget_target_tokens
                    ? "b-amber"
                    : "b-cyan"
                }`}
              >
                {formatCompactTokens(telemetrySummary.total_tokens)} /{" "}
                {formatCompactTokens(telemetrySummary.uncached_input_tokens)}{" "}
                {lang === "zh" ? "未缓存" : "uncached"}
              </span>
              <span
                className={`badge mono ${
                  telemetrySummary.llm_calls > 0 && telemetrySummary.cache_hit_pct >= 75
                    ? "b-green"
                    : "b-muted"
                }`}
              >
                {lang === "zh" ? "缓存" : "Cache"} {telemetrySummary.cache_hit_pct.toFixed(1)}%
              </span>
              <span
                className={`badge mono ${
                  telemetrySummary.read_only_turn_pct > 35 ? "b-amber" : "b-muted"
                }`}
              >
                {lang === "zh" ? "只读" : "RO"} {telemetrySummary.read_only_turn_pct.toFixed(1)}%
              </span>
            </button>

            <span className="wb-divider-v" />

            {/* 2. 5-D Penetration Depth */}
            <button
              type="button"
              className="wb-v41-seg"
              onClick={() => selectTab("endpoints")}
              title={
                lang === "zh"
                  ? `五维操作台账穿透深度 · 进入业务/已完测: ${telemetrySummary.handler_evaluated_ops} · 参数校验 4xx: ${telemetrySummary.schema_rejected_ops} · 统一前置鉴权墙: ${telemetrySummary.outer_gated_ops} · 未探测: ${telemetrySummary.unprobed_ops} · 显式阻塞边: ${telemetrySummary.blocked_edges_count}`
                  : `5-D Operation Penetration · Evaluated/Reached: ${telemetrySummary.handler_evaluated_ops} · Schema 4xx: ${telemetrySummary.schema_rejected_ops} · Outer Gate: ${telemetrySummary.outer_gated_ops} · Unprobed: ${telemetrySummary.unprobed_ops} · Blocked Edges: ${telemetrySummary.blocked_edges_count}`
              }
            >
              <span className="wb-v41-label">
                <IconLayers size={11} />
                {lang === "zh" ? "五维穿透" : "5-D Depth"}
              </span>
              <span
                className={`badge mono ${
                  telemetrySummary.handler_evaluated_ops > 0 ? "b-green" : "b-muted"
                }`}
              >
                {lang === "zh" ? "穿透" : "Eval"} {telemetrySummary.handler_evaluated_ops}
              </span>
              <span className="badge b-muted mono">
                4xx {telemetrySummary.schema_rejected_ops}
              </span>
              <span className="badge b-muted mono">
                {lang === "zh" ? "外墙" : "Gate"} {telemetrySummary.outer_gated_ops}
              </span>
              <span
                className={`badge mono ${
                  telemetrySummary.unprobed_ops > 0 ? "b-amber" : "b-muted"
                }`}
              >
                {lang === "zh" ? "未探" : "Unprobed"} {telemetrySummary.unprobed_ops}
              </span>
              {telemetrySummary.blocked_edges_count > 0 && (
                <span className="badge b-red mono">
                  {lang === "zh" ? "阻塞" : "Blocked"} {telemetrySummary.blocked_edges_count}
                </span>
              )}
            </button>

            <span className="wb-divider-v" />

            {/* 3. Wire Hygiene */}
            <button
              type="button"
              className="wb-v41-seg"
              onClick={() => selectTab("traffic")}
              title={
                lang === "zh"
                  ? `真实线缆报文: ${telemetrySummary.wire_requests_total.toLocaleString()} 包 · 重复请求: ${telemetrySummary.wire_requests_duplicate.toLocaleString()} 包 (${telemetrySummary.wire_duplicate_pct.toFixed(1)}%)`
                  : `On-Wire Packets: ${telemetrySummary.wire_requests_total.toLocaleString()} · Duplicates: ${telemetrySummary.wire_requests_duplicate.toLocaleString()} (${telemetrySummary.wire_duplicate_pct.toFixed(1)}%)`
              }
            >
              <span className="wb-v41-label">
                <IconGlobe size={11} />
                {lang === "zh" ? "线缆" : "Wire"}
              </span>
              <span className="badge b-cyan mono">
                {telemetrySummary.wire_requests_total.toLocaleString()}{" "}
                {lang === "zh" ? "包" : "pkt"}
              </span>
              <span
                className={`badge mono ${
                  telemetrySummary.wire_duplicate_pct > 35
                    ? "b-red"
                    : telemetrySummary.wire_duplicate_pct > 15
                      ? "b-amber"
                      : "b-green"
                }`}
              >
                {lang === "zh" ? "重复" : "Dup"} {telemetrySummary.wire_duplicate_pct.toFixed(1)}%
              </span>
            </button>

            <span className="wb-divider-v" />

            {/* 4. Two-Stage Funnel Conversion */}
            <button
              type="button"
              className="wb-v41-seg"
              onClick={() => selectTab("findings")}
              title={
                lang === "zh"
                  ? `两级攻坚漏斗 · 异常/假设线索: ${telemetrySummary.anomaly_leads_total} (已收口 ${telemetrySummary.anomaly_leads_resolved}) → 已验证漏洞: ${telemetrySummary.verified_findings_count} / 候选总计 ${telemetrySummary.total_findings_count}`
                  : `Two-Stage Funnel · Anomaly Leads: ${telemetrySummary.anomaly_leads_total} (${telemetrySummary.anomaly_leads_resolved} resolved) → Verified Findings: ${telemetrySummary.verified_findings_count} / ${telemetrySummary.total_findings_count} total`
              }
            >
              <span className="wb-v41-label">
                <IconSparkles size={11} />
                {lang === "zh" ? "漏斗" : "Funnel"}
              </span>
              <span className="badge b-muted mono">
                {telemetrySummary.anomaly_leads_total} {lang === "zh" ? "线索" : "Leads"}
              </span>
              <span className="wb-sep">→</span>
              <span
                className={`badge mono ${
                  telemetrySummary.verified_findings_count > 0 ? "b-green" : "b-muted"
                }`}
              >
                {telemetrySummary.verified_findings_count}{" "}
                {lang === "zh" ? "已验证" : "Verified"}
              </span>
            </button>

            <span className="wb-divider-v" />

            {/* 5. Campaign Goal Closure */}
            <button
              type="button"
              className="wb-v41-seg"
              onClick={() => selectTab("cognition")}
              title={
                lang === "zh"
                  ? `战役目标闭环 · 已完成: ${telemetrySummary.goals_completed} · 已收口(含放弃): ${telemetrySummary.goals_closed} · 总计: ${telemetrySummary.goals_total}`
                  : `Campaign Goal Closure · Completed: ${telemetrySummary.goals_completed} · Closed (incl. Abandoned): ${telemetrySummary.goals_closed} · Total: ${telemetrySummary.goals_total}`
              }
            >
              <span className="wb-v41-label">
                <IconBrainCircuit size={11} />
                {lang === "zh" ? "战役" : "Goals"}
              </span>
              <span
                className={`badge mono ${
                  telemetrySummary.goals_total > 0 &&
                  telemetrySummary.goals_closed === telemetrySummary.goals_total
                    ? "b-green"
                    : telemetrySummary.goals_total > 0
                      ? "b-cyan"
                      : "b-muted"
                }`}
              >
                {telemetrySummary.goals_completed}/{telemetrySummary.goals_total}
              </span>
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="alert-strip alert-error">
          <span className="row" style={{ gap: 8 }}>
            <IconAlertTriangle size={14} />
            <span>{error}</span>
            {providers.length === 0 &&
              error.toLowerCase().includes("provider") &&
              onOpenSettings && (
                <button className="btn btn-sm" type="button" onClick={onOpenSettings}>
                  {t(lang, "goConfigureProvider")}
                </button>
              )}
          </span>
          <button type="button" className="btn-ghost-xs" onClick={() => setError(null)}>
            <IconX size={13} />
          </button>
        </div>
      )}
      {notice && (
        <div className="alert-strip alert-ok">
          <span className="row" style={{ gap: 6 }}>
            <IconCheck size={14} />
            <span>{notice}</span>
          </span>
          <button type="button" className="btn-ghost-xs" onClick={() => setNotice(null)}>
            <IconX size={13} />
          </button>
        </div>
      )}
      {!snap.state.policy.isolate_case_scope &&
        Object.keys(snap.state.targets || {}).length > 1 && (
          <div className="alert-strip alert-amber" style={{ flexWrap: "wrap", gap: 8 }}>
            <span className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <span className="badge b-amber">
                {lang === "zh" ? "多目标共享 Scope" : "Shared Multi-Target Scope"}
              </span>
              <span style={{ fontSize: 12 }}>
                {lang === "zh"
                  ? `此 Case 当前包含 ${Object.keys(snap.state.targets).length} 个共享/继承目标；若本次仅为单点专项测试，可一键收缩为单点独立 Scope 并搁置其他目标工单。`
                  : `This Case currently includes ${Object.keys(snap.state.targets).length} shared/inherited targets. Retract to an isolated single-point Scope if testing a single target.`}
              </span>
            </span>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={snap.mission_running}
              title={
                snap.mission_running
                  ? lang === "zh"
                    ? "任务运行中请先点击暂停或停止，再执行单点 Scope 收缩"
                    : "Pause or stop the running Mission before retracting Scope"
                  : undefined
              }
              onClick={async () => {
                try {
                  const targetKeys = Object.keys(snap.state.targets || {});
                  const keep =
                    snap.state.focus_targets && snap.state.focus_targets.length > 0
                      ? snap.state.focus_targets
                      : targetKeys.slice(0, 1);
                  const res = await api.isolateCaseScope(caseId, {
                    isolate_case_scope: true,
                    retract_to_focus_targets: true,
                    retain_target_keys: keep,
                  });
                  setNotice(
                    lang === "zh"
                      ? `已收缩为单点独立 Scope（保留 ${res.retained_target_keys.length} 个目标，搁置 ${res.deferred_intent_ids.length} 条失焦工单）`
                      : `Retracted to isolated Scope (retained ${res.retained_target_keys.length} target(s), deferred ${res.deferred_intent_ids.length} intent(s))`
                  );
                  await refresh();
                } catch (err) {
                  setError((err as Error).message);
                }
              }}
            >
              {snap.mission_running
                ? lang === "zh"
                  ? "请先暂停任务后再收缩 Scope"
                  : "Pause Mission to Retract Scope"
                : lang === "zh"
                  ? "收缩为单点独立 Scope"
                  : "Retract to Single-Point Isolated Scope"}
            </button>
          </div>
        )}
      {pendingApprovals.length > 0 &&
        tab !== "approvals" &&
        (() => {
          const topApproval = pendingApprovals[0];
          const topPattern = deriveSafeApprovalPattern(topApproval.summary);
          return (
            <div className="alert-strip alert-amber" style={{ flexWrap: "wrap", gap: 8 }}>
              <span className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                <span className="badge b-amber">
                  <IconAlertTriangle size={12} />
                  {pendingApprovals.length} Pending
                </span>
                <span className="mono" style={{ fontSize: 12 }}>
                  [{topApproval.action_class}] {topApproval.summary}
                </span>
              </span>
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="btn btn-sm btn-ok"
                  disabled={Boolean(approvingIds[topApproval.id])}
                  onClick={() => void handleApprove(topApproval.id, "once", topApproval.summary)}
                >
                  {t(lang, "approveOnce")}
                </button>
                {topPattern && (
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={Boolean(approvingIds[topApproval.id])}
                    title={topPattern}
                    onClick={() =>
                      void handleApprove(topApproval.id, "pattern", topApproval.summary)
                    }
                  >
                    {lang === "zh"
                      ? `放行模式 (${topPattern})`
                      : `${t(lang, "approvePattern")} (${topPattern})`}
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  disabled={Boolean(approvingIds[topApproval.id])}
                  onClick={() => void handleApprove(topApproval.id, "deny", topApproval.summary)}
                >
                  {t(lang, "denyAction")}
                </button>
                {pendingApprovals.length > 1 && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => selectTab("approvals")}
                  >
                    {lang === "zh" ? `查看全部 (${pendingApprovals.length})` : "View All"}
                  </button>
                )}
              </div>
            </div>
          );
        })()}

      <div
        className="workbench-content"
        style={{ "--chat-pane-width": `${chatPaneWidth}px` } as CSSProperties}
      >
        {/* Left Pane: Lead Investigator Thread & Mid-Run Steering */}
        <div className="chat-pane">
          <div className="chat-pane-head">
            <strong>{t(lang, "chatHeader")}</strong>
            <span className="mono pulse-label" title={livePulse}>
              {livePulse}
            </span>
          </div>

          <div
            ref={chatScrollRef}
            className="chat-messages"
            onScroll={() => {
              const el = chatScrollRef.current;
              if (!el) return;
              const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
              stickBottomRef.current = atBottom;
              setShowJumpBottom(!atBottom);
            }}
          >
            {snap.state.chat_messages.length === 0 && !streamingText ? (
              <div className="empty">{t(lang, "chatEmpty")}</div>
            ) : (
              <>
                {snap.state.chat_messages.map((m) => (
                  <div
                    key={m.id}
                    className={`chat-bubble ${m.role} ${m.steering ? "steering" : ""}`}
                  >
                    <div className="chat-meta">
                      <span className="mono">
                        {m.role.toUpperCase()}
                        {m.steering ? " · STEER" : ""}
                      </span>
                      <span className="mono">{new Date(m.timestamp_ms).toLocaleTimeString()}</span>
                    </div>
                    {m.role === "system" ? (
                      <div style={{ whiteSpace: "pre-wrap" }}>{m.content}</div>
                    ) : (
                      <MarkdownView text={m.content} lang={lang} />
                    )}
                  </div>
                ))}
                {streamingText && (
                  <div className="chat-bubble lead streaming-bubble">
                    <div className="chat-meta">
                      <span>{t(lang, "leadStreaming")}</span>
                      <span className="mono">live</span>
                    </div>
                    <MarkdownView text={`${streamingText}|`} lang={lang} />
                  </div>
                )}
              </>
            )}
          </div>

          {showJumpBottom && (
            <button
              type="button"
              className="jump-bottom-btn"
              onClick={() => {
                const el = chatScrollRef.current;
                if (el) el.scrollTop = el.scrollHeight;
                stickBottomRef.current = true;
                setShowJumpBottom(false);
              }}
            >
              {t(lang, "scrollToBottom")}
            </button>
          )}

          {activeTool && (
            <div className="active-tool-bar mono" title={activeTool}>
              <span className="pulse-dot live" />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{activeTool}</span>
            </div>
          )}

          <div className="chat-composer">
            <div className="chat-composer-box">
              <textarea
                className="chat-composer-textarea"
                rows={3}
                placeholder={t(lang, "chatPlaceholder")}
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
                    void handleSendChat();
                  }
                }}
              />
              <div className="chat-composer-foot">
                <div className="row" style={{ gap: 8 }}>
                  <Switch
                    size="sm"
                    checked={steeringMode}
                    onChange={setSteeringMode}
                    label={t(lang, "midRunSteer")}
                  />
                  <button
                    type="button"
                    className="btn-ghost-xs"
                    onClick={() => void handleSendHint()}
                  >
                    <IconPlus size={12} />
                    {t(lang, "broadcastHint")}
                  </button>
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <span className="kbd-hint">⌘↵</span>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => void handleSendChat()}
                  >
                    <IconSend size={12} />
                    {t(lang, "sendShortcut")}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* 1px Draggable Vertical Split Handle */}
        <div
          role="separator"
          aria-orientation="vertical"
          className={`wb-split-handle ${splitDragging ? "dragging" : ""}`}
          onMouseDown={(e) => {
            e.preventDefault();
            splitStartRef.current = { x: e.clientX, w: chatPaneWidth };
            setSplitDragging(true);
          }}
        />

        {/* Right Pane: 3-Domain Segmented Security Research Workspace */}
        <div className="right-pane">
          <div className="wb-domain-nav" role="tablist">
            {/* Domain 1: Observe */}
            <div className="wb-domain-group">
              <span className="wb-domain-label">{lang === "zh" ? "观测" : "Observe"}</span>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "exec"}
                className={`tab-btn ${tab === "exec" ? "active" : ""}`}
                onClick={() => selectTab("exec")}
              >
                <IconTerminal size={13} />
                <span>{t(lang, "tabExec")}</span>
                <span className="tab-count">
                  {execSignalOnly ? signalExecCount : executions.length}
                </span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "browser"}
                className={`tab-btn ${tab === "browser" ? "active" : ""}`}
                onClick={() => selectTab("browser")}
              >
                <IconGlobe size={13} />
                <span>{t(lang, "tabBrowser")}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "traffic"}
                className={`tab-btn ${tab === "traffic" ? "active" : ""}`}
                onClick={() => selectTab("traffic")}
              >
                <IconGlobe size={13} />
                <span>{t(lang, "tabTraffic")}</span>
                <span className="tab-count">
                  {trafficSignalOnly ? signalTrafficCount : trafficExecs.length}
                </span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "trace"}
                className={`tab-btn ${tab === "trace" ? "active" : ""}`}
                onClick={() => selectTab("trace")}
              >
                <IconActivity size={13} />
                <span>{t(lang, "tabTrace")}</span>
              </button>
            </div>

            {/* Domain 2: Model */}
            <div className="wb-domain-group">
              <span className="wb-domain-label">{lang === "zh" ? "建模" : "Model"}</span>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "endpoints"}
                className={`tab-btn ${tab === "endpoints" ? "active" : ""}`}
                onClick={() => selectTab("endpoints")}
              >
                <IconCompass size={13} />
                <span>{t(lang, "tabEndpoints")}</span>
                {(snap.overview.endpoints_tracked ?? 0) > 0 && (
                  <span className="tab-count">{snap.overview.endpoints_tracked}</span>
                )}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "cognition"}
                className={`tab-btn ${tab === "cognition" ? "active" : ""}`}
                onClick={() => selectTab("cognition")}
              >
                <IconBrainCircuit size={13} />
                <span>{t(lang, "tabCognition")}</span>
                <span className="tab-count">
                  {goals.length}/{snap.overview.primitives_count}P
                </span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "graph"}
                className={`tab-btn ${tab === "graph" ? "active" : ""}`}
                onClick={() => selectTab("graph")}
              >
                <IconGitBranch size={13} />
                <span>{t(lang, "tabGraph")}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "workspace"}
                className={`tab-btn ${tab === "workspace" ? "active" : ""}`}
                onClick={() => selectTab("workspace")}
              >
                <IconFolderGit size={13} />
                <span>{t(lang, "tabWorkspace")}</span>
              </button>
            </div>

            {/* Domain 3: Govern */}
            <div className="wb-domain-group">
              <span className="wb-domain-label">{lang === "zh" ? "治理" : "Govern"}</span>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "findings"}
                className={`tab-btn ${tab === "findings" ? "active" : ""}`}
                onClick={() => selectTab("findings")}
              >
                <IconShieldAlert size={13} />
                <span>{t(lang, "tabFindings")}</span>
                <span className="tab-count">{activeFindings.length}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "operator_actions"}
                className={`tab-btn ${tab === "operator_actions" ? "active" : ""}`}
                onClick={() => selectTab("operator_actions")}
              >
                <IconSparkles size={13} />
                <span>{t(lang, "tabOperatorActions")}</span>
                {pendingOperatorActionsCount > 0 ? (
                  <>
                    <span className="pulse-dot amber" />
                    <span className="nav-count amber">{pendingOperatorActionsCount}</span>
                  </>
                ) : (
                  <span className="tab-count">{allOperatorActions.length}</span>
                )}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "approvals"}
                className={`tab-btn ${tab === "approvals" ? "active" : ""}`}
                onClick={() => selectTab("approvals")}
              >
                <IconLock size={13} />
                <span>{t(lang, "tabApprovals")}</span>
                {pendingApprovals.length + pendingAssets.length > 0 ? (
                  <>
                    <span className="pulse-dot amber" />
                    <span className="nav-count amber">
                      {pendingApprovals.length + pendingAssets.length}
                    </span>
                  </>
                ) : (
                  <span className="tab-count">0</span>
                )}
              </button>
            </div>
          </div>

          <div ref={tabBodyRef} className="tab-body">
            {pendingOperatorActionsCount > 0 && tab !== "operator_actions" && (
              <div className="approval-banner">
                <div className="row" style={{ gap: 8 }}>
                  <IconSparkles size={14} style={{ color: "var(--sem-amber)" }} />
                  <div>
                    <strong>
                      {lang === "zh"
                        ? `待人工协助 (${pendingOperatorActionsCount})`
                        : `Operator Action Needed (${pendingOperatorActionsCount})`}
                    </strong>
                    {pendingOperatorActions[0] && (
                      <>
                        {" — "}
                        <span>{pendingOperatorActions[0].title}</span>
                      </>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => selectTab("operator_actions")}
                >
                  {lang === "zh" ? "前往处理" : "Open Inbox"}
                  <IconChevronRight size={13} />
                </button>
              </div>
            )}

            {pendingApprovals.length > 0 && tab !== "approvals" && (
              <div className="approval-banner">
                <div className="row" style={{ gap: 8 }}>
                  <IconAlertTriangle size={14} style={{ color: "var(--sem-amber)" }} />
                  <div>
                    <strong>
                      {t(lang, "riskGateBanner")} ({pendingApprovals.length})
                    </strong>{" "}
                    — <span className="mono">{pendingApprovals[0].summary}</span>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => selectTab("approvals")}
                >
                  {t(lang, "reviewApprove")}
                  <IconChevronRight size={13} />
                </button>
              </div>
            )}

            {reportState && (
              <div className="panel panel-elevated">
                <h3>
                  <span className="row" style={{ gap: 6 }}>
                    <IconFileText size={14} />
                    <span>
                      {t(lang, "exportReportPreview")} ({reportState.format.toUpperCase()})
                    </span>
                  </span>
                  <div className="row" style={{ gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        navigator.clipboard?.writeText(reportState.text).catch(() => {});
                        flashNotice(t(lang, "copied"));
                      }}
                    >
                      <IconCopy size={13} />
                      {t(lang, "copy")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      onClick={() => {
                        const ext =
                          reportState.format === "md"
                            ? "md"
                            : reportState.format === "sarif"
                              ? "sarif.json"
                              : "json";
                        downloadTextFile(`${caseId}-report.${ext}`, reportState.text);
                      }}
                    >
                      {t(lang, "download")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-icon"
                      aria-label={t(lang, "close")}
                      onClick={() => setReportState(null)}
                    >
                      <IconX size={13} />
                    </button>
                  </div>
                </h3>
                <div className="pre-box">{reportState.text}</div>
              </div>
            )}

            {/* 1. EXEC & SHELL */}
            {tab === "exec" && (
              <>
                <div className="panel">
                  <h3>
                    <span className="row" style={{ gap: 6 }}>
                      <IconTerminal size={14} className="text-secondary" />
                      <span>{t(lang, "directShell")}</span>
                    </span>
                    <span className="badge mono">{snap.state.policy.sandbox.mode}</span>
                  </h3>
                  <div className="shell-prompt-bar">
                    <span className="shell-prompt-glyph">$</span>
                    <input
                      className="shell-prompt-input"
                      placeholder={t(lang, "shellPlaceholder")}
                      value={shellCmd}
                      disabled={shellBusy}
                      onChange={(e) => setShellCmd(e.target.value)}
                      onKeyDown={(e) => {
                        if (
                          e.key === "Enter" &&
                          !e.nativeEvent.isComposing &&
                          e.keyCode !== 229
                        ) {
                          void handleShellRun();
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={shellBusy}
                      onClick={() => void handleShellRun()}
                    >
                      {shellBusy ? t(lang, "running") : t(lang, "execute")}
                    </button>
                  </div>
                </div>

                {Object.keys(snap.state.crystallized_tools || {}).length > 0 && (
                  <div className="panel">
                    <h3>
                      <span className="row" style={{ gap: 6 }}>
                        <IconCode size={14} className="text-secondary" />
                        <span>
                          {lang === "zh"
                            ? "Agent 自研结晶化工具 (Automated Tools)"
                            : "Crystallized Automated Tools"}{" "}
                          ({Object.keys(snap.state.crystallized_tools).length})
                        </span>
                      </span>
                    </h3>
                    <div className="table-wrap">
                      <table className="compact-table">
                        <thead>
                          <tr>
                            <th>ID / Name</th>
                            <th>Entrypoint</th>
                            <th>{lang === "zh" ? "用途与用法" : "Description & Usage"}</th>
                            <th>{lang === "zh" ? "源码" : "Source"}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {Object.values(snap.state.crystallized_tools).map((ct) => (
                            <tr key={ct.id}>
                              <td className="td-nowrap">
                                <strong className="mono">{ct.id}</strong>
                                <div className="cell-sub">{ct.name}</div>
                              </td>
                              <td className="mono td-nowrap text-secondary">tools/{ct.entrypoint}</td>
                              <td>
                                <div>{ct.description}</div>
                                <div className="mono cell-sub">{ct.usage}</div>
                              </td>
                              <td className="td-nowrap">
                                {ct.content_hash && (
                                  <button
                                    type="button"
                                    className="btn btn-sm mono"
                                    onClick={() => void openArtifact(ct.content_hash!)}
                                  >
                                    {ct.content_hash.slice(0, 8)}
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "execStream")} ({filteredExecs.length} / {executions.length})
                    </span>
                  </h3>
                  <div className="panel-toolbar">
                    <button
                      type="button"
                      className={`filter-chip ${execSignalOnly ? "active" : ""}`}
                      onClick={() => setExecSignalOnly((v) => !v)}
                      title={
                        lang === "zh"
                          ? "默认隐藏 404 盲扫、静态资源与代理握手噪音，仅展示高价值动作与证据"
                          : "Hide 404/static/proxy noise and show only high-signal actions"
                      }
                    >
                      <IconSparkles size={12} />
                      {execSignalOnly
                        ? lang === "zh"
                          ? `仅关键动作 (${signalExecCount})`
                          : `Signal Only (${signalExecCount})`
                        : lang === "zh"
                          ? `显示全部 (${executions.length})`
                          : `All Raw (${executions.length})`}
                    </button>
                    <div className="search-input-wrap" style={{ flex: "1 1 160px", maxWidth: 240 }}>
                      <IconSearch size={13} />
                      <input
                        className="input input-compact"
                        placeholder={t(lang, "filterExecPlaceholder")}
                        value={execQuery}
                        onChange={(e) => setExecQuery(e.target.value)}
                      />
                    </div>
                    {(["all", "succeeded", "failed", "denied"] as const).map((st) => (
                      <button
                        key={st}
                        type="button"
                        className={`filter-chip ${execStatusFilter === st ? "active" : ""}`}
                        onClick={() => setExecStatusFilter(st)}
                      >
                        {st === "all"
                          ? t(lang, "all")
                          : st === "succeeded"
                            ? t(lang, "statusSucceeded")
                            : st === "failed"
                              ? t(lang, "statusFailed")
                              : t(lang, "statusDenied")}
                      </button>
                    ))}
                  </div>
                  {filteredExecs.length === 0 ? (
                    <div className="empty">{t(lang, "noExecYet")}</div>
                  ) : (
                    <div className="table-wrap">
                      <table className="compact-table">
                        <thead>
                          <tr>
                            <th>{t(lang, "colActorTool")}</th>
                            <th>{t(lang, "colCmdReq")}</th>
                            <th>{t(lang, "colStatus")}</th>
                            <th>{t(lang, "colEvidence")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredExecs.slice(0, 120).map((ex) => (
                            <tr key={ex.id}>
                              <td className="td-nowrap">
                                <div className="cell-stack">
                                  <span className="mono actor-cell" title={ex.actor_id}>
                                    {ex.actor_id}
                                  </span>
                                  <span>
                                    <span className="badge mono">{ex.tool}</span>
                                  </span>
                                </div>
                              </td>
                              <td className="mono td-cmd">{ex.args_preview}</td>
                              <td className="td-nowrap">
                                <span
                                  className={`badge ${
                                    ex.status === "succeeded"
                                      ? "b-green"
                                      : ex.status === "denied"
                                        ? "b-red"
                                        : "b-amber"
                                  }`}
                                >
                                  {ex.status}
                                  {ex.exit_code !== undefined ? ` (${ex.exit_code})` : ""}
                                </span>
                              </td>
                              <td className="td-nowrap">
                                {ex.artifact_hashes.map((h) => (
                                  <button
                                    key={h}
                                    type="button"
                                    className="btn btn-sm mono"
                                    style={{ marginRight: 4 }}
                                    onClick={() => void openArtifact(h)}
                                  >
                                    {h.slice(0, 8)}
                                  </button>
                                ))}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </>
            )}

            {/* 2. TRAFFIC */}
            {tab === "browser" && (
              <BrowserTakeoverPanel
                caseId={caseId}
                lang={lang}
                targets={snap.state.targets}
                onCaseMutated={() => void refresh()}
              />
            )}

            {tab === "traffic" && (
              <div className="panel">
                <h3>
                  <span>
                    {t(lang, "trafficTitle")} ({filteredTraffic.length} / {trafficExecs.length})
                  </span>
                </h3>
                <div className="panel-toolbar">
                  <button
                    type="button"
                    className={`filter-chip ${trafficSignalOnly ? "active" : ""}`}
                    onClick={() => setTrafficSignalOnly((v) => !v)}
                    title={
                      lang === "zh"
                        ? "默认过滤 404、超时、静态 JS/CSS 与软 404 探针，仅保留有效 API 响应与漏洞证据包"
                        : "Filter out 404s, timeouts, static assets, and Soft-404 canaries by default"
                    }
                  >
                    <IconSparkles size={12} />
                    {trafficSignalOnly
                      ? lang === "zh"
                        ? `仅关键流量 (${signalTrafficCount})`
                        : `Signal Only (${signalTrafficCount})`
                      : lang === "zh"
                        ? `全部原始流量 (${trafficExecs.length})`
                        : `All Raw (${trafficExecs.length})`}
                  </button>
                  <div className="search-input-wrap" style={{ flex: "1 1 180px", maxWidth: 260 }}>
                    <IconSearch size={13} />
                    <input
                      className="input input-compact"
                      placeholder={t(lang, "filterTrafficPlaceholder")}
                      value={trafficQuery}
                      onChange={(e) => setTrafficQuery(e.target.value)}
                    />
                  </div>
                  {(["all", "2xx", "3xx", "4xx", "5xx"] as const).map((cls) => (
                    <button
                      key={cls}
                      type="button"
                      className={`filter-chip ${trafficCodeFilter === cls ? "active" : ""}`}
                      onClick={() => setTrafficCodeFilter(cls)}
                    >
                      {cls === "all" ? t(lang, "all") : cls}
                    </button>
                  ))}
                </div>
                {filteredTraffic.length === 0 ? (
                  <div className="empty">{t(lang, "noTrafficYet")}</div>
                ) : (
                  <div className="table-wrap">
                    <table className="compact-table">
                      <thead>
                        <tr>
                          <th>{t(lang, "colTime")}</th>
                          <th>{t(lang, "colSourceActor")}</th>
                          <th>{t(lang, "colRequest")}</th>
                          <th>{t(lang, "colStatus")}</th>
                          <th>{t(lang, "colInspect")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredTraffic.slice(0, 80).map((ex) => {
                          const code = ex.exit_code ?? 0;
                          const statusCls =
                            code >= 200 && code < 300
                              ? "b-green"
                              : code >= 300 && code < 400
                                ? "b-muted"
                                : code >= 400 && code < 500
                                  ? "b-amber"
                                  : "b-red";
                          return (
                            <tr key={ex.id}>
                              <td className="mono td-nowrap muted" style={{ fontSize: 11.5 }}>
                                {new Date(ex.started_at_ms).toLocaleTimeString()}
                              </td>
                              <td className="td-nowrap">
                                <div className="cell-stack">
                                  <span>
                                    <span className="badge mono">{ex.tool}</span>
                                  </span>
                                  <span className="mono cell-sub actor-cell" title={ex.actor_id}>
                                    {ex.actor_id}
                                  </span>
                                </div>
                              </td>
                              <td className="mono td-cmd">{ex.args_preview}</td>
                              <td className="td-nowrap">
                                <span className={`badge ${statusCls}`}>
                                  {ex.exit_code ?? ex.status}
                                </span>
                              </td>
                              <td className="td-nowrap">
                                {ex.artifact_hashes[0] && (
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    onClick={() => void openArtifact(ex.artifact_hashes[0])}
                                  >
                                    {t(lang, "inspectHttp")}
                                  </button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {/* 3. TRACE, CREDENTIAL VAULT & RECON_STATE.md */}
            {tab === "trace" && (
              <>
                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "credVaultTitle")} ({authProfiles.length})
                    </span>
                    {authDirty && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={authSaving}
                        onClick={() => void persistAuthProfiles(authProfiles, true)}
                      >
                        <IconCheck size={13} />
                        {t(lang, "save")}
                      </button>
                    )}
                  </h3>
                  <p className="panel-subnote">{t(lang, "credVaultHint")}</p>
                  <div className="target-add-row" style={{ marginBottom: 8 }}>
                    <input
                      className="input mono"
                      style={{ flex: "0 0 150px" }}
                      placeholder={t(lang, "credRolePlaceholder")}
                      value={newRoleName}
                      onChange={(e) => {
                        setNewRoleName(e.target.value);
                        if (authFeedback?.kind === "error") setAuthFeedback(null);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleAddAuthProfile();
                        }
                      }}
                    />
                    <select
                      className="select mono"
                      style={{ flex: "0 0 155px" }}
                      value={newRoleKind}
                      onChange={(e) => {
                        setNewRoleKind(e.target.value as "Cookie" | "Authorization" | "Custom");
                        if (authFeedback?.kind === "error") setAuthFeedback(null);
                      }}
                    >
                      <option value="Cookie">Cookie</option>
                      <option value="Authorization">Authorization</option>
                      <option value="Custom">{t(lang, "credCustomHeaderOption")}</option>
                    </select>
                    {newRoleKind === "Custom" && (
                      <input
                        className="input mono"
                        style={{ flex: "0 0 165px" }}
                        placeholder={t(lang, "credCustomHeaderNamePlaceholder")}
                        value={newCustomHeaderName}
                        onChange={(e) => {
                          setNewCustomHeaderName(e.target.value);
                          if (authFeedback?.kind === "error") setAuthFeedback(null);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            void handleAddAuthProfile();
                          }
                        }}
                      />
                    )}
                    <input
                      className="input mono"
                      style={{ flex: "1 1 220px", minWidth: 160 }}
                      placeholder={t(lang, "credHeaderPlaceholder")}
                      value={newRoleVal}
                      onChange={(e) => {
                        setNewRoleVal(e.target.value);
                        if (authFeedback?.kind === "error") setAuthFeedback(null);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleAddAuthProfile();
                        }
                      }}
                    />
                    <input
                      className="input"
                      style={{ flex: "0 1 160px" }}
                      placeholder={lang === "zh" ? "备注（可选）" : "Notes (optional)"}
                      value={newRoleNotes}
                      onChange={(e) => setNewRoleNotes(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void handleAddAuthProfile();
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="btn btn-primary td-nowrap"
                      disabled={authSaving}
                      onClick={() => void handleAddAuthProfile()}
                    >
                      <IconPlus size={14} />
                      {t(lang, "add")}
                    </button>
                  </div>
                  {authFeedback && (
                    <div
                      style={{
                        marginBottom: 8,
                        padding: "6px 10px",
                        borderRadius: 6,
                        fontSize: 12,
                        border:
                          authFeedback.kind === "error"
                            ? "1px solid rgba(239, 68, 68, 0.45)"
                            : "1px solid rgba(16, 185, 129, 0.4)",
                        background:
                          authFeedback.kind === "error"
                            ? "rgba(239, 68, 68, 0.12)"
                            : "rgba(16, 185, 129, 0.1)",
                        color: authFeedback.kind === "error" ? "#fca5a5" : "#6ee7b7",
                      }}
                    >
                      {authFeedback.text}
                    </div>
                  )}
                  {authProfiles.length > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      {authProfiles.map((p, idx) => (
                        <div key={`${p.role}-${idx}`} className="policy-item">
                          <div
                            className="row"
                            style={{ gap: 6, flex: 1, minWidth: 0, flexWrap: "wrap" }}
                          >
                            <span className="badge mono">{p.role}</span>
                            <span className="badge b-blue mono">{p.header_name}</span>
                            {p.header_value ? (
                              <span
                                className="mono text-secondary"
                                title={p.header_value}
                                style={{
                                  fontSize: 12,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                  maxWidth: 320,
                                }}
                              >
                                {p.header_value}
                              </span>
                            ) : p.secret_fingerprint ? (
                              <span className="badge b-green mono" style={{ fontSize: 11 }}>
                                {lang === "zh"
                                  ? `已加密入库 · 指纹 ${p.secret_fingerprint}`
                                  : `Vaulted · sha:${p.secret_fingerprint}`}
                              </span>
                            ) : null}
                            {p.notes && (
                              <span className="muted" style={{ fontSize: 11.5 }}>
                                ({p.notes})
                              </span>
                            )}
                          </div>
                          <div className="row" style={{ gap: 4 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={authSaving}
                              onClick={() => {
                                setNewRoleName(p.role);
                                const hn = p.header_name || "Cookie";
                                if (hn.toLowerCase() === "cookie") {
                                  setNewRoleKind("Cookie");
                                  setNewCustomHeaderName("");
                                } else if (hn.toLowerCase() === "authorization") {
                                  setNewRoleKind("Authorization");
                                  setNewCustomHeaderName("");
                                } else {
                                  setNewRoleKind("Custom");
                                  setNewCustomHeaderName(hn === "Custom-Header" ? "" : hn);
                                }
                                setNewRoleNotes(p.notes || "");
                                setAuthFeedback(null);
                              }}
                            >
                              {lang === "zh" ? "更新" : "Update"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger btn-icon"
                              aria-label={t(lang, "remove")}
                              disabled={!traceLoaded || authSaving}
                              onClick={() => void handleRemoveAuthProfile(idx)}
                            >
                              <IconX size={13} />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="panel">
                  <h3>
                    <span>{t(lang, "reconStateTitle")}</span>
                    <div className="row" style={{ gap: 6 }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setReconDirty(false);
                          reconDirtyRef.current = false;
                          void loadTraceAndRecon();
                        }}
                      >
                        <IconRefresh size={13} />
                        {t(lang, "refresh")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={reconSaving || !reconDirty}
                        onClick={() => void handleSaveRecon()}
                      >
                        <IconCheck size={13} />
                        {t(lang, "save")}
                      </button>
                    </div>
                  </h3>
                  <p className="panel-subnote">
                    {t(lang, "reconStateHint")}{" "}
                    <span className="mono" style={{ opacity: 0.85 }}>
                      {lang === "zh"
                        ? `（物化视图 · 操作员置顶区完整保存上限 24 KiB [${new TextEncoder().encode(reconText).length} / 24576 B]，前 3,200 字节展示于视图、前 1,440 字符自动注入 Worker 首轮上下文）`
                        : `(Materialized view · Operator pinned limit 24 KiB [${new TextEncoder().encode(reconText).length} / 24576 B]; first 1,440 chars auto-injected into Worker context)`}
                    </span>
                  </p>
                  <textarea
                    className="textarea mono"
                    rows={8}
                    value={reconText}
                    placeholder="# Discovered routes, valid credentials, cookies/JWTs, verified findings..."
                    onChange={(e) => {
                      setReconText(e.target.value);
                      setReconDirty(true);
                      reconDirtyRef.current = true;
                    }}
                  />
                </div>

                <div className="panel">
                  <h3>
                    <span>{t(lang, "traceTitle")}</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void loadTraceAndRecon()}
                    >
                      <IconRefresh size={13} />
                      {t(lang, "refresh")}
                    </button>
                  </h3>
                  {!traceData || !traceData.exists ? (
                    <div className="empty">{t(lang, "traceEmpty")}</div>
                  ) : (
                    <>
                      <div className="kpi-strip kpi-strip-6">
                        <div className="kpi-cell">
                          <div className="kpi-label">{t(lang, "llmCalls")}</div>
                          <div className="kpi-value">{traceData.llm_calls}</div>
                        </div>
                        <div className="kpi-cell">
                          <div className="kpi-label">{t(lang, "llmErrors")}</div>
                          <div className={`kpi-value ${traceData.llm_errors > 0 ? "crimson" : ""}`}>
                            {traceData.llm_errors}
                          </div>
                        </div>
                        <div className="kpi-cell">
                          <div className="kpi-label">{t(lang, "compactions")}</div>
                          <div className="kpi-value">{traceData.compactions}</div>
                        </div>
                        <div className="kpi-cell">
                          <div className="kpi-label">{t(lang, "toolCalls")}</div>
                          <div className="kpi-value">{traceData.tool_calls}</div>
                        </div>
                        <div className="kpi-cell">
                          <div className="kpi-label">{t(lang, "toolErrors")}</div>
                          <div className={`kpi-value ${traceData.tool_errors > 0 ? "amber" : ""}`}>
                            {traceData.tool_errors}
                          </div>
                        </div>
                        <div className="kpi-cell">
                          <div className="kpi-label">{t(lang, "policyDenials")}</div>
                          <div
                            className={`kpi-value ${(traceData.policy_denials ?? 0) > 0 ? "amber" : ""}`}
                          >
                            {traceData.policy_denials ?? 0}
                          </div>
                        </div>
                        <div className="kpi-cell">
                          <div className="kpi-label">{t(lang, "foldedOutputs")}</div>
                          <div className="kpi-value">{traceData.folded_outputs}</div>
                        </div>
                        <div
                          className="kpi-cell"
                          title={`${(traceData.total_cached_input_tokens ?? 0).toLocaleString()} / ${traceData.total_input_tokens.toLocaleString()} input tokens`}
                        >
                          <div className="kpi-label">{t(lang, "kvCacheHit")}</div>
                          <div className="kpi-value">
                            {(traceData.cache_hit_pct ?? 0).toFixed(1)}%
                          </div>
                        </div>
                      </div>

                      {traceData.by_actor.length > 0 && (
                        <div style={{ marginBottom: 14 }}>
                          <div className="stat-label" style={{ marginBottom: 6 }}>
                            {t(lang, "actorBreakdown")}
                          </div>
                          <div className="table-wrap">
                            <table className="compact-table">
                              <thead>
                                <tr>
                                  <th>{t(lang, "colActor")}</th>
                                  <th>{t(lang, "colCalls")}</th>
                                  <th>{t(lang, "colErrors")}</th>
                                  <th>{t(lang, "colInputTokens")}</th>
                                  <th>{t(lang, "colCachedTokens")}</th>
                                  <th>{t(lang, "colOutputTokens")}</th>
                                </tr>
                              </thead>
                              <tbody>
                                {traceData.by_actor.map((a) => (
                                  <tr key={a.actor_id}>
                                    <td className="mono td-nowrap">{a.actor_id}</td>
                                    <td className="mono td-nowrap">{a.calls}</td>
                                    <td className="td-nowrap">
                                      <span className={`badge ${a.errors > 0 ? "b-red" : "b-muted"}`}>
                                        {a.errors}
                                      </span>
                                    </td>
                                    <td className="mono td-nowrap">{a.input_tokens.toLocaleString()}</td>
                                    <td className="mono td-nowrap">
                                      {(a.cached_input_tokens ?? 0).toLocaleString()}
                                    </td>
                                    <td className="mono td-nowrap">{a.output_tokens.toLocaleString()}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}

                      <div className="row-between" style={{ marginBottom: 8 }}>
                        <div className="stat-label">
                          {t(lang, "recentTraceTimeline")} ({filteredTraceRecent.length} /{" "}
                          {traceData.recent.length})
                        </div>
                        <div className="row" style={{ gap: 6 }}>
                          <div className="search-input-wrap" style={{ width: 170 }}>
                            <IconSearch size={13} />
                            <input
                              className="input input-compact"
                              placeholder={`${t(lang, "search")}…`}
                              value={traceQuery}
                              onChange={(e) => setTraceQuery(e.target.value)}
                            />
                          </div>
                          {(["all", "llm", "tool", "err"] as const).map((kf) => (
                            <button
                              key={kf}
                              type="button"
                              className={`filter-chip ${traceKindFilter === kf ? "active" : ""}`}
                              onClick={() => setTraceKindFilter(kf)}
                            >
                              {kf === "all"
                                ? t(lang, "all")
                                : kf === "llm"
                                  ? "LLM"
                                  : kf === "tool"
                                    ? "TOOL"
                                    : "Errors"}
                            </button>
                          ))}
                        </div>
                      </div>
                      <div className="trace-list">
                        {filteredTraceRecent.map((ev, idx) => (
                          <div
                            key={idx}
                            className={`trace-row ${ev.error || ev.is_error ? "trace-err" : ""}`}
                          >
                            <span className="badge mono">
                              {ev.kind === "llm_call" ? "LLM" : "TOOL"}
                            </span>
                            <span className="mono text-secondary">{ev.actor_id || ev.actor}</span>
                            {ev.kind === "llm_call" ? (
                              <span className="mono" style={{ flex: 1 }}>
                                {ev.model} · {ev.latency_ms ?? 0}ms · tok={ev.input_tokens ?? 0}/
                                {ev.output_tokens ?? 0}
                                {(ev.cached_input_tokens ?? 0) > 0
                                  ? ` (cached=${ev.cached_input_tokens})`
                                  : ""}{" "}
                                · tools=[{(ev.tool_calls || []).join(", ")}]
                                {ev.compacted ? " [COMPACTED]" : ""}
                                {ev.error ? ` ERR: ${ev.error}` : ""}
                              </span>
                            ) : (
                              <span className="mono" style={{ flex: 1 }}>
                                {ev.tool_name}({ev.args_preview || ""}) · {ev.duration_ms ?? 0}ms
                                {ev.folded ? " [FOLDED]" : ""}
                                {ev.error_preview ? ` ERR: ${ev.error_preview}` : ""}
                              </span>
                            )}
                            {ev.artifact_hash && (
                              <button
                                type="button"
                                className="btn btn-sm mono"
                                onClick={() => void openArtifact(ev.artifact_hash!)}
                              >
                                {ev.artifact_hash.slice(0, 8)}
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </div>
              </>
            )}

            {/* 4. WORKSPACE & CODE */}
            {tab === "workspace" && (
              <div className="panel">
                <h3>
                  <span>{t(lang, "workspaceTitle")}</span>
                  <div className="row" style={{ gap: 6 }}>
                    <div className="search-input-wrap" style={{ width: 170 }}>
                      <IconSearch size={13} />
                      <input
                        className="input input-compact"
                        placeholder={t(lang, "filterFilesPlaceholder")}
                        value={wsFileQuery}
                        onChange={(e) => setWsFileQuery(e.target.value)}
                      />
                    </div>
                    <select
                      className="select select-compact"
                      style={{ width: 220 }}
                      value={wsScope}
                      onChange={(e) => {
                        setWsScope(e.target.value);
                        setWsPreview(null);
                        setWsEditing(false);
                        setWsEditText("");
                      }}
                    >
                      <option value="">{t(lang, "caseWorkspaceOpt")}</option>
                      {repoTargets.map(([key]) => (
                        <option key={key} value={key}>
                          Mounted {key}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="btn btn-sm td-nowrap"
                      onClick={() => setWsShowZipUpload((v) => !v)}
                    >
                      <IconUpload size={13} />
                      {lang === "zh" ? "上传 .zip" : "Upload .zip"}
                    </button>
                  </div>
                </h3>
                {wsShowZipUpload && (
                  <div
                    className={`zip-dropzone${repoZipDragOver ? " is-dragover" : ""}${repoZipUploading ? " is-disabled" : ""}`}
                    style={{ marginTop: 0, marginBottom: 10 }}
                    onDragOver={(e) => {
                      e.preventDefault();
                      if (!repoZipUploading) setRepoZipDragOver(true);
                    }}
                    onDragLeave={() => setRepoZipDragOver(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setRepoZipDragOver(false);
                      const f = e.dataTransfer.files?.[0];
                      if (!repoZipUploading && f) void handleUploadRepoZip(f);
                    }}
                  >
                    <div className="zip-dropzone-row">
                      <span style={{ fontSize: 12 }}>
                        {lang === "zh"
                          ? "拖拽或选择源码 .zip（≤ 5 GiB），自动安全解压并挂载为本 Case 的 repo_path"
                          : "Drag & drop or choose a source .zip (≤ 5 GiB) to mount as a repo_path target"}
                      </span>
                      <div className="row" style={{ gap: 6 }}>
                        <input
                          className="input input-compact mono"
                          type="password"
                          autoComplete="new-password"
                          style={{ width: 220 }}
                          value={repoZipPassword}
                          disabled={repoZipUploading}
                          onChange={(e) => setRepoZipPassword(e.target.value)}
                          placeholder={lang === "zh" ? "解压密码（可选）" : "Password (optional)"}
                        />
                        <input
                          ref={wsRepoZipInputRef}
                          type="file"
                          accept=".zip,application/zip"
                          style={{ display: "none" }}
                          disabled={repoZipUploading}
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            if (f) void handleUploadRepoZip(f);
                            e.target.value = "";
                          }}
                        />
                        <button
                          type="button"
                          className="btn btn-primary btn-sm td-nowrap"
                          disabled={repoZipUploading}
                          onClick={() => wsRepoZipInputRef.current?.click()}
                        >
                          <IconUpload size={13} />
                          {repoZipUploading
                            ? lang === "zh"
                              ? "处理中…"
                              : "Working…"
                            : lang === "zh"
                              ? "选择文件"
                              : "Browse"}
                        </button>
                      </div>
                    </div>
                    {repoZipUploading && repoZipProgress && (
                      <div>
                        <div className="zip-dropzone-row">
                          <span className="mono" style={{ fontSize: 11 }}>
                            {repoZipProgress.phase === "extracting"
                              ? lang === "zh"
                                ? `${repoZipName} 上传完成，正在安全解压并登记目标…`
                                : `${repoZipName} uploaded — safely extracting & registering…`
                              : lang === "zh"
                                ? `上传 ${repoZipName}：${repoZipProgress.percent ?? 0}%（${formatByteSize(repoZipProgress.loaded)} / ${formatByteSize(repoZipProgress.total)}）`
                                : `Uploading ${repoZipName}: ${repoZipProgress.percent ?? 0}% (${formatByteSize(repoZipProgress.loaded)} / ${formatByteSize(repoZipProgress.total)})`}
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => repoZipAbortRef.current?.abort()}
                          >
                            {lang === "zh" ? "取消" : "Cancel"}
                          </button>
                        </div>
                        <div className="curator-progress-track">
                          <div
                            className="curator-progress-fill"
                            style={{ width: `${repoZipProgress.percent ?? 100}%` }}
                          />
                        </div>
                      </div>
                    )}
                  </div>
                )}
                <div className="ws-split-grid">
                  <div className="ws-file-list">
                    {filteredWsFiles.length === 0 ? (
                      <div className="muted" style={{ padding: 8 }}>
                        {t(lang, "noFilesYet")}
                      </div>
                    ) : (
                      filteredWsFiles.map((f) => {
                        const fullPath = wsScope ? `${wsScope}/${f}` : f;
                        const active = wsPreview?.path === fullPath;
                        return (
                          <a
                            key={f}
                            href="#view"
                            className={`ws-file-link ${active ? "active" : ""}`}
                            onClick={async (e) => {
                              e.preventDefault();
                              const reqCaseId = caseId;
                              try {
                                const r = await api.readWorkspaceFile(reqCaseId, fullPath);
                                if (activeCaseRef.current !== reqCaseId) return;
                                setWsPreview(r);
                                setWsEditing(false);
                                setWsEditText(r.content);
                              } catch (err) {
                                if (activeCaseRef.current === reqCaseId) {
                                  setError((err as Error).message);
                                }
                              }
                            }}
                          >
                            <IconFileText size={12} className="muted" />
                            <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                              {f}
                            </span>
                          </a>
                        );
                      })
                    )}
                  </div>
                  <div style={{ minWidth: 0 }}>
                    {wsPreview ? (
                      <>
                        <div className="row-between" style={{ marginBottom: 8 }}>
                          <strong className="mono">{wsPreview.path}</strong>
                          <div className="row" style={{ gap: 6 }}>
                            {!wsScope && !wsEditing && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={Boolean(wsPreview.truncated || wsPreview.binary)}
                                title={
                                  wsPreview.binary
                                    ? lang === "zh"
                                      ? "二进制文件不支持在线文本编辑"
                                      : "Binary files cannot be edited as text"
                                    : wsPreview.truncated
                                      ? lang === "zh"
                                        ? "超过 512 KB 的大文件预览已截断，禁止在线保存以防截断原始文件"
                                        : "Files over 512 KB are truncated in preview and read-only here"
                                      : undefined
                                }
                                onClick={() => {
                                  setWsEditText(wsPreview.content);
                                  setWsEditing(true);
                                }}
                              >
                                {t(lang, "edit")}
                              </button>
                            )}
                            {!wsScope && wsEditing && (
                              <>
                                <button
                                  type="button"
                                  className="btn btn-sm btn-primary"
                                  disabled={wsSaving}
                                  onClick={async () => {
                                    if (wsEditText === wsPreview.content) {
                                      setWsEditing(false);
                                      return;
                                    }
                                    const reqCaseId = caseId;
                                    const normName = wsPreview.path.trim().toLowerCase();
                                    const isSharedVaultOrRecon =
                                      normName === "recon_state.md" ||
                                      normName === "auth_profiles.json";
                                    setWsSaving(true);
                                    try {
                                      await api.writeWorkspaceFile(
                                        reqCaseId,
                                        wsPreview.path,
                                        wsEditText,
                                        false,
                                        !isSharedVaultOrRecon,
                                        { baseContent: wsPreview.content }
                                      );
                                      if (activeCaseRef.current !== reqCaseId) return;
                                      setWsPreview({ ...wsPreview, content: wsEditText });
                                      setWsEditing(false);
                                      flashNotice(
                                        lang === "zh" ? "工作区文件已保存" : "Workspace file saved"
                                      );
                                      await refresh();
                                    } catch (err) {
                                      if (activeCaseRef.current === reqCaseId) {
                                        setError((err as Error).message);
                                      }
                                    } finally {
                                      setWsSaving(false);
                                    }
                                  }}
                                >
                                  <IconCheck size={13} />
                                  {t(lang, "save")}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={wsSaving}
                                  onClick={() => {
                                    setWsEditing(false);
                                    setWsEditText(wsPreview.content);
                                  }}
                                >
                                  {t(lang, "cancel")}
                                </button>
                              </>
                            )}
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => {
                                navigator.clipboard
                                  ?.writeText(wsEditing ? wsEditText : wsPreview.content)
                                  .catch(() => {});
                                flashNotice(t(lang, "copied"));
                              }}
                            >
                              <IconCopy size={13} />
                              {t(lang, "copy")}
                            </button>
                          </div>
                        </div>
                        {wsEditing ? (
                          <textarea
                            className="textarea mono"
                            rows={18}
                            value={wsEditText}
                            onChange={(e) => setWsEditText(e.target.value)}
                          />
                        ) : (
                          <div className="pre-box" style={{ maxHeight: 470 }}>
                            {wsPreview.content}
                          </div>
                        )}
                      </>
                    ) : (
                      <div className="empty">{t(lang, "selectFileHint")}</div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* 5. COGNITION & SWARM */}
            {tab === "cognition" && (
              <>
                {snap.program && (
                  <div className="panel panel-elevated">
                    <h3>
                      <span className="row" style={{ gap: 6 }}>
                        <IconLayers size={14} className="text-secondary" />
                        <span>
                          {t(lang, "sharedCognitionTitle").split("（")[0]} · {snap.program.name}
                        </span>
                      </span>
                      {onOpenProgram && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onOpenProgram(snap.program!.id)}
                        >
                          {t(lang, "progTabCognition")}
                          <IconChevronRight size={13} />
                        </button>
                      )}
                    </h3>
                    <div className="row" style={{ gap: 6 }}>
                      <span className="badge mono">
                        {Object.keys(snap.program.targets).length} Scope
                      </span>
                      <span className="badge mono">
                        {Object.keys(snap.program.product_models).length} ProductModels
                      </span>
                      <span className="badge mono">
                        {Object.keys(snap.program.invariants).length} Invariants
                      </span>
                      <span className="badge b-green mono">
                        {Object.keys(snap.program.primitives).length} Shared Primitives
                      </span>
                      <span className="badge mono">
                        {Object.keys(snap.program.dead_ends).length} Shared DeadEnds
                      </span>
                      <span className="badge mono">
                        {snap.program.source_cases.length} Mounted Cases
                      </span>
                    </div>
                  </div>
                )}

                {snap.stale_references.length > 0 && (
                  <div className="approval-banner">
                    <div className="row" style={{ gap: 8 }}>
                      <IconAlertTriangle size={14} style={{ color: "var(--sem-amber)" }} />
                      <div>
                        <strong>
                          {t(lang, "staleDepsTitle")} ({snap.stale_references.length})
                        </strong>
                        : {t(lang, "staleDepsHint")}
                      </div>
                    </div>
                  </div>
                )}

                {/* Live Mission Goal Tree Manager */}
                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "goalsPanelTitle")} ({goals.length})
                    </span>
                    <span className="row" style={{ gap: 6 }}>
                      {goals.length === 0 ? (
                        <span className="badge b-cyan mono">
                          {lang === "zh" ? "AI 动态战役树" : "AI Dynamic Campaign"}
                        </span>
                      ) : (
                        <>
                          <span className="badge b-green mono">
                            {goals.filter((g) => g.status === "completed").length}/{goals.length}{" "}
                            {lang === "zh" ? "Completed" : "Completed"}
                          </span>
                          {goals.some((g) => g.status === "abandoned") && (
                            <span className="badge b-red mono">
                              {goals.filter((g) => g.status === "abandoned").length}{" "}
                              {lang === "zh" ? "Abandoned" : "Abandoned"}
                            </span>
                          )}
                        </>
                      )}
                    </span>
                  </h3>
                  <div className="target-add-row" style={{ marginBottom: 10 }}>
                    <input
                      className="input"
                      style={{ flex: "1 1 220px", minWidth: 160 }}
                      value={goalTitle}
                      onChange={(e) => setGoalTitle(e.target.value)}
                      onKeyDown={(e) => {
                        if (
                          e.key === "Enter" &&
                          !e.nativeEvent.isComposing &&
                          e.keyCode !== 229
                        ) {
                          e.preventDefault();
                          void handleAddGoal();
                        }
                      }}
                      placeholder={t(lang, "goalInputPlaceholder")}
                    />
                    <select
                      className="select"
                      style={{ flex: "0 0 155px" }}
                      value={goalParentId}
                      onChange={(e) => setGoalParentId(e.target.value)}
                    >
                      <option value="">{t(lang, "goalParentNone")}</option>
                      {goals.map((g) => (
                        <option key={g.id} value={g.id}>
                          -- {g.id}
                        </option>
                      ))}
                    </select>
                    <div className="row" style={{ gap: 4, flex: "0 0 auto" }}>
                      <span className="text-secondary" style={{ fontSize: 11.5 }}>
                        {t(lang, "priorityLabel")}
                      </span>
                      <input
                        className="input mono"
                        style={{ width: 68 }}
                        type="number"
                        min={0}
                        max={100}
                        value={goalPriority}
                        title={`${t(lang, "priorityLabel")} (0-100)`}
                        onChange={(e) => setGoalPriority(Number(e.target.value) || 50)}
                      />
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary td-nowrap"
                      onClick={() => void handleAddGoal()}
                    >
                      <IconPlus size={14} />
                      {t(lang, "addGoalBtn")}
                    </button>
                  </div>

                  {goalTreeRows.length === 0 ? (
                    <div
                      className="empty"
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                        gap: 8,
                        flexWrap: "wrap",
                      }}
                    >
                      <span className="badge b-cyan mono">
                        {lang === "zh" ? "AI 动态战役树 · 待首轮测绘" : "AI Dynamic Tree · Post-Recon"}
                      </span>
                      <span>{t(lang, "noGoalsYet")}</span>
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      {goalTreeRows.map(({ goal: g, depth }) => {
                        const statusCls =
                          g.status === "completed"
                            ? "b-green"
                            : g.status === "in_progress"
                              ? "b-amber"
                              : g.status === "abandoned"
                                ? "b-red"
                                : "b-muted";
                        const statusText =
                          g.status === "completed"
                            ? lang === "zh"
                              ? "Completed · 已完成"
                              : "Completed"
                            : g.status === "in_progress"
                              ? t(lang, "goalStatusInProgress")
                              : g.status === "abandoned"
                                ? lang === "zh"
                                  ? "Abandoned · 已放弃"
                                  : "Abandoned"
                                : t(lang, "goalStatusOpen");
                        const roleBadge = formatGoalRoleBadge(g.created_by_role);
                        return (
                          <div
                            key={g.id}
                            className="policy-item"
                            style={{
                              marginLeft: Math.min(depth, 5) * 18,
                              flexWrap: "wrap",
                              opacity: g.status === "abandoned" ? 0.76 : 1,
                            }}
                          >
                            <div style={{ flex: "1 1 220px", minWidth: 0 }}>
                              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                                {depth > 0 && <IconCornerDownRight size={12} className="muted" />}
                                <span className={`badge ${statusCls}`}>
                                  {g.status === "completed" && <IconCheck size={11} />}
                                  {statusText}
                                </span>
                                {roleBadge && (
                                  <span
                                    className={`badge ${roleBadge.cls} mono`}
                                    title={`created_by_role: ${g.created_by_role}`}
                                  >
                                    {roleBadge.label}
                                  </span>
                                )}
                                <span className="badge mono">P{g.priority}</span>
                                <span className="mono muted" style={{ fontSize: 11 }}>
                                  {g.id}
                                </span>
                                {g.target && <span className="badge mono">{g.target}</span>}
                              </div>
                              <div
                                style={{
                                  marginTop: 4,
                                  fontSize: 13,
                                  textDecoration:
                                    g.status === "abandoned" ? "line-through" : undefined,
                                }}
                              >
                                {g.title}
                              </div>
                            </div>
                            <div className="row" style={{ gap: 4, flexWrap: "nowrap" }}>
                              {g.status !== "in_progress" &&
                                g.status !== "completed" &&
                                g.status !== "abandoned" && (
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-icon"
                                    title={t(lang, "goalStatusInProgress")}
                                    onClick={() => void handleSetGoalStatus(g, "in_progress")}
                                  >
                                    <IconPlay size={12} />
                                  </button>
                                )}
                              {g.status !== "completed" ? (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ok btn-icon"
                                  title={t(lang, "goalStatusCompleted")}
                                  onClick={() => void handleSetGoalStatus(g, "completed")}
                                >
                                  <IconCheck size={13} />
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-icon"
                                  title={t(lang, "goalStatusOpen")}
                                  onClick={() => void handleSetGoalStatus(g, "open")}
                                >
                                  <IconRefresh size={12} />
                                </button>
                              )}
                              {g.status === "abandoned" ? (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-icon"
                                  title={t(lang, "goalStatusOpen")}
                                  onClick={() => void handleSetGoalStatus(g, "open")}
                                >
                                  <IconRefresh size={12} />
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger btn-icon"
                                  title={t(lang, "goalStatusAbandoned")}
                                  onClick={() => void handleSetGoalStatus(g, "abandoned")}
                                >
                                  <IconX size={13} />
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                <div className="panel">
                  <h3>
                    <span>{t(lang, "biSearchTitle")}</span>
                    <span className="badge mono">Gen-4 Search</span>
                  </h3>
                  <div className="grid-2">
                    <div>
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        {t(lang, "forwardPrims")} ({Object.keys(snap.state.primitives).length})
                      </div>
                      {Object.values(snap.state.primitives).length === 0 ? (
                        <div className="empty">{t(lang, "noPrimsYet")}</div>
                      ) : (
                        Object.values(snap.state.primitives).map((p) => (
                          <div key={p.id} className="cognition-card">
                            <span className="badge b-green">{p.kind}</span>{" "}
                            <strong className="mono">{p.id}</strong> — {p.summary}
                          </div>
                        ))
                      )}
                    </div>
                    <div>
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        {t(lang, "backwardGaps")} ({Object.keys(snap.state.gaps).length})
                      </div>
                      {Object.values(snap.state.gaps).length === 0 ? (
                        <div className="empty">{t(lang, "noGapsYet")}</div>
                      ) : (
                        Object.values(snap.state.gaps).map((g) => (
                          <div key={g.id} className="cognition-card">
                            <span
                              className={`badge ${
                                g.status === "bridged" || g.status === "closed"
                                  ? "b-green"
                                  : "b-amber"
                              }`}
                            >
                              {g.status}
                            </span>{" "}
                            <strong>{g.required_capability}</strong> — {g.description}
                            {g.bridged_by_primitive_ids?.length > 0 && (
                              <div className="muted mono" style={{ fontSize: 11, marginTop: 3 }}>
                                bridged by: {g.bridged_by_primitive_ids.join(", ")}
                              </div>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                </div>

                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "intentsTitle")} ({Object.keys(snap.state.intents).length})
                    </span>
                  </h3>
                  {Object.values(snap.state.intents).length === 0 ? (
                    <div className="empty">{t(lang, "noIntentsYet")}</div>
                  ) : (
                    <div className="table-wrap">
                      <table className="compact-table">
                        <thead>
                          <tr>
                            <th>ID</th>
                            <th>Kind / Tier</th>
                            <th>Title & Graph Signals</th>
                            <th>Priority</th>
                            <th>Status / Worker</th>
                          </tr>
                        </thead>
                        <tbody>
                          {Object.values(snap.state.intents)
                            .sort((a, b) => b.priority - a.priority)
                            .map((i) => {
                              const isT2 =
                                (i.escalation_tier ?? 0) >= 2 ||
                                i.kind === "deep_dive" ||
                                i.kind === "chain" ||
                                i.kind === "probe_synthesis" ||
                                (i.source_primitive_ids?.length ?? 0) > 0;
                              return (
                                <tr key={i.id}>
                                  <td className="mono">{i.id}</td>
                                  <td className="td-nowrap">
                                    <span className="badge mono">{i.kind}</span>{" "}
                                    <span className={`badge ${isT2 ? "b-amber" : "b-muted"}`}>
                                      {isT2 ? "T2" : "T1"}
                                    </span>
                                  </td>
                                  <td>
                                    <div>{i.title}</div>
                                    {i.outcome_summary && (
                                      <div
                                        className="row muted"
                                        style={{
                                          gap: 4,
                                          fontSize: 11,
                                          marginTop: 3,
                                          lineHeight: 1.35,
                                        }}
                                      >
                                        <IconCornerDownRight size={11} />
                                        <span>{i.outcome_summary}</span>
                                      </div>
                                    )}
                                    {((i.depends_on_intent_ids?.length ?? 0) > 0 ||
                                      (i.required_capabilities?.length ?? 0) > 0 ||
                                      (i.source_primitive_ids?.length ?? 0) > 0) && (
                                      <div className="row" style={{ gap: 4, marginTop: 4 }}>
                                        {i.depends_on_intent_ids?.map((dep) => (
                                          <span key={dep} className="badge mono">
                                            dep:{dep}
                                          </span>
                                        ))}
                                        {i.required_capabilities?.map((cap) => (
                                          <span key={cap} className="badge b-amber mono">
                                            needs:{cap}
                                          </span>
                                        ))}
                                        {i.source_primitive_ids?.map((pid) => (
                                          <span key={pid} className="badge b-green mono">
                                            prim:{pid}
                                          </span>
                                        ))}
                                      </div>
                                    )}
                                    {(i.parent_intent_id ||
                                      i.lineage_capsule_hash ||
                                      i.parked_by_guard ||
                                      i.outcome_summary?.startsWith("[STALLGUARD]")) && (
                                      <div className="row" style={{ gap: 4, marginTop: 4 }}>
                                        {i.parent_intent_id && (
                                          <span
                                            className="badge mono"
                                            title={t(lang, "lineageParentHint")}
                                          >
                                            <IconCornerDownRight size={11} />
                                            {i.parent_intent_id}
                                          </span>
                                        )}
                                        {i.lineage_capsule_hash && (
                                          <button
                                            type="button"
                                            className="badge mono"
                                            style={{ cursor: "pointer" }}
                                            title={t(lang, "lineageCapsuleHint")}
                                            onClick={() =>
                                              void openArtifact(i.lineage_capsule_hash as string)
                                            }
                                          >
                                            {t(lang, "lineageCapsule")}
                                          </button>
                                        )}
                                        {(i.parked_by_guard ||
                                          i.outcome_summary?.startsWith("[STALLGUARD]")) && (
                                          <span
                                            className="badge b-amber mono"
                                            title={t(lang, "stallGuardHint")}
                                          >
                                            StallGuard
                                          </span>
                                        )}
                                      </div>
                                    )}
                                  </td>
                                  <td className="mono">{i.priority}</td>
                                  <td className="td-nowrap">
                                    <span
                                      className={`badge ${
                                        i.status === "completed"
                                          ? "b-green"
                                          : i.status === "parked" || i.status === "exhausted"
                                            ? "b-amber"
                                            : "b-muted"
                                      }`}
                                    >
                                      {i.status === "exhausted" ? "exhausted · 待续" : i.status}
                                      {i.claimed_by ? ` · ${i.claimed_by}` : ""}
                                    </span>
                                  </td>
                                </tr>
                              );
                            })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="panel">
                  <h3>{t(lang, "modelsTitle")}</h3>
                  <div className="grid-2">
                    <div>
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        ProductModels ({Object.keys(snap.state.product_models).length}) & Invariants (
                        {Object.keys(snap.state.invariants).length})
                      </div>
                      {Object.values(snap.state.product_models).map((pm) => {
                        const cur = pm.versions[String(pm.current_version)];
                        return (
                          <div key={pm.id} className="cognition-card">
                            <div>
                              <strong className="mono">
                                {pm.id}@v{pm.current_version}
                              </strong>{" "}
                              <span className="badge">{pm.target}</span>
                            </div>
                            {cur?.entries.map((e) => (
                              <div key={e.id} style={{ fontSize: 12, marginTop: 4 }}>
                                <span className="badge">{e.kind}</span> {e.statement}{" "}
                                <span className="muted">({e.basis})</span>
                              </div>
                            ))}
                          </div>
                        );
                      })}
                      {Object.values(snap.state.invariants).map((inv) => {
                        const cur = inv.versions[String(inv.current_version)];
                        return (
                          <div key={inv.id} className="cognition-card">
                            <span className="badge b-amber">
                              INV {inv.id}@v{inv.current_version}
                            </span>{" "}
                            {cur?.statement}
                          </div>
                        );
                      })}
                    </div>
                    <div>
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        Hypotheses ({Object.keys(snap.state.hypotheses).length}) & Crystallized Tools (
                        {Object.keys(snap.state.crystallized_tools).length}) & DeadEnds (
                        {Object.keys(snap.state.dead_ends).length})
                      </div>
                      {Object.values(snap.state.hypotheses).map((h) => (
                        <div key={h.id} className="cognition-card">
                          <span className="badge">{h.status}</span> <strong>{h.title}</strong>
                          <div className="text-secondary" style={{ fontSize: 12, marginTop: 3 }}>
                            {h.mechanism}
                          </div>
                        </div>
                      ))}
                      {Object.values(snap.state.crystallized_tools).map((tool) => (
                        <div key={tool.id} className="cognition-card">
                          <span className="badge b-green">TOOL {tool.name}</span>{" "}
                          <span className="mono">tools/{tool.entrypoint}</span>
                          <div className="text-secondary" style={{ fontSize: 12 }}>
                            {tool.description}
                          </div>
                        </div>
                      ))}
                      {Object.values(snap.state.dead_ends).map((de) => (
                        <div key={de.fingerprint} className="cognition-card">
                          <span className="badge b-red">DEAD-END</span>{" "}
                          <span className="mono">{de.fingerprint}</span> — {de.reason}
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </>
            )}

            {/* 6. INTERACTIVE ATTACK GRAPH */}
            {tab === "graph" && (
              <div className="panel">
                <h3>
                  <span>{t(lang, "graphTitle")}</span>
                  <span className="badge mono">
                    {snap.graph.nodes.length} nodes · {snap.graph.edges.length} edges
                  </span>
                </h3>
                <AttackGraph graph={snap.graph} lang={lang} />
              </div>
            )}

            {/* 6b. ENDPOINT COVERAGE LEDGER, 2D RISK MATRIX & TRAFFIC INDEX */}
            {tab === "endpoints" && (
              <>
                <div className="panel">
                  <h3>
                    <span>{t(lang, "riskCoverageTitle")}</span>
                    <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                      <span className="badge mono">
                        {lang === "zh" ? "已记录" : "Recorded"}:{" "}
                        {riskCoverageData?.risk_coverage_count ?? snap.risk_coverage_count ?? 0}
                      </span>
                      <span
                        className={`badge ${(riskCoverageData?.summary.counts_by_outcome.reported ?? 0) > 0 ? "b-green" : "b-muted"}`}
                      >
                        {lang === "zh" ? "已上报" : "Reported"}:{" "}
                        {riskCoverageData?.summary.counts_by_outcome.reported ?? 0}
                      </span>
                      <span
                        className={`badge ${(riskCoverageData?.summary.counts_by_outcome.needs_follow_up ?? 0) > 0 ? "b-amber" : "b-muted"}`}
                      >
                        {lang === "zh" ? "待跟进" : "Follow-Up"}:{" "}
                        {riskCoverageData?.summary.counts_by_outcome.needs_follow_up ?? 0}
                      </span>
                      <span className="badge b-muted">
                        {lang === "zh" ? "已排除/无异常" : "Ruled Out / Clean"}:{" "}
                        {(riskCoverageData?.summary.counts_by_outcome.ruled_out ?? 0) +
                          (riskCoverageData?.summary.counts_by_outcome.no_issue_observed ?? 0)}
                      </span>
                      <span
                        className={`badge ${(riskCoverageData?.summary.high_value_unexamined.length ?? 0) > 0 ? "b-red" : "b-muted"}`}
                      >
                        {lang === "zh" ? "高价值未检端点" : "Unexamined High-Value"}:{" "}
                        {riskCoverageData?.summary.high_value_unexamined.length ?? 0}
                      </span>
                    </div>
                  </h3>
                  {(riskCoverageData?.summary.needs_follow_up.length ?? 0) > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4, marginBottom: 8 }}>
                      {riskCoverageData!.summary.needs_follow_up.slice(0, 6).map((f, idx) => (
                        <div key={`${f.surface_key}-${f.risk_area}-${idx}`} className="policy-item">
                          <div className="row" style={{ gap: 6, flex: 1, minWidth: 0 }}>
                            <span className="badge b-amber mono">{f.risk_area}</span>
                            <span className="mono" style={{ fontSize: 12 }}>
                              {f.surface_key}
                            </span>
                            <span className="text-secondary" style={{ fontSize: 12 }}>
                              — {f.reason}
                            </span>
                          </div>
                          {f.artifact_hashes?.[0] && (
                            <button
                              type="button"
                              className="btn btn-sm mono"
                              onClick={() => void openArtifact(f.artifact_hashes![0])}
                            >
                              {f.artifact_hashes[0].slice(0, 8)}
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {(riskCoverageData?.summary.high_value_unexamined.length ?? 0) > 0 && (
                    <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                      {riskCoverageData!.summary.high_value_unexamined.slice(0, 8).map((u) => (
                        <span key={u.surface_key} className="badge mono" title={u.surface_key}>
                          [{u.methods.join(",")}] {u.path_template} → {u.unexamined_risk_areas.join(",")}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "trafficIndexTitle")} ({tsData?.total_matches ?? 0})
                    </span>
                    <div className="row" style={{ gap: 6 }}>
                      <input
                        ref={harInputRef}
                        type="file"
                        accept=".har,.json,application/json"
                        style={{ display: "none" }}
                        onChange={(e) => {
                          const f = e.target.files?.[0];
                          if (f) void handleImportHarFile(f);
                        }}
                      />
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={harImporting}
                        onClick={() => harInputRef.current?.click()}
                      >
                        <IconPlus size={13} />
                        {harImporting
                          ? lang === "zh"
                            ? "导入中…"
                            : "Importing…"
                          : t(lang, "importHarBtn")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={tsLoading}
                        onClick={() => void loadTrafficIndexAndRisk()}
                      >
                        <IconRefresh size={13} />
                        {t(lang, "refresh")}
                      </button>
                    </div>
                  </h3>
                  <div className="panel-toolbar" style={{ flexWrap: "wrap", gap: 6 }}>
                    <div className="search-input-wrap" style={{ flex: "1 1 180px", minWidth: 160 }}>
                      <IconSearch size={13} />
                      <input
                        className="input input-compact"
                        placeholder={
                          lang === "zh"
                            ? "响应内容 / URL 关键字…"
                            : "Response body or URL keyword…"
                        }
                        value={tsKeyword}
                        onChange={(e) => {
                          setTsKeyword(e.target.value);
                          setTsOffset(0);
                        }}
                      />
                    </div>
                    <select
                      className="select select-compact mono"
                      style={{ width: 100 }}
                      value={tsMethod}
                      onChange={(e) => {
                        setTsMethod(e.target.value);
                        setTsOffset(0);
                      }}
                    >
                      <option value="">{lang === "zh" ? "全部方法" : "All Methods"}</option>
                      {["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"].map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </select>
                    <input
                      className="input input-compact mono"
                      style={{ width: 92 }}
                      placeholder={lang === "zh" ? "状态码" : "Status"}
                      value={tsStatus}
                      onChange={(e) => {
                        setTsStatus(e.target.value);
                        setTsOffset(0);
                      }}
                    />
                    <input
                      className="input input-compact mono"
                      style={{ width: 145 }}
                      placeholder={lang === "zh" ? "Header 名 (如 set-cookie)" : "Header name"}
                      value={tsHeader}
                      onChange={(e) => {
                        setTsHeader(e.target.value);
                        setTsOffset(0);
                      }}
                    />
                  </div>
                  {!tsData || tsData.hits.length === 0 ? (
                    <div className="empty">
                      {lang === "zh"
                        ? "暂无匹配的索引流量（支持实时代理/HTTP 抓包检索或点击右上角导入外部 HAR）。"
                        : "No indexed traffic matches the current filters (import a HAR or run HTTP probes)."}
                    </div>
                  ) : (
                    <>
                      <div className="table-wrap">
                        <table className="compact-table">
                          <thead>
                            <tr>
                              <th>{t(lang, "colStatus")}</th>
                              <th>{t(lang, "colRequest")}</th>
                              <th>{lang === "zh" ? "160B 摘要片段" : "160B Snippet"}</th>
                              <th>{t(lang, "colInspect")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {tsData.hits.map((hit) => {
                              const code = hit.status ?? 0;
                              const badgeCls =
                                code >= 200 && code < 300
                                  ? "b-green"
                                  : code >= 300 && code < 400
                                    ? "b-muted"
                                    : code >= 400 && code < 500
                                      ? "b-amber"
                                      : "b-red";
                              return (
                                <tr key={hit.exchange_id}>
                                  <td className="td-nowrap">
                                    <span className={`badge ${badgeCls} mono`}>
                                      {hit.status ?? "—"}
                                    </span>{" "}
                                    <span className="badge mono">
                                      {hit.on_wire ? hit.role : "HAR"}
                                    </span>
                                  </td>
                                  <td className="mono td-cmd">
                                    <strong>{hit.method}</strong> {hit.path}
                                  </td>
                                  <td
                                    className="mono text-secondary"
                                    style={{ fontSize: 11.5, maxWidth: 340, wordBreak: "break-all" }}
                                  >
                                    {hit.snippet || "—"}
                                  </td>
                                  <td className="td-nowrap">
                                    <button
                                      type="button"
                                      className="btn btn-sm mono"
                                      onClick={() => void openArtifact(hit.artifact_hash)}
                                    >
                                      {hit.artifact_hash.slice(0, 12)}
                                    </button>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                      {tsData.total_matches > 20 && (
                        <div className="row-between" style={{ marginTop: 8 }}>
                          <span className="mono muted" style={{ fontSize: 11.5 }}>
                            {tsOffset + 1}–{tsOffset + tsData.hits.length} / {tsData.total_matches}
                          </span>
                          <div className="row" style={{ gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={tsOffset === 0 || tsLoading}
                              onClick={() => setTsOffset((prev) => Math.max(0, prev - 20))}
                            >
                              Prev
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={tsOffset + 20 >= tsData.total_matches || tsLoading}
                              onClick={() => setTsOffset((prev) => prev + 20)}
                            >
                              Next
                            </button>
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>

                {hasRepoTarget && wbCoverage && (
                  <div className="panel">
                    <h3>
                      <span>
                        {lang === "zh"
                          ? wbCoverage.is_pure_whitebox
                            ? "白盒代码覆盖进度"
                            : "灰盒仓库白盒覆盖进度"
                          : wbCoverage.is_pure_whitebox
                            ? "White-Box Code Coverage"
                            : "Greybox Source Code Coverage"}
                      </span>
                      <span className="row" style={{ gap: 6 }}>
                        <span className="badge mono b-green">
                          Dynamic {wbCoverage.total_verified_dynamic}
                        </span>
                        <span className="badge mono">
                          Static {wbCoverage.total_verified_static}
                        </span>
                        {wbCoverage.total_verified_conditional > 0 && (
                          <span className="badge mono b-amber">
                            Conditional {wbCoverage.total_verified_conditional}
                          </span>
                        )}
                      </span>
                    </h3>
                    {(() => {
                      const epPct =
                        wbCoverage.entry_points_total > 0
                          ? Math.round(
                              (wbCoverage.entry_points_inspected / wbCoverage.entry_points_total) *
                                100
                            )
                          : 0;
                      const ctrlTotal = wbCoverage.controllers_total ?? 0;
                      const ctrlInspected = wbCoverage.controllers_inspected ?? 0;
                      const ctrlPct =
                        ctrlTotal > 0 ? Math.round((ctrlInspected / ctrlTotal) * 100) : 0;
                      const sinkPct =
                        wbCoverage.high_risk_sinks_total > 0
                          ? Math.round(
                              (wbCoverage.high_risk_sinks_inspected /
                                wbCoverage.high_risk_sinks_total) *
                                100
                            )
                          : 0;
                      return (
                        <div className="col" style={{ gap: 8 }}>
                          <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8, fontSize: 12 }}>
                            <span className="mono muted">
                              {lang === "zh" ? "入口文件" : "Entry points"}:{" "}
                              {wbCoverage.entry_points_inspected}/{wbCoverage.entry_points_total} ({epPct}%)
                            </span>
                            {ctrlTotal > 0 && (
                              <span className="mono muted">
                                {lang === "zh" ? "控制器" : "Controllers"}:{" "}
                                {ctrlInspected}/{ctrlTotal} ({ctrlPct}%)
                              </span>
                            )}
                            <span className="mono muted">
                              {lang === "zh" ? "高危 Sink" : "High-risk sinks"}:{" "}
                              {wbCoverage.high_risk_sinks_inspected}/{wbCoverage.high_risk_sinks_total} ({sinkPct}%)
                            </span>
                            <span className="mono muted">
                              {lang === "zh" ? "已审文件" : "Files"}:{" "}
                              {wbCoverage.inspected_files}/{wbCoverage.indexed_files}
                            </span>
                            <span className="mono muted">
                              {lang === "zh" ? "依赖" : "Deps"}:{" "}
                              {wbCoverage.dependencies_inspected}/{wbCoverage.dependencies_total}
                            </span>
                          </div>
                          <div className="endpoint-progress-track">
                            <div className="endpoint-progress-probed" style={{ width: `${epPct}%` }} />
                          </div>
                          {wbCoverage.repos.length > 0 && (
                            <div className="col" style={{ gap: 4, fontSize: 11.5 }}>
                              {wbCoverage.repos.map((r) => (
                                <div key={r.repo_id} className="row mono muted" style={{ gap: 10, flexWrap: "wrap" }}>
                                  <span>repo:{r.repo_id}</span>
                                  <span>
                                    entries {r.entry_points_inspected}/{r.entry_points_total}
                                  </span>
                                  {(r.controllers_total ?? 0) > 0 && (
                                    <span>
                                      controllers {r.controllers_inspected ?? 0}/{r.controllers_total ?? 0}
                                    </span>
                                  )}
                                  <span>
                                    sinks {r.high_risk_sinks_inspected}/{r.high_risk_sinks_total}
                                  </span>
                                  <span>
                                    files {r.inspected_files}/{r.indexed_files}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })()}
                  </div>
                )}

                <div className="panel">
                  <h3>
                    <span>{t(lang, "endpointsTitle")}</span>
                    <span className="badge mono">{snap.overview.endpoints_tracked ?? 0}</span>
                  </h3>
                  <EndpointLedger
                    caseId={caseId}
                    revision={snap.overview.revision}
                    lang={lang}
                    onOpenArtifact={(h) => void openArtifact(h)}
                  />
                </div>
              </>
            )}

            {/* 7. FINDINGS & POC */}
            {tab === "findings" && (
              <div className="panel">
                <h3>
                  <span>
                    {t(lang, "findingsTitle")}
                    {findings.length > 0
                      ? findingSev === "all"
                        ? ` (${findings.length})`
                        : ` (${filteredFindings.length} / ${findings.length})`
                      : ""}
                  </span>
                  <div className="row" style={{ gap: 6 }}>
                    {(activeFindings.length > 0 || Boolean(snap.curator_status?.running)) && (
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={curatingFindings || Boolean(snap.curator_status?.running)}
                        onClick={async () => {
                          try {
                            setCuratingFindings(true);
                            const res = (await api.curateFindings(caseId, {
                              provider_id: selectedProvider || undefined,
                              async_mode: true,
                            })) as Record<string, unknown>;
                            await refresh();
                            flashNotice(
                              res?.already_running
                                ? lang === "zh"
                                  ? "漏洞编审官 Curator 正在后台运行中，请查看下方实时编审进度条"
                                  : "Curator is already running — check the live progress banner below"
                                : lang === "zh"
                                  ? "已通过 VIP 优先通道启动 Curator：毫秒级同源预归并 + 分批精修运行中"
                                  : "Curator launched on VIP priority lane"
                            );
                          } catch (e) {
                            setError((e as Error).message);
                          } finally {
                            setCuratingFindings(false);
                          }
                        }}
                      >
                        <IconSparkles size={13} />
                        {curatingFindings || snap.curator_status?.running
                          ? lang === "zh"
                            ? snap.curator_status && snap.curator_status.batches_total > 0
                              ? `编审运行中 (${snap.curator_status.batches_done}/${snap.curator_status.batches_total})…`
                              : "编审运行中…"
                            : snap.curator_status && snap.curator_status.batches_total > 0
                              ? `Curating (${snap.curator_status.batches_done}/${snap.curator_status.batches_total})…`
                              : "Curating…"
                          : lang === "zh"
                            ? "AI 编审归纳与润色"
                            : "AI Curate & Deduplicate"}
                      </button>
                    )}
                    {activeFindings.some((f) => f.status === "candidate") && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={verifyingAll}
                        onClick={async () => {
                          const reqCaseId = caseId;
                          const cands = activeFindings.filter((f) => f.status === "candidate");
                          setVerifyingAll(true);
                          let okCount = 0;
                          let failCount = 0;
                          let lastErr = "";
                          try {
                            for (const f of cands) {
                              try {
                                await api.verifyFinding(reqCaseId, f.id);
                                okCount += 1;
                              } catch (err) {
                                failCount += 1;
                                lastErr = (err as Error).message;
                              }
                            }
                            if (activeCaseRef.current !== reqCaseId) return;
                            await refresh();
                            if (failCount > 0) {
                              setError(
                                lang === "zh"
                                  ? `验证完成：成功 ${okCount} 条，失败 ${failCount} 条（${lastErr}）`
                                  : `Verified ${okCount}/${cands.length}; ${failCount} failed (${lastErr})`
                              );
                            } else {
                              flashNotice(
                                lang === "zh"
                                  ? `已完成 ${okCount} 条候选漏洞重放验证`
                                  : `Verified ${okCount} candidate finding(s)`
                              );
                            }
                          } finally {
                            setVerifyingAll(false);
                          }
                        }}
                      >
                        <IconRefresh size={13} />
                        {verifyingAll
                          ? lang === "zh"
                            ? "批量验证中…"
                            : "Verifying…"
                          : lang === "zh"
                            ? "一键验证全部候选"
                            : "Verify All Candidates"}
                      </button>
                    )}
                    {rejectedFindings.length > 0 && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setShowRejectedFindings((v) => !v)}
                      >
                        {showRejectedFindings
                          ? lang === "zh"
                            ? `隐藏已归并/驳回 (${rejectedFindings.length})`
                            : `Hide Merged/Rejected (${rejectedFindings.length})`
                          : lang === "zh"
                            ? `显示已归并/驳回 (${rejectedFindings.length})`
                            : `Show Merged/Rejected (${rejectedFindings.length})`}
                      </button>
                    )}
                    <Switch
                      size="sm"
                      checked={exportIncludeSecrets}
                      onChange={setExportIncludeSecrets}
                      label={lang === "zh" ? "含原始凭证" : "Include Secrets"}
                      title={
                        lang === "zh"
                          ? "默认脱敏 Cookie/Bearer/密钥；开启后在导出报告中保留原始凭证"
                          : "Credentials are redacted by default; enable to include raw secrets in exported reports"
                      }
                    />
                    {(["md", "json", "sarif"] as const).map((fmt) => (
                      <button
                        key={fmt}
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void handleExportFormat(fmt)}
                      >
                        {fmt.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </h3>

                {snap.curator_status &&
                  (snap.curator_status.running ||
                    Boolean(snap.curator_status.last_error) ||
                    snap.curator_status.updated_at_ms > 0) && (
                    <div
                      className={`curator-banner ${
                        snap.curator_status.running
                          ? "is-running"
                          : snap.curator_status.last_error
                            ? "has-error"
                            : "is-done"
                      }`}
                    >
                      <div className="row-between">
                        <div className="row" style={{ gap: 8 }}>
                          {snap.curator_status.running ? (
                            <span className="pulse-dot live" />
                          ) : snap.curator_status.last_error ? (
                            <IconAlertTriangle size={14} style={{ color: "var(--sem-amber)" }} />
                          ) : (
                            <IconCheck size={14} style={{ color: "var(--sem-emerald)" }} />
                          )}
                          <strong style={{ fontSize: 13 }}>
                            {snap.curator_status.running
                              ? lang === "zh"
                                ? "漏洞编审官 Curator 实时进度"
                                : "Curator Live Progress"
                              : snap.curator_status.last_error
                                ? lang === "zh"
                                  ? "漏洞编审官执行提示"
                                  : "Curator Execution Notice"
                                : lang === "zh"
                                  ? "最近一次 AI 编审归纳已完成"
                                  : "Latest AI Curation Complete"}
                          </strong>
                          <span className="text-secondary" style={{ fontSize: 12.5 }}>
                            {snap.curator_status.phase}
                          </span>
                        </div>
                        <div className="row" style={{ gap: 6 }}>
                          {snap.curator_status.batches_total > 0 && (
                            <span className="badge mono">
                              {snap.curator_status.batches_done}/{snap.curator_status.batches_total}{" "}
                              {lang === "zh" ? "批" : "batches"}
                            </span>
                          )}
                          <span className="badge mono">
                            {lang === "zh"
                              ? `归并重复 ${snap.curator_status.merged_count}`
                              : `Merged ${snap.curator_status.merged_count}`}
                          </span>
                          <span className="badge b-green mono">
                            {lang === "zh"
                              ? `润色修补 ${snap.curator_status.updated_count}`
                              : `Polished ${snap.curator_status.updated_count}`}
                          </span>
                        </div>
                      </div>
                      {snap.curator_status.running && snap.curator_status.batches_total > 0 && (
                        <div className="curator-progress-track">
                          <div
                            className="curator-progress-fill"
                            style={{
                              width: `${Math.max(
                                8,
                                Math.min(
                                  100,
                                  Math.round(
                                    (snap.curator_status.batches_done /
                                      snap.curator_status.batches_total) *
                                      100
                                  )
                                )
                              )}%`,
                            }}
                          />
                        </div>
                      )}
                      {snap.curator_status.last_error && (
                        <div
                          className="mono"
                          style={{
                            marginTop: 6,
                            fontSize: 12,
                            color: "var(--sem-amber)",
                            wordBreak: "break-word",
                          }}
                        >
                          {snap.curator_status.last_error}
                        </div>
                      )}
                    </div>
                  )}

                {(() => {
                  const focusedFinding = selectedFindingId
                    ? snap.state.findings[selectedFindingId]
                    : undefined;
                  if (focusedFinding) {
                    const navPool =
                      focusedFinding.status === "rejected" && !showRejectedFindings
                        ? allCaseFindings
                        : filteredFindings.some((item) => item.id === focusedFinding.id)
                          ? filteredFindings
                          : findings;
                    const curIdx = navPool.findIndex((item) => item.id === focusedFinding.id);
                    const prevF = curIdx > 0 ? navPool[curIdx - 1] : null;
                    const nextF =
                      curIdx >= 0 && curIdx < navPool.length - 1 ? navPool[curIdx + 1] : null;
                    return (
                      <div>
                        <div className="row-between" style={{ marginBottom: 10 }}>
                          <div className="row" style={{ gap: 8 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => selectFinding(null)}
                            >
                              <IconArrowLeft size={13} />
                              {findingSev !== "all"
                                ? lang === "zh"
                                  ? `返回筛选列表 (${filteredFindings.length} / ${findings.length})`
                                  : `Filtered Findings (${filteredFindings.length} / ${findings.length})`
                                : lang === "zh"
                                  ? `查看本案全部漏洞 (${findings.length})`
                                  : `All Case Findings (${findings.length})`}
                            </button>
                            <span className="badge mono">{focusedFinding.id}</span>
                            <span className="mono muted" style={{ fontSize: 12 }}>
                              {focusedFinding.proposed_by} · r{focusedFinding.proposed_at_revision}
                            </span>
                          </div>
                          <div className="row" style={{ gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={!prevF}
                              onClick={() => prevF && selectFinding(prevF.id)}
                            >
                              <IconArrowLeft size={12} />
                              {lang === "zh" ? "上一条" : "Prev"}
                            </button>
                            {curIdx >= 0 && (
                              <span className="badge mono">
                                {curIdx + 1} / {navPool.length}
                              </span>
                            )}
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={!nextF}
                              onClick={() => nextF && selectFinding(nextF.id)}
                            >
                              {lang === "zh" ? "下一条" : "Next"}
                              <IconChevronRight size={12} />
                            </button>
                          </div>
                        </div>

                        <div className="panel panel-elevated">
                          <h3>
                            <span className="row" style={{ gap: 8 }}>
                              <span
                                className={`badge ${
                                  focusedFinding.status === "signed" ||
                                  focusedFinding.status === "verified"
                                    ? "b-green"
                                    : focusedFinding.status === "rejected"
                                      ? "b-red"
                                      : "b-amber"
                                }`}
                              >
                                {focusedFinding.status.toUpperCase()}
                              </span>
                              {(() => {
                                const a = resolveFindingAssurance(focusedFinding);
                                if (!a) return null;
                                return (
                                  <span className={`badge mono ${assuranceBadgeClass(a)}`}>
                                    {assuranceBadgeLabel(a)}
                                  </span>
                                );
                              })()}
                              <span className="sev-indicator">
                                <span
                                  className={`sev-dot ${severityDotClass(
                                    focusedFinding.severity_candidate
                                  )}`}
                                />
                                {focusedFinding.severity_candidate}
                              </span>
                              <span className="badge">{focusedFinding.class}</span>
                              {focusedFinding.cwe && (
                                <span className="badge mono">{focusedFinding.cwe}</span>
                              )}
                              <span>{focusedFinding.title}</span>
                              {focusedFinding.signoff?.merged_into && (
                                <span className="badge mono">
                                  {lang === "zh"
                                    ? `已并入: ${focusedFinding.signoff.merged_into}`
                                    : `Merged: ${focusedFinding.signoff.merged_into}`}
                                </span>
                              )}
                            </span>
                            <div className="row" style={{ gap: 6 }}>
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={Boolean(verifyingIds[focusedFinding.id]) || verifyingAll}
                                onClick={async () => {
                                  const fid = focusedFinding.id;
                                  setVerifyingIds((prev) => ({ ...prev, [fid]: true }));
                                  try {
                                    await api.verifyFinding(caseId, fid);
                                    await refresh();
                                  } catch (e) {
                                    setError((e as Error).message);
                                  } finally {
                                    setVerifyingIds((prev) => ({ ...prev, [fid]: false }));
                                  }
                                }}
                              >
                                <IconRefresh size={12} />
                                {verifyingIds[focusedFinding.id]
                                  ? t(lang, "running")
                                  : t(lang, "independentVerify")}
                              </button>
                              {(focusedFinding.status === "verified" ||
                                focusedFinding.status === "signed") && (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() => void handlePublishFindingToPalace(focusedFinding)}
                                >
                                  <IconSparkles size={12} />
                                  {t(lang, "publishToPalace")}
                                </button>
                              )}
                              {focusedFinding.status === "verified" && (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ok"
                                  onClick={async () => {
                                    try {
                                      const res = await api.signFinding(
                                        caseId,
                                        focusedFinding.id,
                                        snap.overview.revision,
                                        true,
                                        "Confirmed by operator review"
                                      );
                                      if (res.mind_palace_warning) {
                                        setError(
                                          `Signed, but Mind Palace publish failed: ${res.mind_palace_warning}`
                                        );
                                      }
                                      await refresh();
                                    } catch (e) {
                                      setError((e as Error).message);
                                    }
                                  }}
                                >
                                  <IconCheck size={12} />
                                  {t(lang, "signFinding")}
                                </button>
                              )}
                              {focusedFinding.status !== "rejected" && (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger"
                                  onClick={async () => {
                                    try {
                                      await api.signFinding(
                                        caseId,
                                        focusedFinding.id,
                                        snap.overview.revision,
                                        false,
                                        "Rejected by operator review"
                                      );
                                      await refresh();
                                    } catch (e) {
                                      setError((e as Error).message);
                                    }
                                  }}
                                >
                                  <IconX size={12} />
                                  {t(lang, "rejectFinding")}
                                </button>
                              )}
                            </div>
                          </h3>

                          <div className="row" style={{ margin: "10px 0" }}>
                            <strong>{t(lang, "labelTarget")}:</strong>
                            <span className="mono">{focusedFinding.target}</span>
                            {focusedFinding.root_cause_key && (
                              <span className="badge mono">{focusedFinding.root_cause_key}</span>
                            )}
                            {focusedFinding.appends_to && (
                              <>
                                <span className="badge b-amber">
                                  {lang === "zh"
                                    ? `待并入已签发主项: ${focusedFinding.appends_to}`
                                    : `Pending append: ${focusedFinding.appends_to}`}
                                </span>
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ok"
                                  onClick={async () => {
                                    try {
                                      await api.confirmFindingAppend(caseId, focusedFinding.id);
                                      await refresh();
                                    } catch (e) {
                                      setError((e as Error).message);
                                    }
                                  }}
                                >
                                  {lang === "zh" ? "确认并入" : "Confirm Append"}
                                </button>
                              </>
                            )}
                          </div>

                          {focusedFinding.instances && focusedFinding.instances.length > 0 && (
                            <div style={{ margin: "12px 0" }}>
                              <strong style={{ display: "block", marginBottom: 6 }}>
                                {lang === "zh"
                                  ? `受影响子实例簇 (${focusedFinding.instances.length})`
                                  : `Affected Instances (${focusedFinding.instances.length})`}
                              </strong>
                              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                                {focusedFinding.instances.map((inst) => (
                                  <div key={inst.id} className="instance-row">
                                    <div>
                                      <span
                                        className={`badge ${
                                          inst.status === "verified"
                                            ? "b-green"
                                            : inst.status === "falsified"
                                              ? "b-red"
                                              : "b-amber"
                                        }`}
                                      >
                                        {inst.status.toUpperCase()}
                                      </span>{" "}
                                      <span className="mono">{inst.location}</span>
                                      <span className="text-secondary" style={{ marginLeft: 8 }}>
                                        {inst.symptom}
                                      </span>
                                    </div>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      onClick={async () => {
                                        try {
                                          const res = await api.detachFindingInstance(
                                            caseId,
                                            focusedFinding.id,
                                            inst.id,
                                            snap.overview.revision
                                          );
                                          await refresh();
                                          selectFinding(res.new_finding_id);
                                        } catch (e) {
                                          setError((e as Error).message);
                                        }
                                      }}
                                    >
                                      {lang === "zh" ? "拆回独立项" : "Detach"}
                                    </button>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          <div style={{ margin: "12px 0" }}>
                            <strong style={{ display: "block", marginBottom: 4 }}>
                              {lang === "zh"
                                ? "漏洞详情与复现分析"
                                : "Vulnerability Details & Summary"}
                            </strong>
                            <div className="finding-detail-box">{focusedFinding.summary}</div>
                          </div>

                          <div style={{ margin: "12px 0" }}>
                            <strong style={{ display: "block", marginBottom: 4 }}>
                              {t(lang, "labelImpact")}
                            </strong>
                            <div style={{ whiteSpace: "pre-wrap", lineHeight: 1.6 }}>
                              {focusedFinding.impact}
                            </div>
                          </div>

                          {focusedFinding.remediation && (
                            <div style={{ margin: "12px 0" }}>
                              <strong style={{ display: "block", marginBottom: 4 }}>
                                {lang === "zh" ? "修复建议" : "Remediation"}
                              </strong>
                              <div
                                className="text-secondary"
                                style={{ whiteSpace: "pre-wrap", lineHeight: 1.6 }}
                              >
                                {focusedFinding.remediation}
                              </div>
                            </div>
                          )}

                          {focusedFinding.artifact_hashes.length > 0 && (
                            <div style={{ marginTop: 12 }}>
                              <strong style={{ display: "block", marginBottom: 6 }}>
                                {lang === "zh" ? "关联原始证据报文" : "Evidence Artifacts"} (
                                {focusedFinding.artifact_hashes.length})
                              </strong>
                              <div className="row" style={{ gap: 6 }}>
                                {focusedFinding.artifact_hashes.map((h) => (
                                  <button
                                    key={h}
                                    type="button"
                                    className="btn btn-sm mono"
                                    onClick={() => void openArtifact(h)}
                                  >
                                    <IconFileText size={13} />
                                    Artifact {h.slice(0, 10)}
                                  </button>
                                ))}
                              </div>
                            </div>
                          )}

                          {focusedFinding.verification?.kind === "static_code_proof" && (() => {
                            const spec = focusedFinding.verification as Record<string, unknown>;
                            const primaryRepo = String(spec.repo_target_id || "");
                            const primaryFile = String(spec.file_path || "");
                            const primaryStart = Number(spec.start_line || 1);
                            const primaryEnd = Number(spec.end_line || primaryStart);
                            const spans = Array.isArray(spec.trace_spans)
                              ? (spec.trace_spans as CodeProofSpan[])
                              : [];
                            const preconds = Array.isArray(spec.preconditions)
                              ? (spec.preconditions as string[])
                              : [];
                            return (
                              <div style={{ marginTop: 12 }}>
                                <strong style={{ display: "block", marginBottom: 6 }}>
                                  {lang === "zh"
                                    ? "跨文件代码证据链 (StaticCodeProof)"
                                    : "Code Trace (StaticCodeProof)"}
                                </strong>
                                <div className="col" style={{ gap: 4, fontSize: 12 }}>
                                  {primaryRepo && primaryFile && (
                                    <button
                                      type="button"
                                      className="btn btn-sm mono"
                                      style={{ justifyContent: "flex-start" }}
                                      onClick={() =>
                                        void openCodeSpanInWorkspace(primaryRepo, primaryFile)
                                      }
                                    >
                                      <span className="badge">primary</span>
                                      <span>
                                        repo:{primaryRepo}/{primaryFile}:{primaryStart}-{primaryEnd}
                                      </span>
                                    </button>
                                  )}
                                  {spans.map((sp, idx) => {
                                    const rid = sp.repo_target_id || primaryRepo;
                                    return (
                                      <button
                                        key={`${sp.file_path}:${sp.start_line}:${idx}`}
                                        type="button"
                                        className="btn btn-sm mono"
                                        style={{ justifyContent: "flex-start" }}
                                        onClick={() =>
                                          void openCodeSpanInWorkspace(rid, sp.file_path)
                                        }
                                      >
                                        <span className="badge">{sp.role}</span>
                                        <span>
                                          repo:{rid}/{sp.file_path}:{sp.start_line}-{sp.end_line}
                                        </span>
                                        {sp.note && (
                                          <span className="muted" style={{ marginLeft: 6 }}>
                                            — {sp.note}
                                          </span>
                                        )}
                                      </button>
                                    );
                                  })}
                                </div>
                                {preconds.length > 0 && (
                                  <div className="row" style={{ gap: 6, marginTop: 6, flexWrap: "wrap" }}>
                                    <span className="muted" style={{ fontSize: 12 }}>
                                      {lang === "zh" ? "前置条件:" : "Preconditions:"}
                                    </span>
                                    {preconds.map((p, i) => (
                                      <span key={`${p}-${i}`} className="badge mono b-amber">
                                        {p}
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </div>
                            );
                          })()}

                          <div style={{ marginTop: 12 }}>
                            <strong style={{ display: "block", marginBottom: 6 }}>
                              {lang === "zh"
                                ? "自动化复现验证规约 (VerificationSpec)"
                                : "Verification Specification"}
                            </strong>
                            <div className="pre-box" style={{ maxHeight: 320 }}>
                              {JSON.stringify(focusedFinding.verification, null, 2)}
                            </div>
                          </div>

                          {focusedFinding.verifications.length > 0 && (
                            <div style={{ marginTop: 12, fontSize: 12.5 }}>
                              <strong>{t(lang, "verReceipts")}</strong>
                              {focusedFinding.verifications.map((v) => (
                                <div key={v.id} style={{ marginTop: 6 }}>
                                  <span
                                    className={`badge ${
                                      v.outcome === "verified"
                                        ? "b-green"
                                        : v.outcome === "falsified"
                                          ? "b-red"
                                          : "b-amber"
                                    }`}
                                  >
                                    {v.outcome}
                                  </span>
                                  {v.assurance_level && (
                                    <>
                                      {" "}
                                      <span
                                        className={`badge mono ${assuranceBadgeClass(v.assurance_level)}`}
                                      >
                                        {assuranceBadgeLabel(v.assurance_level)}
                                      </span>
                                    </>
                                  )}{" "}
                                  <span className="mono">{v.verifier_id}</span>: {v.summary}
                                  {v.repair_hint && (
                                    <div
                                      className="row"
                                      style={{
                                        gap: 4,
                                        color: "var(--sem-amber)",
                                        marginTop: 3,
                                        marginLeft: 8,
                                      }}
                                    >
                                      <IconCornerDownRight size={12} />
                                      <span>repair_hint: {v.repair_hint}</span>
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  }

                  const sevCounts: Record<string, number> = {
                    critical: 0,
                    high: 0,
                    medium: 0,
                    low: 0,
                    info: 0,
                  };
                  for (const item of findings) {
                    const k = (item.severity_candidate || "info").toLowerCase();
                    if (k in sevCounts) sevCounts[k] += 1;
                  }
                  const sevFilterBar = findings.length > 0 && (
                    <div className="panel-toolbar" role="group" aria-label={t(lang, "colSeverity")}>
                      <span className="muted" style={{ fontSize: 12, marginRight: 2 }}>
                        {t(lang, "colSeverity")}:
                      </span>
                      {(["all", "critical", "high", "medium", "low", "info"] as const).map((sev) => {
                        const cnt = sev === "all" ? findings.length : sevCounts[sev] ?? 0;
                        return (
                          <button
                            key={sev}
                            type="button"
                            className={`filter-chip ${findingSev === sev ? "active" : ""}`}
                            onClick={() => setFindingSev(sev)}
                          >
                            {sev !== "all" && (
                              <span className={`sev-dot ${severityDotClass(sev)}`} />
                            )}
                            {sev === "all" ? t(lang, "all") : sev}
                            <span className="mono muted" style={{ fontSize: 11, marginLeft: 4 }}>
                              {cnt}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  );

                  if (findings.length === 0) {
                    return <div className="empty">{t(lang, "noFindingsYet")}</div>;
                  }
                  return (
                    <>
                      {sevFilterBar}
                      {filteredFindings.length === 0 ? (
                        <div className="empty">
                          <div style={{ marginBottom: 8 }}>
                            {lang === "zh"
                              ? `当前「${findingSev}」等级下暂无漏洞`
                              : `No ${findingSev} findings in this view`}
                          </div>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setFindingSev("all")}
                          >
                            {lang === "zh" ? "显示全部等级" : "Show All Severities"}
                          </button>
                        </div>
                      ) : (
                        filteredFindings.map((f) => (
                      <div key={f.id} id={`finding-${f.id}`} className="panel panel-elevated">
                        <h3>
                          <span
                            className="row"
                            style={{ gap: 8, cursor: "pointer" }}
                            onClick={() => selectFinding(f.id)}
                            title={
                              lang === "zh" ? "点击查看完整漏洞详情" : "Click to open finding detail"
                            }
                          >
                            <span
                              className={`badge ${
                                f.status === "signed" || f.status === "verified"
                                  ? "b-green"
                                  : f.status === "rejected"
                                    ? "b-red"
                                    : "b-amber"
                              }`}
                            >
                              {f.status.toUpperCase()}
                            </span>
                            {(() => {
                              const a = resolveFindingAssurance(f);
                              if (!a) return null;
                              return (
                                <span className={`badge mono ${assuranceBadgeClass(a)}`}>
                                  {assuranceBadgeLabel(a)}
                                </span>
                              );
                            })()}
                            <span className="sev-indicator">
                              <span
                                className={`sev-dot ${severityDotClass(f.severity_candidate)}`}
                              />
                              {f.severity_candidate}
                            </span>
                            <span className="badge">{f.class}</span>
                            <span>{f.title}</span>
                            {f.signoff?.merged_into && (
                              <span className="badge mono">
                                {lang === "zh"
                                  ? `已并入: ${f.signoff.merged_into}`
                                  : `Merged: ${f.signoff.merged_into}`}
                              </span>
                            )}
                          </span>
                          <div className="row" style={{ gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => selectFinding(f.id)}
                            >
                              {lang === "zh" ? "查看详情" : "Details"}
                              <IconChevronRight size={12} />
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={Boolean(verifyingIds[f.id]) || verifyingAll}
                              onClick={async () => {
                                const fid = f.id;
                                setVerifyingIds((prev) => ({ ...prev, [fid]: true }));
                                try {
                                  await api.verifyFinding(caseId, fid);
                                  await refresh();
                                } catch (e) {
                                  setError((e as Error).message);
                                } finally {
                                  setVerifyingIds((prev) => ({ ...prev, [fid]: false }));
                                }
                              }}
                            >
                              <IconRefresh size={12} />
                              {verifyingIds[f.id] ? t(lang, "running") : t(lang, "independentVerify")}
                            </button>
                            {(f.status === "verified" || f.status === "signed") && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => void handlePublishFindingToPalace(f)}
                              >
                                <IconSparkles size={12} />
                                {t(lang, "publishToPalace")}
                              </button>
                            )}
                            {f.status === "verified" && (
                              <button
                                type="button"
                                className="btn btn-sm btn-ok"
                                onClick={async () => {
                                  try {
                                    const res = await api.signFinding(
                                      caseId,
                                      f.id,
                                      snap.overview.revision,
                                      true,
                                      "Confirmed by operator review"
                                    );
                                    if (res.mind_palace_warning) {
                                      setError(
                                        `Signed, but Mind Palace publish failed: ${res.mind_palace_warning}`
                                      );
                                    }
                                    await refresh();
                                  } catch (e) {
                                    setError((e as Error).message);
                                  }
                                }}
                              >
                                <IconCheck size={12} />
                                {t(lang, "signFinding")}
                              </button>
                            )}
                            {f.status !== "rejected" && (
                              <button
                                type="button"
                                className="btn btn-sm btn-danger"
                                onClick={async () => {
                                  try {
                                    await api.signFinding(
                                      caseId,
                                      f.id,
                                      snap.overview.revision,
                                      false,
                                      "Rejected by operator review"
                                    );
                                    await refresh();
                                  } catch (e) {
                                    setError((e as Error).message);
                                  }
                                }}
                              >
                                <IconX size={12} />
                                {t(lang, "rejectFinding")}
                              </button>
                            )}
                          </div>
                        </h3>
                        <p style={{ margin: "6px 0" }}>
                          <strong>{t(lang, "labelTarget")}:</strong>{" "}
                          <span className="mono">{f.target}</span> {f.cwe ? `· ${f.cwe}` : ""}
                        </p>
                        <p className="text-secondary" style={{ margin: "6px 0" }}>
                          {f.summary}
                        </p>
                        <p style={{ margin: "6px 0" }}>
                          <strong>{t(lang, "labelImpact")}:</strong> {f.impact}
                        </p>
                        {f.remediation && (
                          <p className="text-secondary" style={{ margin: "6px 0" }}>
                            <strong>{lang === "zh" ? "修复建议" : "Remediation"}:</strong>{" "}
                            {f.remediation}
                          </p>
                        )}
                        {f.artifact_hashes.length > 0 && (
                          <div className="row" style={{ marginTop: 6, gap: 6 }}>
                            {f.artifact_hashes.map((h) => (
                              <button
                                key={h}
                                type="button"
                                className="btn btn-sm mono"
                                onClick={() => void openArtifact(h)}
                              >
                                <IconFileText size={12} />
                                Artifact {h.slice(0, 8)}
                              </button>
                            ))}
                          </div>
                        )}
                        <div className="pre-box" style={{ maxHeight: 150, marginTop: 8 }}>
                          {JSON.stringify(f.verification, null, 2)}
                        </div>
                        {f.verifications.length > 0 && (
                          <div style={{ marginTop: 8, fontSize: 12 }}>
                            <strong>{t(lang, "verReceipts")}</strong>
                            {f.verifications.map((v) => (
                              <div key={v.id} style={{ marginTop: 4 }}>
                                <span
                                  className={`badge ${
                                    v.outcome === "verified"
                                      ? "b-green"
                                      : v.outcome === "falsified"
                                        ? "b-red"
                                        : "b-amber"
                                  }`}
                                >
                                  {v.outcome}
                                </span>
                                {v.assurance_level && (
                                  <>
                                    {" "}
                                    <span
                                      className={`badge mono ${assuranceBadgeClass(v.assurance_level)}`}
                                    >
                                      {assuranceBadgeLabel(v.assurance_level)}
                                    </span>
                                  </>
                                )}{" "}
                                <span className="mono">{v.verifier_id}</span>: {v.summary}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                        ))
                      )}
                    </>
                  );
                })()}
              </div>
            )}

            {/* 7.5. OPERATOR ACTION INBOX (`v4.6.7`) */}
            {tab === "operator_actions" && (
              <OperatorActionInbox
                caseId={caseId}
                lang={lang}
                stateOperatorActions={snap.state.operator_actions}
                programId={snap.state.program_id}
                isolateCaseScope={snap.state.policy.isolate_case_scope}
                hasRepoTarget={hasRepoTarget}
                onRefreshCase={() => refresh()}
                onOpenArtifact={(h) => void openArtifact(h)}
                onJumpToBrowser={() => selectTab("browser")}
              />
            )}

            {/* 8. APPROVALS, DYNAMIC TARGETS & POLICY EDITOR */}
            {tab === "approvals" && (
              <>
                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "approvalsTitle")} ({pendingApprovals.length})
                    </span>
                    {pendingApprovals.length > 0 && !ignoreRiskEnabled && (
                      <button
                        type="button"
                        className="btn btn-sm btn-amber"
                        title={t(lang, "ignoreRiskHint")}
                        onClick={() => void handleToggleIgnoreRiskQuick(true)}
                      >
                        <IconCheck size={13} />
                        {lang === "zh"
                          ? "开启忽略风险并全部放行"
                          : "Enable Ignore Risk & Approve All"}
                      </button>
                    )}
                  </h3>
                  {pendingApprovals.length === 0 ? (
                    <div className="empty">{t(lang, "noPendingApprovals")}</div>
                  ) : (
                    pendingApprovals.map((req) => {
                      const pat = deriveSafeApprovalPattern(req.summary);
                      return (
                        <div key={req.id} className="approval-banner">
                          <div>
                            <div>
                              <span className="badge b-amber">{req.action_class}</span>{" "}
                              <span className="mono">{req.actor_id}</span>
                            </div>
                            <div className="mono" style={{ marginTop: 4 }}>
                              {req.summary}
                            </div>
                          </div>
                          <div className="row" style={{ gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-sm btn-ok"
                              disabled={Boolean(approvingIds[req.id])}
                              onClick={() => void handleApprove(req.id, "once", req.summary)}
                            >
                              {t(lang, "approveOnce")}
                            </button>
                            {pat && (
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                disabled={Boolean(approvingIds[req.id])}
                                title={pat}
                                onClick={() => void handleApprove(req.id, "pattern", req.summary)}
                              >
                                {`${t(lang, "approvePattern")} (${pat})`}
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              disabled={Boolean(approvingIds[req.id])}
                              onClick={() => void handleApprove(req.id, "deny", req.summary)}
                            >
                              {t(lang, "denyAction")}
                            </button>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>

                {/* OSINT Discovered Assets & Scope Promotion */}
                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "discoveredAssetsTitle")} ({discoveredAssets.length})
                    </span>
                    {pendingAssets.length > 0 && (
                      <span className="badge b-amber">
                        {pendingAssets.length} {t(lang, "assetStatusPending")}
                      </span>
                    )}
                  </h3>
                  {discoveredAssets.length === 0 ? (
                    <div className="empty">{t(lang, "noDiscoveredAssets")}</div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      {discoveredAssets.map((a) => {
                        const confCls =
                          a.confidence === "high"
                            ? "b-green"
                            : a.confidence === "medium"
                              ? "b-amber"
                              : "b-muted";
                        const stCls =
                          a.status === "promoted"
                            ? "b-green"
                            : a.status === "rejected"
                              ? "b-red"
                              : "b-amber";
                        const stLabel =
                          a.status === "promoted"
                            ? t(lang, "assetStatusPromoted")
                            : a.status === "rejected"
                              ? t(lang, "assetStatusRejected")
                              : t(lang, "assetStatusPending");
                        return (
                          <div
                            key={a.id}
                            className="policy-item"
                            style={{ alignItems: "flex-start", flexWrap: "wrap" }}
                          >
                            <div style={{ flex: "1 1 260px", minWidth: 0 }}>
                              <div className="row" style={{ gap: 6 }}>
                                <span className={`badge ${stCls}`}>{stLabel}</span>
                                <span className={`badge ${confCls}`}>{a.confidence}</span>
                                <span className="badge mono">{a.source}</span>
                                <strong className="mono">{formatTargetLabel(a.target)}</strong>
                              </div>
                              <div className="text-secondary" style={{ fontSize: 12, marginTop: 4 }}>
                                {a.attribution_evidence}
                              </div>
                              <div className="mono muted" style={{ fontSize: 11, marginTop: 3 }}>
                                seed={a.source_target_key} · by {a.discovered_by} (r
                                {a.discovered_at_revision})
                                {a.decision_reason ? ` · ${a.decision_reason}` : ""}
                              </div>
                            </div>
                            <div
                              className="row"
                              style={{ gap: 6, flexWrap: "nowrap", flexShrink: 0, marginLeft: "auto" }}
                            >
                              {a.status !== "promoted" && (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ok"
                                  onClick={() => void handleDecideAsset(a.id, true)}
                                >
                                  <IconCheck size={13} />
                                  {t(lang, "assetPromote")}
                                </button>
                              )}
                              {a.status !== "rejected" && (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger"
                                  onClick={() => void handleDecideAsset(a.id, false)}
                                >
                                  <IconX size={13} />
                                  {t(lang, "assetReject")}
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Dynamic Target Scope Manager */}
                <div className="panel">
                  <h3>
                    <span>
                      {t(lang, "targetsManagerTitle")} ({Object.keys(snap.state.targets).length})
                    </span>
                  </h3>
                  <div className="row" style={{ marginBottom: 12, gap: 6 }}>
                    {Object.entries(snap.state.targets).map(([key, spec]) => (
                      <span key={key} className="target-pill mono">
                        <span className="badge">{spec.kind}</span>
                        <span>{formatTargetLabel(spec)}</span>
                        {Object.keys(snap.state.targets).length > 1 && (
                          <button
                            type="button"
                            className="btn-ghost-xs"
                            title={t(lang, "remove")}
                            aria-label={t(lang, "remove")}
                            onClick={() => void handleRemoveTarget(key)}
                          >
                            <IconX size={12} />
                          </button>
                        )}
                      </span>
                    ))}
                  </div>
                  <div className="target-add-row">
                    <select
                      className="select"
                      style={{ flex: "0 0 215px" }}
                      value={addTargetKind}
                      onChange={(e) => setAddTargetKind(e.target.value as TargetSpec["kind"])}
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
                    {(addTargetKind === "repo_path" ||
                      addTargetKind === "binary_file" ||
                      addTargetKind === "container_lab") && (
                      <input
                        className="input mono"
                        style={{ flex: "0 0 130px" }}
                        value={addTargetId}
                        onChange={(e) => setAddTargetId(e.target.value)}
                        placeholder={`target-${Object.keys(snap.state.targets).length + 1}`}
                      />
                    )}
                    <input
                      className="input mono"
                      style={{ flex: "1 1 200px", minWidth: 160 }}
                      value={addTargetVal}
                      onChange={(e) => setAddTargetVal(e.target.value)}
                      onPaste={(e) =>
                        normalizeTargetInputPaste(e, addTargetVal, setAddTargetVal)
                      }
                      placeholder={
                        addTargetKind === "organization"
                          ? lang === "zh"
                            ? "公司 / 品牌 / 资产名"
                            : "Company / Asset Name"
                          : addTargetKind === "domain_wildcard"
                            ? "*.example.com"
                            : addTargetKind === "web_origin"
                              ? "https://api.target.local"
                              : addTargetKind === "cidr"
                                ? "192.168.1.10, 192.168.1.10-192.168.1.20, 10.0.0.0/24"
                                : addTargetKind === "host_port"
                                  ? "10.0.0.5:8080"
                                  : "/path/to/target"
                      }
                    />
                    <button
                      type="button"
                      className="btn btn-primary td-nowrap"
                      onClick={() => void handleAddTarget()}
                    >
                      <IconPlus size={14} />
                      {t(lang, "add")}
                    </button>
                  </div>
                  {addTargetKind === "organization" && (
                    <div className="grid-auto" style={{ marginTop: 8 }}>
                      <input
                        className="input input-compact"
                        value={addOrgAliases}
                        onChange={(e) => setAddOrgAliases(e.target.value)}
                        placeholder={t(lang, "orgAliasesLabel")}
                      />
                      <input
                        className="input input-compact mono"
                        value={addOrgIcp}
                        onChange={(e) => setAddOrgIcp(e.target.value)}
                        placeholder={t(lang, "orgIcpLabel")}
                      />
                    </div>
                  )}
                  {addTargetKind === "domain_wildcard" && (
                    <div style={{ marginTop: 8 }}>
                      <input
                        className="input input-compact mono"
                        value={addWildcardExcl}
                        onChange={(e) => setAddWildcardExcl(e.target.value)}
                        placeholder={t(lang, "wildcardExcludeLabel")}
                      />
                    </div>
                  )}
                  {addTargetKind === "repo_path" && (() => {
                    const webOrigins = Object.values(snap.state.targets)
                      .filter(
                        (spec): spec is Extract<TargetSpec, { kind: "web_origin" }> =>
                          spec.kind === "web_origin" && Boolean(spec.origin)
                      )
                      .map((spec) => spec.origin);
                    return (
                      <div
                        className={`zip-dropzone${repoZipDragOver ? " is-dragover" : ""}${repoZipUploading ? " is-disabled" : ""}`}
                        onDragOver={(e) => {
                          e.preventDefault();
                          if (!repoZipUploading) setRepoZipDragOver(true);
                        }}
                        onDragLeave={() => setRepoZipDragOver(false)}
                        onDrop={(e) => {
                          e.preventDefault();
                          setRepoZipDragOver(false);
                          const f = e.dataTransfer.files?.[0];
                          if (!repoZipUploading && f) void handleUploadRepoZip(f);
                        }}
                      >
                        <input
                          ref={repoZipInputRef}
                          type="file"
                          accept=".zip,application/zip"
                          style={{ display: "none" }}
                          disabled={repoZipUploading}
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            if (f) void handleUploadRepoZip(f);
                          }}
                        />
                        <div className="zip-dropzone-row">
                          <span style={{ fontSize: 12 }}>
                            {lang === "zh"
                              ? "或直接上传源码 .zip 压缩包（拖拽或点击选择，≤ 5 GiB，自动解压并注册为 repo_path）"
                              : "Or upload a source .zip archive directly (drag & drop or browse, ≤ 5 GiB)"}
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm td-nowrap"
                            disabled={repoZipUploading}
                            onClick={() => repoZipInputRef.current?.click()}
                          >
                            <IconUpload size={13} />
                            {repoZipUploading
                              ? lang === "zh"
                                ? "处理中…"
                                : "Working…"
                              : lang === "zh"
                                ? "上传 .zip"
                                : "Upload .zip"}
                          </button>
                        </div>
                        <div className="row" style={{ gap: 12, flexWrap: "wrap", fontSize: 12 }}>
                          <input
                            className="input input-compact mono"
                            type="password"
                            autoComplete="new-password"
                            style={{ flex: "0 1 240px" }}
                            value={repoZipPassword}
                            disabled={repoZipUploading}
                            onChange={(e) => setRepoZipPassword(e.target.value)}
                            placeholder={
                              lang === "zh"
                                ? "解压密码（加密 ZIP 必填，可选）"
                                : "ZIP password (optional)"
                            }
                          />
                          <label className="row" style={{ gap: 6, cursor: "pointer" }}>
                            <input
                              type="checkbox"
                              checked={repoZipUnwrapRoot}
                              disabled={repoZipUploading}
                              onChange={(e) => setRepoZipUnwrapRoot(e.target.checked)}
                            />
                            <span className="muted">
                              {lang === "zh" ? "自动剥离顶层单目录" : "Unwrap single top-level folder"}
                            </span>
                          </label>
                          {webOrigins.length > 0 && (
                            <select
                              className="select mono"
                              style={{ flex: "0 1 280px", height: 26, fontSize: 11 }}
                              value={repoZipBoundOrigin}
                              disabled={repoZipUploading}
                              onChange={(e) => setRepoZipBoundOrigin(e.target.value)}
                            >
                              <option value="">
                                {lang === "zh"
                                  ? "绑定 Web 源站（可选，灰盒映射）"
                                  : "Bind web origin (optional, grey-box)"}
                              </option>
                              {webOrigins.map((origin) => (
                                <option key={origin} value={origin}>
                                  {origin}
                                </option>
                              ))}
                            </select>
                          )}
                        </div>
                        {repoZipUploading && repoZipProgress && (
                          <div>
                            <div className="zip-dropzone-row">
                              <span className="mono" style={{ fontSize: 11 }}>
                                {repoZipProgress.phase === "extracting"
                                  ? lang === "zh"
                                    ? `${repoZipName} 上传完成，正在安全解压并登记目标…`
                                    : `${repoZipName} uploaded — safely extracting & registering…`
                                  : lang === "zh"
                                    ? `上传 ${repoZipName}：${repoZipProgress.percent ?? 0}%（${formatByteSize(repoZipProgress.loaded)} / ${formatByteSize(repoZipProgress.total)}）`
                                    : `Uploading ${repoZipName}: ${repoZipProgress.percent ?? 0}% (${formatByteSize(repoZipProgress.loaded)} / ${formatByteSize(repoZipProgress.total)})`}
                              </span>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => repoZipAbortRef.current?.abort()}
                              >
                                {lang === "zh" ? "取消" : "Cancel"}
                              </button>
                            </div>
                            <div className="curator-progress-track">
                              <div
                                className="curator-progress-fill"
                                style={{ width: `${repoZipProgress.percent ?? 100}%` }}
                              />
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })()}
                </div>

                {/* Interactive Boundary Risk Policy Editor */}
                {policyDraft && (
                  <div className="panel">
                    <h3>
                      <span>{t(lang, "policyEditorTitle")}</span>
                      <div className="row" style={{ gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            updatePolicyDraft({
                              ...policyDraft,
                              risk_rules: {
                                ...policyDraft.risk_rules,
                                local_analysis: "auto",
                                osint_query: "auto",
                                network_read: "auto",
                                network_write: "auto",
                                credential_use: "auto",
                                exploit_delivery: "approve",
                                out_of_scope_egress: "deny",
                                destructive_op: "deny",
                              },
                            });
                            flashNotice(
                              lang === "zh"
                                ? "已填充预设草稿，请点击「保存策略」生效"
                                : "Preset loaded into draft — click Save Policy to commit"
                            );
                          }}
                        >
                          <IconSliders size={13} />
                          {lang === "zh" ? "实战顺畅预设 (放行 POST/凭证)" : "SRC Smooth Preset"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => void handleSavePolicy()}
                        >
                          <IconCheck size={13} />
                          {t(lang, "savePolicy")}
                        </button>
                      </div>
                    </h3>
                    <div
                      className="policy-item"
                      style={{
                        marginBottom: 12,
                        flexWrap: "wrap",
                        gap: 8,
                        borderColor: policyDraft.ignore_risk_approvals
                          ? "rgba(245, 158, 11, 0.35)"
                          : undefined,
                      }}
                    >
                      <Switch
                        checked={Boolean(policyDraft.ignore_risk_approvals)}
                        onChange={(checked) =>
                          updatePolicyDraft({
                            ...policyDraft,
                            ignore_risk_approvals: checked,
                          })
                        }
                        label={t(lang, "ignoreRiskLabel")}
                        title={t(lang, "ignoreRiskHint")}
                      />
                      <span className="muted" style={{ fontSize: 12 }}>
                        {t(lang, "ignoreRiskHint")}
                      </span>
                    </div>
                    <div
                      className="policy-grid"
                      style={
                        policyDraft.ignore_risk_approvals ? { opacity: 0.55 } : undefined
                      }
                    >
                      {RISK_ACTION_CLASSES.map((cls) => (
                        <div key={cls} className="policy-item">
                          <span className="mono" style={{ fontSize: 12 }}>
                            {cls}
                          </span>
                          <select
                            className="select select-compact"
                            style={{ width: 120 }}
                            value={
                              policyDraft.risk_rules[cls] ||
                              (cls === "osint_query" ? "auto" : "approve")
                            }
                            onChange={(e) =>
                              updatePolicyDraft({
                                ...policyDraft,
                                risk_rules: {
                                  ...policyDraft.risk_rules,
                                  [cls]: e.target.value as RiskTier,
                                },
                              })
                            }
                          >
                            <option value="auto">auto</option>
                            <option value="approve">approve</option>
                            <option value="deny">deny</option>
                          </select>
                        </div>
                      ))}
                    </div>

                    <div className="row" style={{ marginTop: 12 }}>
                      <Switch
                        checked={policyDraft.auto_promote_high_confidence_assets !== false}
                        onChange={(checked) =>
                          updatePolicyDraft({
                            ...policyDraft,
                            auto_promote_high_confidence_assets: checked,
                          })
                        }
                        label={t(lang, "autoPromoteAssetsLabel")}
                      />
                    </div>

                    <div className="form-field" style={{ marginTop: 10, marginBottom: 0 }}>
                      <label>{t(lang, "osintHostsLabel")}</label>
                      <input
                        className="input mono"
                        value={osintHostsText}
                        onChange={(e) => {
                          setOsintHostsText(e.target.value);
                          setPolicyDirty(true);
                          policyDirtyRef.current = true;
                        }}
                        placeholder="crt.sh, dns.google, cloudflare-dns.com, rdap.org, fofa.info"
                      />
                    </div>

                    <WebIntelPolicyEditor
                      lang={lang}
                      value={policyDraft.web_intel ?? DEFAULT_WEB_INTEL_POLICY}
                      onChange={(web_intel) => updatePolicyDraft({ ...policyDraft, web_intel })}
                    />

                    <div className="grid-auto" style={{ marginTop: 12 }}>
                      <div className="form-field" style={{ marginBottom: 0 }}>
                        <label>{t(lang, "missionModeLabel")}</label>
                        <select
                          className="select"
                          value={policyDraft.mission_mode ?? "autonomous"}
                          onChange={(e) =>
                            updatePolicyDraft({
                              ...policyDraft,
                              mission_mode: e.target.value as MissionMode,
                            })
                          }
                        >
                          <option value="autonomous">
                            {t(lang, "modeAutonomous")} — {t(lang, "modeAutonomousHint")}
                          </option>
                          <option value="directed">
                            {t(lang, "modeDirected")} — {t(lang, "modeDirectedHint")}
                          </option>
                          <option value="solo">
                            {t(lang, "modeSolo")} — {t(lang, "modeSoloHint")}
                          </option>
                        </select>
                      </div>
                      <div className="form-field" style={{ marginBottom: 0 }}>
                        <label>{t(lang, "workersLabel")}</label>
                        <input
                          className="input mono"
                          type="number"
                          min={1}
                          max={8}
                          value={policyDraft.max_concurrent_workers}
                          onChange={(e) =>
                            updatePolicyDraft({
                              ...policyDraft,
                              max_concurrent_workers: Math.max(
                                1,
                                Math.min(8, Number(e.target.value) || 1)
                              ),
                            })
                          }
                        />
                      </div>
                      <div className="form-field" style={{ marginBottom: 0 }}>
                        <label>{t(lang, "rateLimitLabel")}</label>
                        <input
                          className="input mono"
                          type="number"
                          min={0}
                          value={policyDraft.rate_limit_ms ?? ""}
                          placeholder="none"
                          onChange={(e) =>
                            updatePolicyDraft({
                              ...policyDraft,
                              rate_limit_ms: e.target.value ? Number(e.target.value) : null,
                            })
                          }
                        />
                      </div>
                    </div>

                    <div
                      className="policy-item"
                      style={{
                        marginTop: 12,
                        flexWrap: "wrap",
                        gap: 8,
                      }}
                    >
                      <Switch
                        checked={policyDraft.enable_sandbox_proxy ?? true}
                        onChange={(checked) =>
                          updatePolicyDraft({
                            ...policyDraft,
                            enable_sandbox_proxy: checked,
                          })
                        }
                        label={t(lang, "sandboxProxyLabel")}
                        title={t(lang, "sandboxProxyHint")}
                      />
                      <span className="muted" style={{ fontSize: 12 }}>
                        {t(lang, "sandboxProxyHint")}
                      </span>
                    </div>

                    <ProxyConfigEditor
                      mode="case"
                      lang={lang}
                      caseId={caseId}
                      policyDraft={policyDraft}
                      effectiveGlobalProxyMasked={snap.effective_global_proxy_masked}
                      defaultTestUrl={defaultProxyTestUrl}
                      onChangePolicy={(next) => updatePolicyDraft(next)}
                    />

                    {(policyDraft.approved_patterns.length > 0 || patternsEditedRef.current) && (
                      <div style={{ marginTop: 12 }}>
                        <div className="stat-label" style={{ marginBottom: 6 }}>
                          {t(lang, "approvedPatterns")} ({policyDraft.approved_patterns.length})
                        </div>
                        <div className="row" style={{ gap: 6 }}>
                          {policyDraft.approved_patterns.map((pat) => (
                            <span key={pat} className="badge b-green mono">
                              {pat}
                              <button
                                type="button"
                                className="btn-ghost-xs"
                                style={{ padding: "0 2px" }}
                                title={t(lang, "remove")}
                                aria-label={t(lang, "remove")}
                                onClick={() =>
                                  updatePolicyDraft(
                                    {
                                      ...policyDraft,
                                      approved_patterns: policyDraft.approved_patterns.filter(
                                        (p) => p !== pat
                                      ),
                                    },
                                    true
                                  )
                                }
                              >
                                <IconX size={11} />
                              </button>
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Operator hard bans: enforced by the runtime for every actor */}
                    <div style={{ marginTop: 12 }}>
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        {t(lang, "activeBans")}
                      </div>
                      {(policyDraft.deny_rules ?? []).filter((r) => r.active).length === 0 && (
                        <span className="badge">{t(lang, "noActiveBans")}</span>
                      )}
                      <div className="row" style={{ gap: 6 }}>
                        {(policyDraft.deny_rules ?? [])
                          .filter((r) => r.active)
                          .map((r) => (
                            <span key={r.id} className="badge b-red mono" title={r.reason}>
                              {r.host ? `${r.host}${r.path_pattern}` : r.path_pattern}
                              <button
                                type="button"
                                className="btn-ghost-xs"
                                style={{ padding: "0 4px" }}
                                onClick={() => void handleLiftBan(r.id)}
                              >
                                {t(lang, "liftBan")}
                              </button>
                            </span>
                          ))}
                      </div>
                      <div className="row" style={{ gap: 6, marginTop: 8 }}>
                        <input
                          className="input input-compact mono"
                          style={{ maxWidth: 320 }}
                          value={banPathInput}
                          onChange={(e) => setBanPathInput(e.target.value)}
                          placeholder="/sso/sendSms or sso.example.com/*"
                        />
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!parseBanSpec(banPathInput)}
                          onClick={() => void handleAddBan()}
                        >
                          <IconPlus size={13} />
                          {t(lang, "addBan")}
                        </button>
                      </div>
                      <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>
                        {t(lang, "banHelp")}
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>

      {/* Right-Side Slide-Over Artifact & Structured HTTP Inspector Drawer */}
      <ArtifactDrawer
        caseId={caseId}
        artifact={artifactView}
        lang={lang}
        onClose={() => setArtifactView(null)}
        onOpenArtifact={(h) => void openArtifact(h)}
        onCaseMutated={() => void refresh()}
      />
    </div>
  );
}
