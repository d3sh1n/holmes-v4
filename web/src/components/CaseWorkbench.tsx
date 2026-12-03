import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, downloadTextFile, subscribeCaseStream } from "../api";
import { t, type Lang } from "../i18n";
import { DEFAULT_WEB_INTEL_POLICY } from "../types";
import { formatTargetLabel, parseTargetSpec } from "../targetUtils";
import type {
  AssetProgramOverview,
  AuthProfileEntry,
  BoundaryPolicy,
  CaseOverview,
  CaseSnapshot,
  CaseTraceReport,
  Finding,
  Goal,
  GoalStatus,
  ProviderConfig,
  RiskTier,
  TargetSpec,
  TokenUsageSnapshot,
} from "../types";
import { ArtifactDrawer } from "./ArtifactDrawer";
import { WebIntelPolicyEditor } from "./WebIntelPolicyEditor";
import { EndpointLedger } from "./EndpointLedger";
import { AttackGraph } from "./AttackGraph";
import { MarkdownView } from "./MarkdownView";

export type WorkbenchTab =
  | "exec"
  | "traffic"
  | "trace"
  | "workspace"
  | "cognition"
  | "graph"
  | "findings"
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
          const hdrName = String(
            obj.header_name || (obj.bearer || obj.token ? "Authorization" : "Cookie")
          );
          const hdrVal = String(
            obj.header_value ||
              (obj.bearer ? `Bearer ${String(obj.bearer)}` : obj.cookies || obj.token || "")
          );
          return {
            id: String(obj.id || role),
            role,
            header_name: hdrName,
            header_value: hdrVal,
            notes: typeof obj.notes === "string" ? obj.notes : undefined,
          };
        })
        .filter((e) => Boolean(e.role));
    }
    if (parsed && typeof parsed === "object") {
      return Object.entries(parsed as Record<string, unknown>)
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
            header_name: String(obj.header_name || (obj.bearer ? "Authorization" : "Cookie")),
            header_value: hdrVal,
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
    llm_calls: 0,
  });
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Mission options
  const [selectedProvider, setSelectedProvider] = useState(providers[0]?.id || "");
  const [optSwarm, setOptSwarm] = useState(true);
  const [optStrategist, setOptStrategist] = useState(true);
  const [optProxy, setOptProxy] = useState(true);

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
  const [newRoleKind, setNewRoleKind] = useState<"Cookie" | "Authorization">("Cookie");
  const [newRoleVal, setNewRoleVal] = useState("");
  const [newRoleNotes, setNewRoleNotes] = useState("");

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
  const [goalTitle, setGoalTitle] = useState("");
  const [goalParentId, setGoalParentId] = useState("");
  const [goalPriority, setGoalPriority] = useState(70);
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
    if (!selectedProvider && providers.length > 0) {
      setSelectedProvider(providers[0].id);
    }
  }, [providers, selectedProvider]);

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
    setShellCmd("");
    setChatInput("");
    setGoalParentId("");
    setAddTargetId("");
    setPolicyDraft(null);
    setPolicyDirty(false);
    policyDirtyRef.current = false;
    patternsEditedRef.current = false;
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

  if (!snap) {
    return (
      <div className="content">
        <button className="btn" onClick={onBack}>
          ← {t(lang, "backToCases")}
        </button>
        <p style={{ color: "var(--text-dim)", marginTop: 14 }}>
          {error ? `Error: ${error}` : t(lang, "loadingCase")}
        </p>
      </div>
    );
  }

  const pendingApprovals = Object.values(snap.state.approvals).filter(
    (a) => a.status.state === "pending"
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
      const hay = `${ev.actor_id || ""} ${ev.model || ""} ${ev.tool_name || ""} ${ev.args_preview || ""} ${
        ev.error || ""
      } ${ev.error_preview || ""}`.toLowerCase();
      return hay.includes(q);
    });
  })();
  const allCaseFindings = Object.values(snap.state.findings).sort(
    (a, b) => b.proposed_at_revision - a.proposed_at_revision
  );
  const activeFindings = allCaseFindings.filter((f) => f.status !== "rejected");
  const rejectedFindings = allCaseFindings.filter((f) => f.status === "rejected");
  const findings = showRejectedFindings ? allCaseFindings : activeFindings;
  const repoTargets = Object.entries(snap.state.targets).filter(([, tSpec]) => tSpec.kind === "repo_path");
  const filteredWsFiles = wsFiles.filter((f) =>
    wsFileQuery.trim() ? f.toLowerCase().includes(wsFileQuery.trim().toLowerCase()) : true
  );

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
      flashNotice(lang === "zh" ? "已广播全局线索给所有 Worker" : "OperatorHint broadcast to Swarm");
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

  async function handleStartMission() {
    try {
      await api.startMission(caseId, {
        provider_id: selectedProvider || undefined,
        enable_swarm: optSwarm,
        enable_strategist: optStrategist,
        enable_proxy: optProxy,
      });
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

  async function persistAuthProfiles(entriesToWrite: AuthProfileEntry[], replace: boolean) {
    setAuthSaving(true);
    setError(null);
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
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAuthSaving(false);
    }
  }

  async function handleAddAuthProfile() {
    if (!newRoleName.trim() || !newRoleVal.trim()) return;
    const entry: AuthProfileEntry = {
      id: newRoleName.trim(),
      role: newRoleName.trim(),
      header_name: newRoleKind,
      header_value: newRoleVal.trim(),
      notes: newRoleNotes.trim() || undefined,
    };
    setNewRoleName("");
    setNewRoleVal("");
    setNewRoleNotes("");
    await persistAuthProfiles([entry], false);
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
    const parsed = parseTargetSpec(addTargetKind, addTargetVal, addTargetId, {
      aliasesRaw: addOrgAliases,
      icpOrAsn: addOrgIcp,
      excludeHostsRaw: addWildcardExcl,
    });
    if (parsed.error || !parsed.target) {
      setError(parsed.error || "Invalid target");
      return;
    }
    try {
      await api.updateTargets(
        caseId,
        snap.overview.revision,
        [parsed.target],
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
      flashNotice(t(lang, "policySaved"));
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", overflow: "hidden" }}>
      {/* Clean 2-Row Tactical Workbench Header */}
      <div className="wb-header">
        <div className="wb-header-row">
          <div className="topbar-title" style={{ flex: 1 }}>
            <button
              className="btn btn-sm td-nowrap"
              onClick={() => {
                if (returnToLabel) {
                  onBack();
                } else if (snap.program && onOpenProgram) {
                  onOpenProgram(snap.program.id);
                } else {
                  onBack();
                }
              }}
            >
              ←{" "}
              {returnToLabel
                ? returnToLabel
                : snap.program
                  ? `🏢 ${snap.program.name}`
                  : t(lang, "backToCases")}
            </button>
            <h1 title={`${snap.overview.case_id} · ${snap.overview.objective}`}>
              <span className="mono" style={{ color: "var(--cyan)" }}>
                {snap.overview.case_id}
              </span>
              {snap.state.focus_targets && snap.state.focus_targets.length > 0 && (
                <span
                  className="badge b-violet mono"
                  style={{ marginLeft: 8, verticalAlign: "middle" }}
                  title={snap.state.focus_targets.join(", ")}
                >
                  🎯 {snap.state.focus_targets[0]}
                  {snap.state.focus_targets.length > 1
                    ? ` +${snap.state.focus_targets.length - 1}`
                    : ""}
                </span>
              )}
              <span style={{ color: "var(--text-muted)", margin: "0 8px" }}>/</span>
              <span style={{ fontWeight: 500, color: "var(--text)" }}>{snap.overview.objective}</span>
            </h1>
          </div>
          <div className="row" style={{ gap: 6, flexShrink: 0 }}>
            {programs && programs.length > 1 && (
              <select
                className="select select-compact"
                style={{ width: 138, maxWidth: 138 }}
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
                    🏢 {pr.name}
                  </option>
                ))}
              </select>
            )}
            <span className="badge b-muted mono">r{snap.overview.revision}</span>
            <span
              className={`badge ${
                snap.overview.operational_state === "active"
                  ? "b-green"
                  : snap.overview.operational_state === "paused"
                    ? "b-amber"
                    : "b-red"
              }`}
            >
              {snap.overview.operational_state}
            </span>
            <span className={`badge ${liveConnected ? "b-cyan" : "b-muted"}`}>
              <span className={`pulse-dot ${liveConnected ? "live" : ""}`} />
              {liveConnected ? t(lang, "sseLive").replace("● ", "") : t(lang, "sseOffline").replace("○ ", "")}
            </span>
            {(tokenUsage.llm_calls > 0 || snap.mission_running) && (
              <span
                className="badge b-violet mono"
                title={`Input: ${tokenUsage.input_tokens} · Output: ${tokenUsage.output_tokens} · Calls: ${tokenUsage.llm_calls}`}
              >
                {tokenUsage.input_tokens.toLocaleString()} in / {tokenUsage.output_tokens.toLocaleString()} out ·{" "}
                {tokenUsage.llm_calls} calls
              </span>
            )}
          </div>
        </div>

        <div className="wb-header-row wb-controls-row">
          <div className="row" style={{ gap: 6 }}>
            {!snap.mission_running ? (
              <>
                {providers.length > 0 ? (
                  <select
                    className="select select-compact"
                    style={{ width: 210 }}
                    value={selectedProvider}
                    onChange={(e) => setSelectedProvider(e.target.value)}
                  >
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.default_model})
                      </option>
                    ))}
                  </select>
                ) : (
                  onOpenSettings && (
                    <button className="btn btn-sm" type="button" onClick={onOpenSettings}>
                      {t(lang, "goConfigureProvider")}
                    </button>
                  )
                )}
                <label className={`toggle-chip ${optSwarm ? "on" : ""}`}>
                  <input
                    type="checkbox"
                    checked={optSwarm}
                    onChange={(e) => setOptSwarm(e.target.checked)}
                  />
                  {t(lang, "optSwarm")}
                </label>
                <label className={`toggle-chip ${optStrategist ? "on" : ""}`}>
                  <input
                    type="checkbox"
                    checked={optStrategist}
                    onChange={(e) => setOptStrategist(e.target.checked)}
                  />
                  {t(lang, "optStrategist")}
                </label>
                <label className={`toggle-chip ${optProxy ? "on" : ""}`}>
                  <input
                    type="checkbox"
                    checked={optProxy}
                    onChange={(e) => setOptProxy(e.target.checked)}
                  />
                  {t(lang, "optProxy")}
                </label>
                <button className="btn btn-primary btn-sm" onClick={handleStartMission}>
                  {t(lang, "startMission")}
                </button>
              </>
            ) : (
              <button
                className="btn btn-danger btn-sm"
                onClick={async () => {
                  try {
                    setStreamingText("");
                    setActiveTool(null);
                    await api.stopMission(caseId);
                    await refresh();
                  } catch (e) {
                    setError((e as Error).message);
                  }
                }}
              >
                {t(lang, "stopMission")}
              </button>
            )}
          </div>

          <div className="row" style={{ gap: 6 }}>
            {pendingApprovals.length > 0 && (
              <button className="btn btn-sm btn-amber" onClick={() => selectTab("approvals")}>
                ⚠ {pendingApprovals.length} {t(lang, "approvalAlert")}
              </button>
            )}
            {pendingAssets.length > 0 && (
              <button className="btn btn-sm btn-primary" onClick={() => selectTab("approvals")}>
                ✦ {pendingAssets.length} {t(lang, "pendingAssetsAlert")}
              </button>
            )}
            {snap.overview.operational_state === "active" ? (
              <button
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
                {t(lang, "pauseCase")}
              </button>
            ) : (
              <button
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
                        provider_id: selectedProvider || providers[0].id,
                        enable_swarm: optSwarm,
                        enable_strategist: optStrategist,
                        enable_proxy: optProxy,
                      });
                    }
                    await refresh();
                  } catch (e) {
                    setError((e as Error).message);
                  }
                }}
              >
                {t(lang, "resumeCase")}
              </button>
            )}
            {snap.overview.operational_state !== "stopped" && (
              <button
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
            <button className="btn btn-sm" onClick={() => void refresh()}>
              ↻ {t(lang, "refresh")}
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="alert-strip alert-error">
          <span className="row" style={{ gap: 8 }}>
            <span>{error}</span>
            {providers.length === 0 &&
              error.toLowerCase().includes("provider") &&
              onOpenSettings && (
                <button className="btn btn-sm" type="button" onClick={onOpenSettings}>
                  {t(lang, "goConfigureProvider")}
                </button>
              )}
          </span>
          <button className="btn-ghost-xs" onClick={() => setError(null)}>
            ✕
          </button>
        </div>
      )}
      {notice && (
        <div className="alert-strip alert-ok">
          <span>✓ {notice}</span>
          <button className="btn-ghost-xs" onClick={() => setNotice(null)}>
            ✕
          </button>
        </div>
      )}
      {pendingApprovals.length > 0 && tab !== "approvals" && (() => {
        const topApproval = pendingApprovals[0];
        const topPattern = deriveSafeApprovalPattern(topApproval.summary);
        return (
          <div
            className="alert-strip"
            style={{
              background: "rgba(245, 158, 11, 0.14)",
              borderBottom: "1px solid rgba(245, 158, 11, 0.4)",
              color: "var(--text)",
              flexWrap: "wrap",
              gap: 8,
            }}
          >
            <span className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <span className="badge b-amber">⚠ {pendingApprovals.length} Pending</span>
              <span className="mono" style={{ fontSize: 12 }}>
                [{topApproval.action_class}] {topApproval.summary}
              </span>
            </span>
            <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
              <button
                className="btn btn-sm btn-ok"
                disabled={Boolean(approvingIds[topApproval.id])}
                onClick={() =>
                  void handleApprove(topApproval.id, "once", topApproval.summary)
                }
              >
                {t(lang, "approveOnce")}
              </button>
              {topPattern && (
                <button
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
                className="btn btn-sm btn-danger"
                disabled={Boolean(approvingIds[topApproval.id])}
                onClick={() =>
                  void handleApprove(topApproval.id, "deny", topApproval.summary)
                }
              >
                {t(lang, "denyAction")}
              </button>
              {pendingApprovals.length > 1 && (
                <button className="btn btn-sm" onClick={() => selectTab("approvals")}>
                  {lang === "zh" ? `查看全部 (${pendingApprovals.length})` : "View All"}
                </button>
              )}
            </div>
          </div>
        );
      })()}

      <div className="workbench-content">
        {/* Left Pane: Mission Chat & Mid-Run Steering */}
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
                      <span>{new Date(m.timestamp_ms).toLocaleTimeString()}</span>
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
                    <MarkdownView text={`${streamingText}▍`} lang={lang} />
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
            <textarea
              className="textarea"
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
            <div className="row" style={{ justifyContent: "space-between" }}>
              <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={steeringMode}
                  onChange={(e) => setSteeringMode(e.target.checked)}
                />
                {t(lang, "midRunSteer")}
              </label>
              <div className="row">
                <button className="btn btn-sm" onClick={() => void handleSendHint()}>
                  {t(lang, "broadcastHint")}
                </button>
                <button className="btn btn-primary btn-sm" onClick={() => void handleSendChat()}>
                  {t(lang, "sendShortcut")}
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Right Pane: 8-Tab Tactical Security Research Workspace */}
        <div className="right-pane">
          <div className="tab-bar">
            {(
              [
                ["exec", `${t(lang, "tabExec")} (${execSignalOnly ? signalExecCount : executions.length})`],
                ["traffic", `${t(lang, "tabTraffic")} (${trafficSignalOnly ? signalTrafficCount : trafficExecs.length})`],
                ["trace", t(lang, "tabTrace")],
                ["workspace", t(lang, "tabWorkspace")],
                [
                  "cognition",
                  lang === "zh"
                    ? `${t(lang, "tabCognition")} (${goals.length}目标·${snap.overview.primitives_count}原语)`
                    : `${t(lang, "tabCognition")} (${goals.length} Goals·${snap.overview.primitives_count}P)`,
                ],
                ["graph", t(lang, "tabGraph")],
                ["endpoints", t(lang, "tabEndpoints")],
                ["findings", `${t(lang, "tabFindings")} (${activeFindings.length})`],
                [
                  "approvals",
                  `${t(lang, "tabApprovals")} (${pendingApprovals.length + pendingAssets.length})`,
                ],
              ] as Array<[Tab, string]>
            ).map(([id, label]) => (
              <button
                key={id}
                className={`tab-btn ${tab === id ? "active" : ""}`}
                onClick={() => selectTab(id)}
              >
                {label}
              </button>
            ))}
          </div>

          <div ref={tabBodyRef} className="tab-body">
            {pendingApprovals.length > 0 && tab !== "approvals" && (
              <div className="approval-banner">
                <div>
                  <strong>
                    {t(lang, "riskGateBanner")} ({pendingApprovals.length})
                  </strong>{" "}
                  — <span className="mono">{pendingApprovals[0].summary}</span>
                </div>
                <button className="btn btn-sm btn-primary" onClick={() => selectTab("approvals")}>
                  {t(lang, "reviewApprove")}
                </button>
              </div>
            )}

            {/* 1. EXEC & SHELL */}
            {tab === "exec" && (
              <>
                <div className="panel">
                  <h3>
                    {t(lang, "directShell")}
                    <span className="badge b-cyan">{snap.state.policy.sandbox.mode}</span>
                  </h3>
                  <div className="row">
                    <input
                      className="input mono"
                      style={{ flex: 1 }}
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
                      className="btn btn-primary"
                      disabled={shellBusy}
                      onClick={() => void handleShellRun()}
                    >
                      {shellBusy ? t(lang, "running") : t(lang, "execute")}
                    </button>
                  </div>
                </div>

                {Object.keys(snap.state.crystallized_tools || {}).length > 0 && (
                  <div className="panel" style={{ marginBottom: 12 }}>
                    <h3 style={{ marginBottom: 8 }}>
                      ⚙ {lang === "zh" ? "Agent 自研结晶化工具 (Automated Tools)" : "Crystallized Automated Tools"} (
                      {Object.keys(snap.state.crystallized_tools).length})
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
                              <td className="mono td-nowrap">tools/{ct.entrypoint}</td>
                              <td>
                                <div>{ct.description}</div>
                                <div className="mono cell-sub">{ct.usage}</div>
                              </td>
                              <td className="td-nowrap">
                                {ct.content_hash && (
                                  <button
                                    className="btn btn-sm"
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
                  <h3 style={{ marginBottom: 8 }}>
                    {t(lang, "execStream")} ({filteredExecs.length} / {executions.length})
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
                      {execSignalOnly
                        ? lang === "zh"
                          ? `✦ 仅关键动作 (${signalExecCount})`
                          : `✦ Signal Only (${signalExecCount})`
                        : lang === "zh"
                          ? `显示全部 (${executions.length})`
                          : `All Raw (${executions.length})`}
                    </button>
                    <input
                      className="input input-compact"
                      style={{ flex: "1 1 160px", maxWidth: 240 }}
                      placeholder={t(lang, "filterExecPlaceholder")}
                      value={execQuery}
                      onChange={(e) => setExecQuery(e.target.value)}
                    />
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
                                  <span
                                    className="mono actor-cell"
                                    style={{ fontSize: 12 }}
                                    title={ex.actor_id}
                                  >
                                    {ex.actor_id}
                                  </span>
                                  <span>
                                    <span className="badge b-violet">{ex.tool}</span>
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
                                    className="btn btn-sm"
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
            {tab === "traffic" && (
              <div className="panel">
                <h3 style={{ marginBottom: 8 }}>
                  {t(lang, "trafficTitle")} ({filteredTraffic.length} / {trafficExecs.length})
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
                    {trafficSignalOnly
                      ? lang === "zh"
                        ? `✦ 仅关键流量 (${signalTrafficCount})`
                        : `✦ Signal Only (${signalTrafficCount})`
                      : lang === "zh"
                        ? `全部原始流量 (${trafficExecs.length})`
                        : `All Raw (${trafficExecs.length})`}
                  </button>
                  <input
                    className="input input-compact"
                    style={{ flex: "1 1 180px", maxWidth: 260 }}
                    placeholder={t(lang, "filterTrafficPlaceholder")}
                    value={trafficQuery}
                    onChange={(e) => setTrafficQuery(e.target.value)}
                  />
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
                                ? "b-cyan"
                                : code >= 400 && code < 500
                                  ? "b-amber"
                                  : "b-red";
                          return (
                            <tr key={ex.id}>
                              <td
                                className="mono td-nowrap"
                                style={{ fontSize: 11.5, color: "var(--text-dim)" }}
                              >
                                {new Date(ex.started_at_ms).toLocaleTimeString()}
                              </td>
                              <td className="td-nowrap">
                                <div className="cell-stack">
                                  <span>
                                    <span className="badge b-cyan">{ex.tool}</span>
                                  </span>
                                  <span className="mono cell-sub actor-cell" title={ex.actor_id}>
                                    {ex.actor_id}
                                  </span>
                                </div>
                              </td>
                              <td className="mono td-cmd">{ex.args_preview}</td>
                              <td className="td-nowrap">
                                <span className={`badge ${statusCls}`}>{ex.exit_code ?? ex.status}</span>
                              </td>
                              <td className="td-nowrap">
                                {ex.artifact_hashes[0] && (
                                  <button
                                    className="btn btn-sm btn-primary"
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
                    {t(lang, "credVaultTitle")} ({authProfiles.length})
                    {authDirty && (
                      <button
                        className="btn btn-primary btn-sm"
                        disabled={authSaving}
                        onClick={() => void persistAuthProfiles(authProfiles, true)}
                      >
                        {t(lang, "save")}
                      </button>
                    )}
                  </h3>
                  <p style={{ margin: "0 0 8px", fontSize: 12, color: "var(--text-dim)" }}>
                    {t(lang, "credVaultHint")}
                  </p>
                  <div className="target-add-row" style={{ marginBottom: 8 }}>
                    <input
                      className="input mono"
                      style={{ flex: "0 0 150px" }}
                      placeholder={t(lang, "credRolePlaceholder")}
                      value={newRoleName}
                      onChange={(e) => setNewRoleName(e.target.value)}
                    />
                    <select
                      className="select mono"
                      style={{ flex: "0 0 140px" }}
                      value={newRoleKind}
                      onChange={(e) => setNewRoleKind(e.target.value as "Cookie" | "Authorization")}
                    >
                      <option value="Cookie">Cookie</option>
                      <option value="Authorization">Authorization</option>
                    </select>
                    <input
                      className="input mono"
                      style={{ flex: "1 1 220px", minWidth: 160 }}
                      placeholder={t(lang, "credHeaderPlaceholder")}
                      value={newRoleVal}
                      onChange={(e) => setNewRoleVal(e.target.value)}
                    />
                    <input
                      className="input"
                      style={{ flex: "0 1 160px" }}
                      placeholder={lang === "zh" ? "备注（可选）" : "Notes (optional)"}
                      value={newRoleNotes}
                      onChange={(e) => setNewRoleNotes(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-primary td-nowrap"
                      style={{ height: 34 }}
                      disabled={authSaving}
                      onClick={() => void handleAddAuthProfile()}
                    >
                      + {t(lang, "add")}
                    </button>
                  </div>
                  {authProfiles.length > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      {authProfiles.map((p, idx) => (
                        <div key={`${p.role}-${idx}`} className="policy-item" style={{ gap: 8 }}>
                          <div className="row" style={{ gap: 6, flex: 1, minWidth: 0 }}>
                            <span className="badge b-cyan mono">{p.role}</span>
                            <span className="badge b-violet mono">{p.header_name}</span>
                            <span
                              className="mono"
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
                            {p.notes && (
                              <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                                ({p.notes})
                              </span>
                            )}
                          </div>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={!traceLoaded || authSaving}
                            onClick={() => void handleRemoveAuthProfile(idx)}
                          >
                            ✕
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="panel">
                  <h3>
                    {t(lang, "reconStateTitle")}
                    <div className="row">
                      <button
                        className="btn btn-sm"
                        onClick={() => {
                          setReconDirty(false);
                          reconDirtyRef.current = false;
                          void loadTraceAndRecon();
                        }}
                      >
                        ↻ {t(lang, "refresh")}
                      </button>
                      <button
                        className="btn btn-primary btn-sm"
                        disabled={reconSaving || !reconDirty}
                        onClick={() => void handleSaveRecon()}
                      >
                        {t(lang, "save")}
                      </button>
                    </div>
                  </h3>
                  <p style={{ margin: "0 0 8px", fontSize: 12, color: "var(--text-dim)" }}>
                    {t(lang, "reconStateHint")}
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
                    {t(lang, "traceTitle")}
                    <button className="btn btn-sm" onClick={() => void loadTraceAndRecon()}>
                      ↻ {t(lang, "refresh")}
                    </button>
                  </h3>
                  {!traceData || !traceData.exists ? (
                    <div className="empty">{t(lang, "traceEmpty")}</div>
                  ) : (
                    <>
                      <div className="cards-grid" style={{ marginBottom: 12 }}>
                        <div className="stat-card">
                          <div className="stat-label">{t(lang, "llmCalls")}</div>
                          <div className="stat-value" style={{ color: "var(--cyan)" }}>
                            {traceData.llm_calls}
                          </div>
                        </div>
                        <div className="stat-card">
                          <div className="stat-label">{t(lang, "llmErrors")}</div>
                          <div
                            className="stat-value"
                            style={{ color: traceData.llm_errors > 0 ? "var(--red)" : "var(--green)" }}
                          >
                            {traceData.llm_errors}
                          </div>
                        </div>
                        <div className="stat-card">
                          <div className="stat-label">{t(lang, "compactions")}</div>
                          <div className="stat-value" style={{ color: "var(--amber)" }}>
                            {traceData.compactions}
                          </div>
                        </div>
                        <div className="stat-card">
                          <div className="stat-label">{t(lang, "toolCalls")}</div>
                          <div className="stat-value">{traceData.tool_calls}</div>
                        </div>
                        <div className="stat-card">
                          <div className="stat-label">{t(lang, "toolErrors")}</div>
                          <div
                            className="stat-value"
                            style={{ color: traceData.tool_errors > 0 ? "var(--amber)" : "var(--green)" }}
                          >
                            {traceData.tool_errors}
                          </div>
                        </div>
                        <div className="stat-card">
                          <div className="stat-label">{t(lang, "foldedOutputs")}</div>
                          <div className="stat-value" style={{ color: "var(--violet)" }}>
                            {traceData.folded_outputs}
                          </div>
                        </div>
                      </div>

                      {traceData.by_actor.length > 0 && (
                        <div style={{ marginBottom: 14 }}>
                          <div className="stat-label" style={{ marginBottom: 6 }}>
                            {t(lang, "actorBreakdown")}
                          </div>
                          <div className="table-wrap">
                            <table>
                              <thead>
                                <tr>
                                  <th>{t(lang, "colActor")}</th>
                                  <th>{t(lang, "colCalls")}</th>
                                  <th>{t(lang, "colErrors")}</th>
                                  <th>{t(lang, "colInputTokens")}</th>
                                  <th>{t(lang, "colOutputTokens")}</th>
                                </tr>
                              </thead>
                              <tbody>
                                {traceData.by_actor.map((a) => (
                                  <tr key={a.actor_id}>
                                    <td className="mono td-nowrap">{a.actor_id}</td>
                                    <td className="mono td-nowrap">{a.calls}</td>
                                    <td className="td-nowrap">
                                      <span className={`badge ${a.errors > 0 ? "b-red" : "b-green"}`}>
                                        {a.errors}
                                      </span>
                                    </td>
                                    <td className="mono td-nowrap">{a.input_tokens.toLocaleString()}</td>
                                    <td className="mono td-nowrap">{a.output_tokens.toLocaleString()}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}

                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                        <div className="stat-label">
                          {t(lang, "recentTraceTimeline")} ({filteredTraceRecent.length} /{" "}
                          {traceData.recent.length})
                        </div>
                        <div className="row" style={{ gap: 6 }}>
                          <input
                            className="input input-compact"
                            style={{ width: 170 }}
                            placeholder={`${t(lang, "search")}…`}
                            value={traceQuery}
                            onChange={(e) => setTraceQuery(e.target.value)}
                          />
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
                            <span className={`badge ${ev.kind === "llm_call" ? "b-cyan" : "b-violet"}`}>
                              {ev.kind === "llm_call" ? "LLM" : "TOOL"}
                            </span>
                            <span className="mono" style={{ color: "var(--text-dim)" }}>
                              {ev.actor_id || ev.actor}
                            </span>
                            {ev.kind === "llm_call" ? (
                              <span className="mono" style={{ flex: 1 }}>
                                {ev.model} · {ev.latency_ms ?? 0}ms · tok={ev.input_tokens ?? 0}/
                                {ev.output_tokens ?? 0} · tools=[{(ev.tool_calls || []).join(", ")}]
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
                                className="btn btn-sm"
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
                  {t(lang, "workspaceTitle")}
                  <div className="row" style={{ gap: 6 }}>
                    <input
                      className="input input-compact"
                      style={{ width: 170 }}
                      placeholder={t(lang, "filterFilesPlaceholder")}
                      value={wsFileQuery}
                      onChange={(e) => setWsFileQuery(e.target.value)}
                    />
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
                  </div>
                </h3>
                <div style={{ display: "grid", gridTemplateColumns: "270px 1fr", gap: 12 }}>
                  <div className="pre-box" style={{ maxHeight: 500 }}>
                    {filteredWsFiles.length === 0 ? (
                      <span style={{ color: "var(--text-muted)" }}>{t(lang, "noFilesYet")}</span>
                    ) : (
                      filteredWsFiles.map((f) => {
                        const fullPath = wsScope ? `${wsScope}/${f}` : f;
                        const active = wsPreview?.path === fullPath;
                        return (
                          <div key={f} style={{ marginBottom: 3 }}>
                            <a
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
                              {f}
                            </a>
                          </div>
                        );
                      })
                    )}
                  </div>
                  <div>
                    {wsPreview ? (
                      <>
                        <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                          <span className="mono" style={{ color: "var(--cyan)" }}>
                            {wsPreview.path}
                          </span>
                          <div className="row" style={{ gap: 6 }}>
                            {!wsScope && !wsEditing && (
                              <button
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
                                {lang === "zh" ? "编辑" : "Edit"}
                              </button>
                            )}
                            {!wsScope && wsEditing && (
                              <>
                                <button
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
                                  {t(lang, "save")}
                                </button>
                                <button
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
                              className="btn btn-sm"
                              onClick={() => {
                                navigator.clipboard
                                  ?.writeText(wsEditing ? wsEditText : wsPreview.content)
                                  .catch(() => {});
                                flashNotice(t(lang, "copied"));
                              }}
                            >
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
                  <div className="panel" style={{ borderColor: "rgba(56, 189, 248, 0.38)" }}>
                    <h3>
                      <span>
                        ✦ {t(lang, "sharedCognitionTitle").split("（")[0]} ·{" "}
                        <span style={{ color: "var(--cyan)" }}>🏢 {snap.program.name}</span>
                      </span>
                      {onOpenProgram && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onOpenProgram(snap.program!.id)}
                        >
                          {t(lang, "progTabCognition")} →
                        </button>
                      )}
                    </h3>
                    <div className="row" style={{ gap: 8 }}>
                      <span className="badge b-cyan">
                        {Object.keys(snap.program.targets).length} Scope
                      </span>
                      <span className="badge b-violet">
                        {Object.keys(snap.program.product_models).length} ProductModels
                      </span>
                      <span className="badge b-amber">
                        {Object.keys(snap.program.invariants).length} Invariants
                      </span>
                      <span className="badge b-green">
                        {Object.keys(snap.program.primitives).length} Shared Primitives
                      </span>
                      <span className="badge b-red">
                        {Object.keys(snap.program.dead_ends).length} Shared DeadEnds
                      </span>
                      <span className="badge b-muted">
                        {snap.program.source_cases.length} Mounted Cases
                      </span>
                    </div>
                  </div>
                )}

                {snap.stale_references.length > 0 && (
                  <div className="approval-banner">
                    <div>
                      <strong>
                        {t(lang, "staleDepsTitle")} ({snap.stale_references.length})
                      </strong>
                      : {t(lang, "staleDepsHint")}
                    </div>
                  </div>
                )}

                {/* Live Mission Goal Tree Manager */}
                <div className="panel">
                  <h3>
                    {t(lang, "goalsPanelTitle")} ({goals.length})
                    <span className="badge b-cyan">
                      {goals.filter((g) => g.status === "completed").length}/{goals.length}{" "}
                      {t(lang, "goalStatusCompleted")}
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
                          ↳ {g.id}
                        </option>
                      ))}
                    </select>
                    <div className="row" style={{ gap: 4, flex: "0 0 auto" }}>
                      <span style={{ fontSize: 11.5, color: "var(--text-dim)" }}>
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
                      style={{ height: 34 }}
                      onClick={() => void handleAddGoal()}
                    >
                      {t(lang, "addGoalBtn")}
                    </button>
                  </div>

                  {goalTreeRows.length === 0 ? (
                    <div className="empty">{t(lang, "noGoalsYet")}</div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      {goalTreeRows.map(({ goal: g, depth }) => {
                        const statusCls =
                          g.status === "completed"
                            ? "b-green"
                            : g.status === "in_progress"
                              ? "b-cyan"
                              : g.status === "abandoned"
                                ? "b-red"
                                : "b-muted";
                        const statusText =
                          g.status === "completed"
                            ? t(lang, "goalStatusCompleted")
                            : g.status === "in_progress"
                              ? t(lang, "goalStatusInProgress")
                              : g.status === "abandoned"
                                ? t(lang, "goalStatusAbandoned")
                                : t(lang, "goalStatusOpen");
                        return (
                          <div
                            key={g.id}
                            className="policy-item"
                            style={{
                              marginLeft: Math.min(depth, 5) * 18,
                              gap: 8,
                              flexWrap: "wrap",
                            }}
                          >
                            <div style={{ flex: "1 1 220px", minWidth: 0 }}>
                              <div className="row" style={{ gap: 6 }}>
                                {depth > 0 && (
                                  <span className="mono" style={{ color: "var(--text-muted)" }}>
                                    ↳
                                  </span>
                                )}
                                <span className={`badge ${statusCls}`}>{statusText}</span>
                                <span className="badge b-muted mono">P{g.priority}</span>
                                <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                                  {g.id}
                                </span>
                                {g.target && <span className="badge b-violet mono">{g.target}</span>}
                              </div>
                              <div style={{ marginTop: 4, fontSize: 13 }}>{g.title}</div>
                            </div>
                            <div className="row" style={{ gap: 4, flexWrap: "nowrap" }}>
                              {g.status !== "in_progress" && g.status !== "completed" && (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() => void handleSetGoalStatus(g, "in_progress")}
                                >
                                  ▶
                                </button>
                              )}
                              {g.status !== "completed" ? (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ok"
                                  onClick={() => void handleSetGoalStatus(g, "completed")}
                                >
                                  ✓
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() => void handleSetGoalStatus(g, "open")}
                                >
                                  ↺
                                </button>
                              )}
                              {g.status !== "abandoned" && (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger"
                                  onClick={() => void handleSetGoalStatus(g, "abandoned")}
                                >
                                  ✕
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
                    {t(lang, "biSearchTitle")}
                    <span className="badge b-violet">Gen-4 Search</span>
                  </h3>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                    <div>
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        {t(lang, "forwardPrims")} ({Object.keys(snap.state.primitives).length})
                      </div>
                      {Object.values(snap.state.primitives).length === 0 ? (
                        <div className="empty">{t(lang, "noPrimsYet")}</div>
                      ) : (
                        Object.values(snap.state.primitives).map((p) => (
                          <div key={p.id} className="chat-bubble" style={{ marginBottom: 6 }}>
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
                          <div key={g.id} className="chat-bubble" style={{ marginBottom: 6 }}>
                            <span
                              className={`badge ${
                                g.status === "bridged"
                                  ? "b-cyan"
                                  : g.status === "closed"
                                    ? "b-green"
                                    : "b-red"
                              }`}
                            >
                              {g.status}
                            </span>{" "}
                            <strong>{g.required_capability}</strong> — {g.description}
                            {g.bridged_by_primitive_ids?.length > 0 && (
                              <div className="muted mono" style={{ fontSize: 11, marginTop: 3 }}>
                                ⚡ bridged by: {g.bridged_by_primitive_ids.join(", ")}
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
                    {t(lang, "intentsTitle")} ({Object.keys(snap.state.intents).length})
                  </h3>
                  {Object.values(snap.state.intents).length === 0 ? (
                    <div className="empty">{t(lang, "noIntentsYet")}</div>
                  ) : (
                    <table>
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
                                <td>
                                  <span className="badge b-cyan">{i.kind}</span>{" "}
                                  <span className={`badge ${isT2 ? "b-amber" : "b-muted"}`}>
                                    {isT2 ? "T2" : "T1"}
                                  </span>
                                </td>
                                <td>
                                  <div>{i.title}</div>
                                  {i.outcome_summary && (
                                    <div
                                      className="muted"
                                      style={{ fontSize: 11, marginTop: 3, lineHeight: 1.35 }}
                                    >
                                      ↳ {i.outcome_summary}
                                    </div>
                                  )}
                                  {((i.depends_on_intent_ids?.length ?? 0) > 0 ||
                                    (i.required_capabilities?.length ?? 0) > 0 ||
                                    (i.source_primitive_ids?.length ?? 0) > 0) && (
                                    <div
                                      style={{
                                        display: "flex",
                                        flexWrap: "wrap",
                                        gap: 4,
                                        marginTop: 4,
                                      }}
                                    >
                                      {i.depends_on_intent_ids?.map((dep) => (
                                        <span key={dep} className="badge b-muted mono">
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
                                          ⚡{pid}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                  {(i.parent_intent_id ||
                                    i.lineage_capsule_hash ||
                                    i.parked_by_guard ||
                                    i.outcome_summary?.startsWith("[STALLGUARD]")) && (
                                    <div
                                      style={{
                                        display: "flex",
                                        flexWrap: "wrap",
                                        gap: 4,
                                        marginTop: 4,
                                      }}
                                    >
                                      {i.parent_intent_id && (
                                        <span
                                          className="badge b-cyan mono"
                                          title={t(lang, "lineageParentHint")}
                                        >
                                          ↳ {i.parent_intent_id}
                                        </span>
                                      )}
                                      {i.lineage_capsule_hash && (
                                        <button
                                          className="badge b-muted mono"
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
                                <td>
                                  <span
                                    className={`badge ${
                                      i.status === "completed"
                                        ? "b-green"
                                        : i.status === "claimed"
                                          ? "b-cyan"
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
                  )}
                </div>

                <div className="panel">
                  <h3>{t(lang, "modelsTitle")}</h3>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                    <div>
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        ProductModels ({Object.keys(snap.state.product_models).length}) & Invariants (
                        {Object.keys(snap.state.invariants).length})
                      </div>
                      {Object.values(snap.state.product_models).map((pm) => {
                        const cur = pm.versions[String(pm.current_version)];
                        return (
                          <div key={pm.id} className="chat-bubble" style={{ marginBottom: 8 }}>
                            <div>
                              <strong className="mono">
                                {pm.id}@v{pm.current_version}
                              </strong>{" "}
                              <span className="badge b-muted">{pm.target}</span>
                            </div>
                            {cur?.entries.map((e) => (
                              <div key={e.id} style={{ fontSize: 12, marginTop: 4 }}>
                                <span className="badge b-violet">{e.kind}</span> {e.statement}{" "}
                                <span style={{ color: "var(--text-muted)" }}>({e.basis})</span>
                              </div>
                            ))}
                          </div>
                        );
                      })}
                      {Object.values(snap.state.invariants).map((inv) => {
                        const cur = inv.versions[String(inv.current_version)];
                        return (
                          <div key={inv.id} className="chat-bubble" style={{ marginBottom: 6 }}>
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
                        <div key={h.id} className="chat-bubble" style={{ marginBottom: 6 }}>
                          <span className="badge b-cyan">{h.status}</span> <strong>{h.title}</strong>
                          <div style={{ fontSize: 12, color: "var(--text-dim)", marginTop: 3 }}>
                            {h.mechanism}
                          </div>
                        </div>
                      ))}
                      {Object.values(snap.state.crystallized_tools).map((tool) => (
                        <div key={tool.id} className="chat-bubble" style={{ marginBottom: 6 }}>
                          <span className="badge b-green">TOOL {tool.name}</span>{" "}
                          <span className="mono">tools/{tool.entrypoint}</span>
                          <div style={{ fontSize: 12, color: "var(--text-dim)" }}>
                            {tool.description}
                          </div>
                        </div>
                      ))}
                      {Object.values(snap.state.dead_ends).map((de) => (
                        <div key={de.fingerprint} className="chat-bubble" style={{ marginBottom: 6 }}>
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
                  {t(lang, "graphTitle")}
                  <span className="badge b-muted mono">
                    {snap.graph.nodes.length} nodes · {snap.graph.edges.length} edges
                  </span>
                </h3>
                <AttackGraph graph={snap.graph} lang={lang} />
              </div>
            )}

            {/* 6b. ENDPOINT COVERAGE LEDGER */}
            {tab === "endpoints" && (
              <div className="panel">
                <h3>
                  {t(lang, "endpointsTitle")}
                  <span className="badge b-muted mono">{snap.overview.endpoints_tracked ?? 0}</span>
                </h3>
                <EndpointLedger
                  caseId={caseId}
                  revision={snap.overview.revision}
                  lang={lang}
                  onOpenArtifact={(h) => void openArtifact(h)}
                />
              </div>
            )}

            {/* 7. FINDINGS & POC */}
            {tab === "findings" && (
              <div className="panel">
                <h3>
                  {t(lang, "findingsTitle")}
                  <div className="row">
                    {(activeFindings.length > 0 || Boolean(snap.curator_status?.running)) && (
                      <button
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
                                  ? "✨ 漏洞编审官 Curator 正在后台运行中，请查看下方实时编审进度条"
                                  : "✨ Curator is already running — check the live progress banner below"
                                : lang === "zh"
                                  ? "✨ 已通过 VIP 优先通道启动 Curator：毫秒级同源预归并 + 分批精修运行中"
                                  : "✨ Curator launched on VIP priority lane"
                            );
                          } catch (e) {
                            setError((e as Error).message);
                          } finally {
                            setCuratingFindings(false);
                          }
                        }}
                      >
                        {curatingFindings || snap.curator_status?.running
                          ? lang === "zh"
                            ? snap.curator_status && snap.curator_status.batches_total > 0
                              ? `✨ 编审运行中 (${snap.curator_status.batches_done}/${snap.curator_status.batches_total})…`
                              : "✨ 编审运行中…"
                            : snap.curator_status && snap.curator_status.batches_total > 0
                              ? `✨ Curating (${snap.curator_status.batches_done}/${snap.curator_status.batches_total})…`
                              : "✨ Curating…"
                          : lang === "zh"
                            ? "✨ AI 编审归纳与润色"
                            : "✨ AI Curate & Deduplicate"}
                      </button>
                    )}
                    {activeFindings.some((f) => f.status === "candidate") && (
                      <button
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
                        {verifyingAll
                          ? lang === "zh"
                            ? "⚡ 批量验证中…"
                            : "⚡ Verifying…"
                          : lang === "zh"
                            ? "⚡ 一键验证全部候选"
                            : "⚡ Verify All Candidates"}
                      </button>
                    )}
                    {rejectedFindings.length > 0 && (
                      <button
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
                    <button
                      type="button"
                      className={`filter-chip ${exportIncludeSecrets ? "active" : ""}`}
                      title={
                        lang === "zh"
                          ? "默认脱敏 Cookie/Bearer/密钥；开启后在导出报告中保留原始凭证"
                          : "Credentials are redacted by default; enable to include raw secrets in exported reports"
                      }
                      onClick={() => setExportIncludeSecrets((v) => !v)}
                    >
                      {lang === "zh" ? "含原始凭证" : "Include Secrets"}
                    </button>
                    {(["md", "json", "sarif"] as const).map((fmt) => (
                      <button
                        key={fmt}
                        className="btn btn-sm"
                        onClick={async () => {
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
                        }}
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
                      style={{
                        marginBottom: 14,
                        padding: "10px 14px",
                        borderRadius: 8,
                        border: snap.curator_status.running
                          ? "1px solid rgba(56, 189, 248, 0.45)"
                          : snap.curator_status.last_error
                            ? "1px solid rgba(245, 158, 11, 0.5)"
                            : "1px solid rgba(34, 197, 94, 0.38)",
                        background: snap.curator_status.running
                          ? "rgba(14, 116, 144, 0.14)"
                          : snap.curator_status.last_error
                            ? "rgba(120, 53, 15, 0.16)"
                            : "rgba(20, 83, 45, 0.14)",
                      }}
                    >
                      <div
                        className="row"
                        style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}
                      >
                        <div className="row" style={{ gap: 8 }}>
                          {snap.curator_status.running ? (
                            <span className="pulse-dot live" />
                          ) : snap.curator_status.last_error ? (
                            <span className="badge b-amber">⚠</span>
                          ) : (
                            <span className="badge b-green">✓</span>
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
                          <span style={{ color: "var(--text-dim)", fontSize: 12.5 }}>
                            {snap.curator_status.phase}
                          </span>
                        </div>
                        <div className="row" style={{ gap: 6 }}>
                          {snap.curator_status.batches_total > 0 && (
                            <span className="badge b-cyan mono">
                              {snap.curator_status.batches_done}/{snap.curator_status.batches_total}{" "}
                              {lang === "zh" ? "批" : "batches"}
                            </span>
                          )}
                          <span className="badge b-violet mono">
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
                        <div
                          style={{
                            marginTop: 8,
                            height: 5,
                            borderRadius: 999,
                            background: "rgba(255,255,255,0.08)",
                            overflow: "hidden",
                          }}
                        >
                          <div
                            style={{
                              height: "100%",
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
                              background: "var(--cyan)",
                              transition: "width 0.35s ease",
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
                            color: "var(--amber)",
                            wordBreak: "break-word",
                          }}
                        >
                          {snap.curator_status.last_error}
                        </div>
                      )}
                    </div>
                  )}

                {reportState && (
                  <div style={{ marginBottom: 14 }}>
                    <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                      <strong>
                        {t(lang, "exportReportPreview")} ({reportState.format.toUpperCase()})
                      </strong>
                      <div className="row">
                        <button
                          className="btn btn-sm"
                          onClick={() => {
                            navigator.clipboard?.writeText(reportState.text).catch(() => {});
                            flashNotice(t(lang, "copied"));
                          }}
                        >
                          {t(lang, "copy")}
                        </button>
                        <button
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
                          ↓ {t(lang, "download")}
                        </button>
                        <button className="btn btn-sm" onClick={() => setReportState(null)}>
                          {t(lang, "close")}
                        </button>
                      </div>
                    </div>
                    <div className="pre-box">{reportState.text}</div>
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
                        : findings;
                    const curIdx = navPool.findIndex((item) => item.id === focusedFinding.id);
                    const prevF = curIdx > 0 ? navPool[curIdx - 1] : null;
                    const nextF =
                      curIdx >= 0 && curIdx < navPool.length - 1 ? navPool[curIdx + 1] : null;
                    return (
                      <div>
                        <div
                          className="row"
                          style={{
                            justifyContent: "space-between",
                            marginBottom: 10,
                            flexWrap: "wrap",
                            gap: 8,
                          }}
                        >
                          <div className="row" style={{ gap: 8 }}>
                            <button
                              className="btn btn-sm"
                              onClick={() => selectFinding(null)}
                            >
                              ←{" "}
                              {lang === "zh"
                                ? `查看本案全部漏洞 (${findings.length})`
                                : `All Case Findings (${findings.length})`}
                            </button>
                            <span className="badge b-cyan mono">{focusedFinding.id}</span>
                            <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                              {focusedFinding.proposed_by} · r{focusedFinding.proposed_at_revision}
                            </span>
                          </div>
                          <div className="row" style={{ gap: 6 }}>
                            <button
                              className="btn btn-sm"
                              disabled={!prevF}
                              onClick={() => prevF && selectFinding(prevF.id)}
                            >
                              ← {lang === "zh" ? "上一条" : "Prev"}
                            </button>
                            {curIdx >= 0 && (
                              <span className="badge b-muted mono">
                                {curIdx + 1} / {navPool.length}
                              </span>
                            )}
                            <button
                              className="btn btn-sm"
                              disabled={!nextF}
                              onClick={() => nextF && selectFinding(nextF.id)}
                            >
                              {lang === "zh" ? "下一条" : "Next"} →
                            </button>
                          </div>
                        </div>

                        <div
                          className="panel"
                          style={{
                            background: "var(--bg-elev)",
                            border: "1px solid rgba(56, 189, 248, 0.45)",
                            boxShadow: "0 0 0 1px rgba(56, 189, 248, 0.12)",
                          }}
                        >
                          <h3>
                            <span>
                              <span
                                className={`badge ${
                                  focusedFinding.status === "signed"
                                    ? "b-green"
                                    : focusedFinding.status === "verified"
                                      ? "b-cyan"
                                      : focusedFinding.status === "rejected"
                                        ? "b-red"
                                        : "b-amber"
                                }`}
                              >
                                {focusedFinding.status.toUpperCase()}
                              </span>{" "}
                              <span className="badge b-red">
                                {focusedFinding.severity_candidate}
                              </span>{" "}
                              <span className="badge b-violet">{focusedFinding.class}</span>{" "}
                              {focusedFinding.cwe && (
                                <span className="badge b-muted mono">{focusedFinding.cwe}</span>
                              )}{" "}
                              {focusedFinding.title}
                              {focusedFinding.signoff?.merged_into && (
                                <span className="badge" style={{ marginLeft: 6 }}>
                                  {lang === "zh"
                                    ? `已并入 → ${focusedFinding.signoff.merged_into}`
                                    : `Merged → ${focusedFinding.signoff.merged_into}`}
                                </span>
                              )}
                            </span>
                            <div className="row">
                              <button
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
                                {verifyingIds[focusedFinding.id]
                                  ? t(lang, "running")
                                  : t(lang, "independentVerify")}
                              </button>
                              {(focusedFinding.status === "verified" ||
                                focusedFinding.status === "signed") && (
                                <button
                                  className="btn btn-sm"
                                  onClick={() =>
                                    void handlePublishFindingToPalace(focusedFinding)
                                  }
                                >
                                  {t(lang, "publishToPalace")}
                                </button>
                              )}
                              {focusedFinding.status === "verified" && (
                                <button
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
                                  {t(lang, "signFinding")}
                                </button>
                              )}
                              {focusedFinding.status !== "rejected" && (
                                <button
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
                                  {t(lang, "rejectFinding")}
                                </button>
                              )}
                            </div>
                          </h3>

                          <div style={{ margin: "10px 0" }}>
                            <strong>{t(lang, "labelTarget")}:</strong>{" "}
                            <span className="mono" style={{ color: "var(--cyan)" }}>
                              {focusedFinding.target}
                            </span>
                            {focusedFinding.root_cause_key && (
                              <span className="badge b-muted mono" style={{ marginLeft: 8 }}>
                                {focusedFinding.root_cause_key}
                              </span>
                            )}
                            {focusedFinding.appends_to && (
                              <span style={{ marginLeft: 8 }}>
                                <span className="badge b-amber">
                                  {lang === "zh"
                                    ? `待并入已签发主项 → ${focusedFinding.appends_to}`
                                    : `Pending append → ${focusedFinding.appends_to}`}
                                </span>{" "}
                                <button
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
                              </span>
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
                                  <div
                                    key={inst.id}
                                    style={{
                                      display: "flex",
                                      justifyContent: "space-between",
                                      alignItems: "center",
                                      gap: 8,
                                      padding: "6px 10px",
                                      borderRadius: 6,
                                      border: "1px solid var(--border)",
                                      background: "rgba(255,255,255,0.02)",
                                    }}
                                  >
                                    <div>
                                      <span
                                        className={`badge ${
                                          inst.status === "verified"
                                            ? "b-cyan"
                                            : inst.status === "falsified"
                                              ? "b-red"
                                              : "b-amber"
                                        }`}
                                      >
                                        {inst.status.toUpperCase()}
                                      </span>{" "}
                                      <span className="mono" style={{ color: "var(--cyan)" }}>
                                        {inst.location}
                                      </span>
                                      <span style={{ color: "var(--text-dim)", marginLeft: 8 }}>
                                        {inst.symptom}
                                      </span>
                                    </div>
                                    <button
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
                              {lang === "zh" ? "漏洞详情与复现分析" : "Vulnerability Details & Summary"}
                            </strong>
                            <div
                              style={{
                                whiteSpace: "pre-wrap",
                                lineHeight: 1.65,
                                color: "var(--text)",
                                background: "rgba(255,255,255,0.02)",
                                padding: "10px 12px",
                                borderRadius: 6,
                                border: "1px solid var(--border)",
                              }}
                            >
                              {focusedFinding.summary}
                            </div>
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
                                style={{
                                  whiteSpace: "pre-wrap",
                                  lineHeight: 1.6,
                                  color: "var(--text-dim)",
                                }}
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
                              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                                {focusedFinding.artifact_hashes.map((h) => (
                                  <button
                                    key={h}
                                    className="btn btn-sm"
                                    onClick={() => void openArtifact(h)}
                                  >
                                    📦 Artifact {h.slice(0, 10)}
                                  </button>
                                ))}
                              </div>
                            </div>
                          )}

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
                                  </span>{" "}
                                  <span className="mono">{v.verifier_id}</span>: {v.summary}
                                  {v.repair_hint && (
                                    <div style={{ color: "var(--amber)", marginTop: 2, marginLeft: 8 }}>
                                      ↳ repair_hint: {v.repair_hint}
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

                  return findings.length === 0 ? (
                    <div className="empty">{t(lang, "noFindingsYet")}</div>
                  ) : (
                    findings.map((f) => (
                      <div
                        key={f.id}
                        id={`finding-${f.id}`}
                        className="panel"
                        style={{ background: "var(--bg-elev)" }}
                      >
                        <h3>
                          <span
                            style={{ cursor: "pointer" }}
                            onClick={() => selectFinding(f.id)}
                            title={lang === "zh" ? "点击查看完整漏洞详情" : "Click to open finding detail"}
                          >
                            <span
                              className={`badge ${
                                f.status === "signed"
                                  ? "b-green"
                                  : f.status === "verified"
                                    ? "b-cyan"
                                    : f.status === "rejected"
                                      ? "b-red"
                                      : "b-amber"
                              }`}
                            >
                              {f.status.toUpperCase()}
                            </span>{" "}
                            <span className="badge b-red">{f.severity_candidate}</span>{" "}
                            <span className="badge b-violet">{f.class}</span> {f.title}
                            {f.signoff?.merged_into && (
                              <span className="badge" style={{ marginLeft: 6 }}>
                                {lang === "zh"
                                  ? `已并入 → ${f.signoff.merged_into}`
                                  : `Merged → ${f.signoff.merged_into}`}
                              </span>
                            )}
                          </span>
                          <div className="row">
                            <button
                              className="btn btn-sm"
                              onClick={() => selectFinding(f.id)}
                            >
                              {lang === "zh" ? "查看详情 →" : "Details →"}
                            </button>
                            <button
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
                              {verifyingIds[f.id]
                                ? t(lang, "running")
                                : t(lang, "independentVerify")}
                            </button>
                            {(f.status === "verified" || f.status === "signed") && (
                              <button
                                className="btn btn-sm"
                                onClick={() => void handlePublishFindingToPalace(f)}
                              >
                                {t(lang, "publishToPalace")}
                              </button>
                            )}
                            {f.status === "verified" && (
                              <button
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
                                {t(lang, "signFinding")}
                              </button>
                            )}
                            {f.status !== "rejected" && (
                              <button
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
                                {t(lang, "rejectFinding")}
                              </button>
                            )}
                          </div>
                        </h3>
                        <p style={{ margin: "6px 0" }}>
                          <strong>{t(lang, "labelTarget")}:</strong>{" "}
                          <span className="mono">{f.target}</span>{" "}
                          {f.cwe ? `· ${f.cwe}` : ""}
                        </p>
                        <p style={{ margin: "6px 0", color: "var(--text-dim)" }}>{f.summary}</p>
                        <p style={{ margin: "6px 0" }}>
                          <strong>{t(lang, "labelImpact")}:</strong> {f.impact}
                        </p>
                        {f.remediation && (
                          <p style={{ margin: "6px 0", color: "var(--text-dim)" }}>
                            <strong>{lang === "zh" ? "修复建议" : "Remediation"}:</strong>{" "}
                            {f.remediation}
                          </p>
                        )}
                        {f.artifact_hashes.length > 0 && (
                          <div className="row" style={{ marginTop: 6 }}>
                            {f.artifact_hashes.map((h) => (
                              <button
                                key={h}
                                className="btn btn-sm"
                                onClick={() => void openArtifact(h)}
                              >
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
                                </span>{" "}
                                <span className="mono">{v.verifier_id}</span>: {v.summary}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))
                  );
                })()}
              </div>
            )}

            {/* 8. APPROVALS, DYNAMIC TARGETS & POLICY EDITOR */}
            {tab === "approvals" && (
              <>
                <div className="panel">
                  <h3>
                    {t(lang, "approvalsTitle")} ({pendingApprovals.length})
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
                          <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                            <button
                              className="btn btn-sm btn-ok"
                              disabled={Boolean(approvingIds[req.id])}
                              onClick={() => void handleApprove(req.id, "once", req.summary)}
                            >
                              {t(lang, "approveOnce")}
                            </button>
                            {pat && (
                              <button
                                className="btn btn-sm btn-primary"
                                disabled={Boolean(approvingIds[req.id])}
                                title={pat}
                                onClick={() => void handleApprove(req.id, "pattern", req.summary)}
                              >
                                {`${t(lang, "approvePattern")} (${pat})`}
                              </button>
                            )}
                            <button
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
                    {t(lang, "discoveredAssetsTitle")} ({discoveredAssets.length})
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
                            ? "b-cyan"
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
                            style={{ alignItems: "flex-start", gap: 10, flexWrap: "wrap" }}
                          >
                            <div style={{ flex: "1 1 260px", minWidth: 0 }}>
                              <div className="row" style={{ gap: 6 }}>
                                <span className={`badge ${stCls}`}>{stLabel}</span>
                                <span className={`badge ${confCls}`}>{a.confidence}</span>
                                <span className="badge b-violet mono">{a.source}</span>
                                <span className="mono" style={{ color: "var(--cyan)", fontWeight: 600 }}>
                                  {formatTargetLabel(a.target)}
                                </span>
                              </div>
                              <div style={{ fontSize: 12, color: "var(--text-dim)", marginTop: 4 }}>
                                {a.attribution_evidence}
                              </div>
                              <div
                                className="mono"
                                style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 3 }}
                              >
                                seed={a.source_target_key} · by {a.discovered_by} (r{a.discovered_at_revision})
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
                                  {t(lang, "assetPromote")}
                                </button>
                              )}
                              {a.status !== "rejected" && (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger"
                                  onClick={() => void handleDecideAsset(a.id, false)}
                                >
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
                    {t(lang, "targetsManagerTitle")} ({Object.keys(snap.state.targets).length})
                  </h3>
                  <div className="row" style={{ marginBottom: 12, gap: 6 }}>
                    {Object.entries(snap.state.targets).map(([key, spec]) => (
                      <span key={key} className="target-pill mono">
                        <span className="badge b-cyan">{spec.kind}</span>
                        <span>{formatTargetLabel(spec)}</span>
                        {Object.keys(snap.state.targets).length > 1 && (
                          <button
                            type="button"
                            className="btn-ghost-xs"
                            title={t(lang, "remove")}
                            onClick={() => void handleRemoveTarget(key)}
                          >
                            ✕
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
                                ? "10.0.0.0/24"
                                : addTargetKind === "host_port"
                                  ? "10.0.0.5:8080"
                                  : "/path/to/target"
                      }
                    />
                    <button
                      className="btn btn-primary td-nowrap"
                      style={{ flex: "0 0 auto", height: 34 }}
                      onClick={() => void handleAddTarget()}
                    >
                      + {t(lang, "add")}
                    </button>
                  </div>
                  {addTargetKind === "organization" && (
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
                        gap: 8,
                        marginTop: 8,
                      }}
                    >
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
                </div>

                {/* Interactive Boundary Risk Policy Editor */}
                {policyDraft && (
                  <div className="panel">
                    <h3>
                      {t(lang, "policyEditorTitle")}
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
                          ⚡ {lang === "zh" ? "实战顺畅预设 (放行 POST/凭证)" : "SRC Smooth Preset"}
                        </button>
                        <button className="btn btn-primary btn-sm" onClick={() => void handleSavePolicy()}>
                          {t(lang, "savePolicy")}
                        </button>
                      </div>
                    </h3>
                    <div className="policy-grid">
                      {RISK_ACTION_CLASSES.map((cls) => (
                        <div key={cls} className="policy-item">
                          <span className="mono" style={{ fontSize: 12 }}>
                            {cls}
                          </span>
                          <select
                            className="select select-compact"
                            style={{ width: 120 }}
                            value={policyDraft.risk_rules[cls] || (cls === "osint_query" ? "auto" : "approve")}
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
                      <label
                        className={`toggle-chip ${
                          policyDraft.auto_promote_high_confidence_assets !== false ? "on" : ""
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={policyDraft.auto_promote_high_confidence_assets !== false}
                          onChange={(e) =>
                            updatePolicyDraft({
                              ...policyDraft,
                              auto_promote_high_confidence_assets: e.target.checked,
                            })
                          }
                        />
                        {t(lang, "autoPromoteAssetsLabel")}
                      </label>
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

                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "1fr 1fr",
                        gap: 12,
                        marginTop: 12,
                      }}
                    >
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
                              max_concurrent_workers: Math.max(1, Math.min(8, Number(e.target.value) || 1)),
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

                    <div className="form-field" style={{ marginTop: 12, marginBottom: 0 }}>
                      <label>
                        {lang === "zh"
                          ? "全局上游代理 / Burp / SOCKS5 (Upstream Proxy)"
                          : "Upstream Proxy (HTTP / HTTPS / SOCKS5)"}
                      </label>
                      <input
                        className="input mono"
                        type="text"
                        value={policyDraft.upstream_proxy ?? ""}
                        placeholder="http://127.0.0.1:8080 or socks5://127.0.0.1:1080"
                        onChange={(e) =>
                          updatePolicyDraft({
                            ...policyDraft,
                            upstream_proxy: e.target.value.trim() ? e.target.value.trim() : null,
                          })
                        }
                      />
                    </div>

                    {(policyDraft.approved_patterns.length > 0 || patternsEditedRef.current) && (
                      <div style={{ marginTop: 12 }}>
                        <div className="stat-label" style={{ marginBottom: 6 }}>
                          {t(lang, "approvedPatterns")} ({policyDraft.approved_patterns.length})
                        </div>
                        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                          {policyDraft.approved_patterns.map((pat) => (
                            <span key={pat} className="badge b-green mono">
                              {pat}
                              <button
                                type="button"
                                className="btn-ghost-xs"
                                style={{ marginLeft: 6 }}
                                title={t(lang, "remove")}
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
                                ✕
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
                        <span className="badge b-muted">{t(lang, "noActiveBans")}</span>
                      )}
                      <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                        {(policyDraft.deny_rules ?? [])
                          .filter((r) => r.active)
                          .map((r) => (
                            <span key={r.id} className="badge b-red mono" title={r.reason}>
                              {r.host ? `${r.host}${r.path_pattern}` : r.path_pattern}
                              <button
                                type="button"
                                className="btn-ghost-xs"
                                style={{ marginLeft: 6 }}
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
                          {t(lang, "addBan")}
                        </button>
                      </div>
                      <div style={{ opacity: 0.7, fontSize: 12, marginTop: 6 }}>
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
