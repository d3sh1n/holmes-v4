import type {
  AssetProgram,
  AssetProgramOverview,
  AssetProgramSnapshot,
  BoundaryPolicy,
  CaseSnapshot,
  DenyRule,
  EndpointCoverageView,
  CaseTraceReport,
  Finding,
  GlobalOverview,
  GlobalProxySettingsResponse,
  Goal,
  GoalStatus,
  McpServerConfig,
  MindPalaceHit,
  MissionMode,
  ProviderConfig,
  ProxyTestResponse,
  RepoZipUploadProgress,
  RepoZipUploadResult,
  RiskCoverageResponse,
  SandboxMode,
  TargetSpec,
  TrafficImportReport,
  TrafficSearchParams,
  TrafficSearchResult,
  UpstreamProxyConfig,
  WebIntelPolicy,
  WhiteboxCaseCoverage,
  EvolutionManifest,
  EvolutionSummaryResponse,
  EvolutionTuning,
  GlobalOperatorLanguage,
  GlobalOperatorSpec,
  TacticalPlaybookSpec,
  BrowserInteractResponse,
  BrowserRuntimeStatus,
  BrowserScreenshotPayload,
  BrowserSlotsResponse,
  AssetRecord,
  AssetGateConfig,
  BatchInventoryDecisionResponse,
  CreateProgramResponse,
  DeclaredShellTool,
  DeclaredShellToolStatus,
  DiscoveryAiMode,
  DiscoveryDiffResponse,
  DiscoveryRunProfile,
  DiscoverySchedule,
  DiscoveryTriageJobStatus,
  DiscoveryTriageReport,
  ExternalDiscoverySourcesView,
  ExternalIntelImportReport,
  LaunchDiscoveryScanResponse,
  LocalToolchainStatus,
  OverlapPolicy,
  ProgramDiscoverySnapshot,
  ReviewFlag,
  ScopeSentryStatusView,
  ScopeSentrySyncReport,
  StartDiscoveryResponse,
  ToolInstallTask,
  ToolchainDoctorReport,
  WordlistTier,
} from "./types";

const TOKEN_STORAGE_KEY = "holmes_v4_token";

/** Default maximum `.zip` upload size matching backend `DEFAULT_MAX_UPLOAD_ZIP_BYTES` (5 GiB). */
export const MAX_REPO_ZIP_BYTES = 5 * 1024 * 1024 * 1024;

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(val)} ${units[idx]}` : `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function getStoredToken(): string {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
}

export function setStoredToken(token: string): void {
  if (token) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export function downloadTextFile(filename: string, content: string, mime = "text/plain;charset=utf-8"): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (init?.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const resp = await fetch(path, { ...init, headers });
  if (resp.status === 401) {
    setStoredToken("");
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("holmes:unauthorized"));
    }
    throw new Error("UNAUTHORIZED");
  }
  if (!resp.ok) {
    const text = await resp.text();
    let errMsg = text;
    try {
      const parsed = JSON.parse(text) as { error?: string };
      if (parsed && typeof parsed.error === "string" && parsed.error.trim()) {
        errMsg = parsed.error;
      }
    } catch {
      // non-JSON response body
    }
    throw new Error(errMsg || `HTTP ${resp.status}`);
  }
  const ct = resp.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return (await resp.json()) as T;
  }
  return (await resp.text()) as unknown as T;
}

function uploadMultipart<T>(
  path: string,
  formData: FormData,
  opts?: {
    onProgress?: (progress: RepoZipUploadProgress) => void;
    signal?: AbortSignal;
    totalHint?: number;
  }
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    if (opts?.signal?.aborted) {
      reject(new DOMException("Upload cancelled", "AbortError"));
      return;
    }
    const xhr = new XMLHttpRequest();
    xhr.open("POST", path, true);
    xhr.timeout = 0;
    const token = getStoredToken();
    if (token) {
      xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    }
    let lastTotal = opts?.totalHint ?? 0;

    const cleanup = () => {
      if (opts?.signal) {
        opts.signal.removeEventListener("abort", onAbort);
      }
    };
    const onAbort = () => {
      xhr.abort();
    };
    if (opts?.signal) {
      opts.signal.addEventListener("abort", onAbort, { once: true });
    }

    xhr.upload.onprogress = (ev) => {
      const total = ev.lengthComputable && ev.total > 0 ? ev.total : lastTotal;
      if (total > 0) lastTotal = total;
      const percent = total > 0 ? Math.min(100, Math.round((ev.loaded / total) * 100)) : null;
      opts?.onProgress?.({ loaded: ev.loaded, total, percent, phase: "uploading" });
    };
    xhr.upload.onload = () => {
      opts?.onProgress?.({ loaded: lastTotal, total: lastTotal, percent: 100, phase: "extracting" });
    };
    xhr.onabort = () => {
      cleanup();
      reject(new DOMException("Upload cancelled", "AbortError"));
    };
    xhr.onerror = () => {
      cleanup();
      reject(new Error("Network error while uploading ZIP archive"));
    };
    xhr.onload = () => {
      cleanup();
      if (xhr.status === 401) {
        setStoredToken("");
        if (typeof window !== "undefined") {
          window.dispatchEvent(new CustomEvent("holmes:unauthorized"));
        }
        reject(new Error("UNAUTHORIZED"));
        return;
      }
      const text = xhr.responseText || "";
      if (xhr.status < 200 || xhr.status >= 300) {
        let errMsg = text;
        try {
          const parsed = JSON.parse(text) as { error?: string };
          if (parsed && typeof parsed.error === "string" && parsed.error.trim()) {
            errMsg = parsed.error;
          }
        } catch {
          // non-JSON response body
        }
        reject(new Error(errMsg || `HTTP ${xhr.status}`));
        return;
      }
      try {
        resolve(JSON.parse(text) as T);
      } catch {
        reject(new Error("Invalid JSON response from upload endpoint"));
      }
    };
    xhr.send(formData);
  });
}

export const api = {
  overview: () => request<GlobalOverview>("/api/overview"),

  listPrograms: () => request<{ programs: AssetProgramOverview[] }>("/api/programs"),

  createProgram: (payload: {
    id?: string;
    name: string;
    description?: string;
    targets: TargetSpec[];
    auto_promote_high_confidence_assets?: boolean;
    osint_allowed_hosts?: string[];
    web_intel?: WebIntelPolicy;
    ignore_risk_approvals?: boolean;
    auto_start_discovery?: boolean;
    discovery_provider_id?: string;
    discovery_model?: string;
    discovery_max_tool_calls?: number;
    discovery_auto_scan_verified_live?: boolean;
  }) =>
    request<CreateProgramResponse>("/api/programs", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getProgram: (programId: string) =>
    request<AssetProgramSnapshot>(`/api/programs/${encodeURIComponent(programId)}`),

  patchProgram: (
    programId: string,
    payload: {
      name: string;
      description?: string;
      targets: TargetSpec[];
      auto_promote_high_confidence_assets?: boolean;
      osint_allowed_hosts?: string[];
      web_intel?: WebIntelPolicy;
      ignore_risk_approvals?: boolean;
    }
  ) =>
    request<AssetProgram>(`/api/programs/${encodeURIComponent(programId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  deleteProgram: (programId: string, deleteCases = false) =>
    request<{ deleted: boolean; program_id: string }>(
      `/api/programs/${encodeURIComponent(programId)}?delete_cases=${deleteCases ? "true" : "false"}`,
      { method: "DELETE" }
    ),

  updateProgramTargets: (programId: string, add: TargetSpec[], remove_keys: string[]) =>
    request<AssetProgram>(`/api/programs/${encodeURIComponent(programId)}/targets`, {
      method: "POST",
      body: JSON.stringify({ add, remove_keys }),
    }),

  decideProgramAsset: (programId: string, assetId: string, approve: boolean, reason: string) =>
    request<AssetProgram>(
      `/api/programs/${encodeURIComponent(programId)}/assets/${encodeURIComponent(assetId)}/decision`,
      {
        method: "POST",
        body: JSON.stringify({ approve, reason }),
      }
    ),

  writeProgramSharedFile: (
    programId: string,
    filename: "RECON_STATE.md" | "auth_profiles.json",
    content: string,
    replace = false,
    opts?: { baseContent?: string; deleteRole?: string }
  ) =>
    request<{ ok: boolean; filename: string }>(
      `/api/programs/${encodeURIComponent(programId)}/shared/file`,
      {
        method: "POST",
        body: JSON.stringify({
          filename,
          content,
          replace,
          base_content: opts?.baseContent,
          delete_role: opts?.deleteRole,
        }),
      }
    ),

  bindCaseProgram: (caseId: string, program_id: string, focus_targets: string[] = []) =>
    request<{ ok: boolean; program_id: string }>(
      `/api/cases/${encodeURIComponent(caseId)}/program`,
      {
        method: "POST",
        body: JSON.stringify({ program_id, focus_targets }),
      }
    ),

  createCase: (payload: {
    case_id?: string;
    program_id?: string;
    program_name?: string;
    focus_target_keys?: string[];
    objective: string;
    targets?: TargetSpec[];
    sandbox: SandboxMode;
    max_concurrent_workers?: number;
    rate_limit_ms?: number | null;
    auto_promote_high_confidence_assets?: boolean;
    osint_allowed_hosts?: string[];
    web_intel?: WebIntelPolicy;
    ignore_risk_approvals?: boolean;
    mission_mode?: MissionMode;
    enable_sandbox_proxy?: boolean;
    isolate_case_scope?: boolean;
    initial_goals?: Array<{
      id?: string;
      parent_id?: string;
      title: string;
      target?: string;
      priority?: number;
    }>;
  }) =>
    request<{ case_id: string; program_id: string; isolate_case_scope?: boolean }>("/api/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getCase: (id: string) => request<CaseSnapshot>(`/api/cases/${encodeURIComponent(id)}`),

  deleteCase: (id: string) =>
    request<{ deleted: boolean; case_id: string }>(`/api/cases/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  getTrace: (id: string) => request<CaseTraceReport>(`/api/cases/${encodeURIComponent(id)}/trace`),

  getEndpoints: (id: string, query?: string) =>
    request<EndpointCoverageView>(
      `/api/cases/${encodeURIComponent(id)}/endpoints${query ? `?${query}` : ""}`,
    ),

  searchTraffic: (caseId: string, params?: TrafficSearchParams) => {
    const qs = new URLSearchParams();
    if (params) {
      if (params.origin) qs.set("origin", params.origin);
      if (params.path_template) qs.set("path_template", params.path_template);
      if (params.method) qs.set("method", params.method);
      if (params.status !== undefined) qs.set("status", String(params.status));
      if (params.role) qs.set("role", params.role);
      if (params.min_resp_len !== undefined) qs.set("min_resp_len", String(params.min_resp_len));
      if (params.max_resp_len !== undefined) qs.set("max_resp_len", String(params.max_resp_len));
      if (params.header_name) qs.set("header_name", params.header_name);
      if (params.param_name) qs.set("param_name", params.param_name);
      if (params.body_contains) qs.set("body_contains", params.body_contains);
      if (params.on_wire !== undefined) qs.set("on_wire", params.on_wire ? "1" : "0");
      if (params.limit !== undefined) qs.set("limit", String(params.limit));
      if (params.offset !== undefined) qs.set("offset", String(params.offset));
    }
    const queryStr = qs.toString();
    return request<TrafficSearchResult>(
      `/api/cases/${encodeURIComponent(caseId)}/traffic${queryStr ? `?${queryStr}` : ""}`
    );
  },

  importTraffic: (
    caseId: string,
    payload: { har: unknown; strict?: boolean; source_label?: string }
  ) =>
    request<TrafficImportReport>(`/api/cases/${encodeURIComponent(caseId)}/traffic/import`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getRiskCoverage: (caseId: string, origin?: string) => {
    const qs = origin ? `?origin=${encodeURIComponent(origin)}` : "";
    return request<RiskCoverageResponse>(
      `/api/cases/${encodeURIComponent(caseId)}/risk-coverage${qs}`
    );
  },

  getWhiteboxCoverage: (caseId: string) =>
    request<WhiteboxCaseCoverage>(
      `/api/cases/${encodeURIComponent(caseId)}/whitebox-coverage`
    ),

  getArtifact: (caseId: string, hash: string) =>
    request<{ hash: string; byte_len?: number; content: string; truncated: boolean; envelope?: unknown }>(
      `/api/cases/${encodeURIComponent(caseId)}/artifacts/${encodeURIComponent(hash)}`
    ),

  listWorkspace: (caseId: string, path?: string) => {
    const qs = path ? `?path=${encodeURIComponent(path)}` : "";
    return request<{ files: string[] }>(`/api/cases/${encodeURIComponent(caseId)}/workspace${qs}`);
  },

  readWorkspaceFile: (caseId: string, path: string) =>
    request<{ path: string; content: string; byte_len?: number; truncated?: boolean; binary?: boolean }>(
      `/api/cases/${encodeURIComponent(caseId)}/workspace/file?path=${encodeURIComponent(path)}`
    ),

  writeWorkspaceFile: (
    caseId: string,
    path: string,
    content: string,
    append = false,
    replace = false,
    opts?: { baseContent?: string; deleteRole?: string }
  ) =>
    request<{ path: string; artifact_hash: string; bytes: number }>(
      `/api/cases/${encodeURIComponent(caseId)}/workspace/file`,
      {
        method: "POST",
        body: JSON.stringify({
          path,
          content,
          append,
          replace,
          base_content: opts?.baseContent,
          delete_role: opts?.deleteRole,
        }),
      }
    ),

  runShell: (caseId: string, command: string, args: string[]) =>
    request<{
      execution_id: string;
      exit_code?: number;
      stdout_preview: string;
      stderr_preview: string;
      artifact_hash: string;
    }>(`/api/cases/${encodeURIComponent(caseId)}/shell`, {
      method: "POST",
      body: JSON.stringify({ command, args }),
    }),

  replayHttp: (
    caseId: string,
    payload: {
      method: string;
      url: string;
      headers?: Record<string, string>;
      body?: string | null;
      follow_redirects?: boolean;
    }
  ) =>
    request<{
      execution_id: string;
      status: number;
      headers: Record<string, string>;
      set_cookies: string[];
      body_preview: string;
      artifact_hash: string;
      duration_ms: number;
    }>(`/api/cases/${encodeURIComponent(caseId)}/http`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  startMission: (
    caseId: string,
    opts: {
      provider_id?: string;
      mission_mode?: MissionMode;
      max_concurrent_workers?: number;
      enable_sandbox_proxy?: boolean;
      enable_swarm?: boolean;
      enable_strategist?: boolean;
      enable_proxy?: boolean;
    }
  ) =>
    request<{ started: boolean; hot_scaled?: boolean; worker_count?: number }>(
      `/api/cases/${encodeURIComponent(caseId)}/mission/start`,
      {
        method: "POST",
        body: JSON.stringify(opts),
      }
    ),

  scaleMission: (caseId: string, max_concurrent_workers: number) =>
    request<{
      scaled: boolean;
      live_resized: boolean;
      worker_count: number;
      active_worker_slots?: number;
    }>(`/api/cases/${encodeURIComponent(caseId)}/mission/scale`, {
      method: "PATCH",
      body: JSON.stringify({ max_concurrent_workers }),
    }),

  stopMission: (caseId: string) =>
    request<{ stopped: boolean }>(`/api/cases/${encodeURIComponent(caseId)}/mission/stop`, {
      method: "POST",
    }),

  sendChat: (caseId: string, content: string, steering = false) =>
    request<{ ok: boolean }>(`/api/cases/${encodeURIComponent(caseId)}/chat`, {
      method: "POST",
      body: JSON.stringify({ content, steering }),
    }),

  sendHint: (caseId: string, target: string | null, content: string) =>
    request<{ ok: boolean }>(`/api/cases/${encodeURIComponent(caseId)}/hint`, {
      method: "POST",
      body: JSON.stringify({ target, content }),
    }),

  controlCase: (caseId: string, action: "pause" | "resume" | "stop" | "reopen", reason: string) =>
    request<{ revision: number }>(`/api/cases/${encodeURIComponent(caseId)}/control`, {
      method: "POST",
      body: JSON.stringify({ action, reason }),
    }),

  updateTargets: (
    caseId: string,
    expected_revision: number,
    add: TargetSpec[],
    remove_keys: string[],
    reason: string
  ) =>
    request<{ revision: number }>(`/api/cases/${encodeURIComponent(caseId)}/targets`, {
      method: "POST",
      body: JSON.stringify({ expected_revision, add, remove_keys, reason }),
    }),

  uploadCaseRepoZip: (
    caseId: string,
    opts: {
      file: File;
      id?: string;
      commit?: string;
      bound_web_origin?: string;
      unwrap_single_root?: boolean;
      reason?: string;
      password?: string;
      onProgress?: (progress: RepoZipUploadProgress) => void;
      signal?: AbortSignal;
    }
  ) => {
    const fd = new FormData();
    // Place metadata fields before `file` so the server validates them before streaming up to 5 GiB.
    if (opts.id && opts.id.trim()) fd.append("id", opts.id.trim());
    if (opts.commit && opts.commit.trim()) fd.append("commit", opts.commit.trim());
    if (opts.bound_web_origin && opts.bound_web_origin.trim()) {
      fd.append("bound_web_origin", opts.bound_web_origin.trim());
    }
    if (opts.unwrap_single_root !== undefined) {
      fd.append("unwrap_single_root", opts.unwrap_single_root ? "true" : "false");
    }
    if (opts.reason && opts.reason.trim()) fd.append("reason", opts.reason.trim());
    if (opts.password) fd.append("password", opts.password);
    fd.append("file", opts.file, opts.file.name);
    return uploadMultipart<RepoZipUploadResult>(
      `/api/cases/${encodeURIComponent(caseId)}/targets/upload-repo`,
      fd,
      { onProgress: opts.onProgress, signal: opts.signal, totalHint: opts.file.size }
    );
  },

  createCaseFromRepoZip: (opts: {
    files: Array<{
      file: File;
      id?: string;
      commit?: string;
      bound_web_origin?: string;
      unwrap_single_root?: boolean;
      password?: string;
    }>;
    password?: string;
    metadata: {
      case_id?: string;
      program_id?: string;
      program_name?: string;
      focus_target_keys?: string[];
      objective?: string;
      targets?: TargetSpec[];
      sandbox?: SandboxMode;
      max_concurrent_workers?: number;
      rate_limit_ms?: number | null;
      auto_promote_high_confidence_assets?: boolean;
      osint_allowed_hosts?: string[];
      web_intel?: WebIntelPolicy;
      ignore_risk_approvals?: boolean;
      mission_mode?: MissionMode;
      enable_sandbox_proxy?: boolean;
      isolate_case_scope?: boolean;
      initial_goals?: Array<{
        id?: string;
        parent_id?: string;
        title: string;
        target?: string;
        priority?: number;
      }>;
    };
    onProgress?: (progress: RepoZipUploadProgress) => void;
    signal?: AbortSignal;
  }) => {
    const fd = new FormData();
    fd.append("metadata", JSON.stringify(opts.metadata));
    if (opts.password) fd.append("password", opts.password);
    const repoMeta = opts.files.map((item) => ({
      ...(item.id ? { id: item.id } : {}),
      ...(item.commit ? { commit: item.commit } : {}),
      ...(item.bound_web_origin ? { bound_web_origin: item.bound_web_origin } : {}),
      ...(item.unwrap_single_root !== undefined
        ? { unwrap_single_root: item.unwrap_single_root }
        : {}),
      ...(item.password ? { password: item.password } : {}),
    }));
    if (repoMeta.some((m) => Object.keys(m).length > 0)) {
      fd.append("repo_meta", JSON.stringify(repoMeta));
    }
    let totalHint = 0;
    for (const item of opts.files) {
      totalHint += item.file.size;
      fd.append("files", item.file, item.file.name);
    }
    return uploadMultipart<{
      case_id: string;
      program_id: string;
      isolate_case_scope?: boolean;
      revision?: number;
      uploads: RepoZipUploadResult[];
    }>("/api/cases/from-repo-zip", fd, {
      onProgress: opts.onProgress,
      signal: opts.signal,
      totalHint,
    });
  },

  updatePolicy: (
    caseId: string,
    expected_revision: number,
    policy: BoundaryPolicy,
    reason: string,
    replace_approved_patterns = false,
    base_policy?: BoundaryPolicy
  ) =>
    request<{ revision: number; auto_approved_count?: number }>(
      `/api/cases/${encodeURIComponent(caseId)}/policy`,
      {
      method: "PATCH",
      body: JSON.stringify({
        expected_revision,
        policy,
        reason,
        replace_approved_patterns,
        base_policy,
      }),
    }),

  isolateCaseScope: (
    caseId: string,
    payload?: {
      isolate_case_scope?: boolean;
      retract_to_focus_targets?: boolean;
      retain_target_keys?: string[];
      reason?: string;
    }
  ) =>
    request<{
      ok: boolean;
      case_id: string;
      revision: number;
      isolate_case_scope: boolean;
      retained_target_keys: string[];
      removed_target_keys: string[];
      deferred_intent_ids: string[];
      container_note: string;
    }>(`/api/cases/${encodeURIComponent(caseId)}/scope/isolate`, {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),

  /** Operator hard ban: the runtime refuses every request to `path_pattern` (Verifier replays included). */
  addBan: (
    caseId: string,
    payload: { path_pattern: string; host?: string; reason?: string }
  ) =>
    request<{ revision: number; rule: DenyRule }>(
      `/api/cases/${encodeURIComponent(caseId)}/bans`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  liftBan: (caseId: string, ruleId: string) =>
    request<{ revision: number }>(
      `/api/cases/${encodeURIComponent(caseId)}/bans/${encodeURIComponent(ruleId)}`,
      { method: "DELETE" }
    ),

  upsertGoal: (
    caseId: string,
    payload: {
      id?: string;
      parent_id?: string;
      title: string;
      target?: string;
      status?: GoalStatus;
      assigned_to?: string;
      priority?: number;
    }
  ) =>
    request<{ revision: number; goal?: Goal }>(`/api/cases/${encodeURIComponent(caseId)}/goals`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  decideDiscoveredAsset: (
    caseId: string,
    assetId: string,
    expected_revision: number,
    approve: boolean,
    reason: string
  ) =>
    request<{ revision: number }>(
      `/api/cases/${encodeURIComponent(caseId)}/assets/${encodeURIComponent(assetId)}/decision`,
      {
        method: "POST",
        body: JSON.stringify({ expected_revision, approve, reason }),
      }
    ),

  resolveApproval: (
    caseId: string,
    reqId: string,
    expected_revision: number,
    decision:
      | { decision: "approved_once" }
      | { decision: "approved_pattern"; pattern: string }
      | { decision: "denied"; reason: string },
    operator_note?: string
  ) =>
    request<{ revision: number }>(
      `/api/cases/${encodeURIComponent(caseId)}/approvals/${encodeURIComponent(reqId)}`,
      {
        method: "POST",
        body: JSON.stringify({ expected_revision, decision, operator_note }),
      }
    ),

  getOperatorActions: (caseId: string) =>
    request<import("./types").OperatorActionsListResponse>(
      `/api/cases/${encodeURIComponent(caseId)}/operator-actions`
    ),

  submitOperatorAction: (
    caseId: string,
    actionId: string,
    payload: import("./types").SubmitOperatorActionPayload
  ) =>
    request<{
      ok: boolean;
      revision: number;
      pending_count: number;
      verified_sync?: boolean | null;
      cookie_slim_warning?: string | null;
      item?: import("./types").OperatorActionItem;
    }>(
      `/api/cases/${encodeURIComponent(caseId)}/operator-actions/${encodeURIComponent(actionId)}/submit`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),

  reverifyOperatorAction: (caseId: string, actionId: string) =>
    request<{
      ok: boolean;
      revision: number;
      pending_count: number;
      verified_sync?: boolean | null;
      item?: import("./types").OperatorActionItem;
    }>(
      `/api/cases/${encodeURIComponent(caseId)}/operator-actions/${encodeURIComponent(actionId)}/reverify`,
      {
        method: "POST",
        body: JSON.stringify({}),
      }
    ),

  declineOperatorAction: (caseId: string, actionId: string, reason?: string) =>
    request<{
      ok: boolean;
      revision: number;
      pending_count: number;
      item?: import("./types").OperatorActionItem;
    }>(
      `/api/cases/${encodeURIComponent(caseId)}/operator-actions/${encodeURIComponent(actionId)}/decline`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      }
    ),

  reopenOperatorAction: (caseId: string, actionId: string, reason?: string) =>
    request<{
      ok: boolean;
      revision: number;
      pending_count: number;
      item?: import("./types").OperatorActionItem;
    }>(
      `/api/cases/${encodeURIComponent(caseId)}/operator-actions/${encodeURIComponent(actionId)}/reopen`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      }
    ),

  verifyFinding: (caseId: string, findingId: string) =>
    request<{ outcome: string; summary: string }>(
      `/api/cases/${encodeURIComponent(caseId)}/findings/${encodeURIComponent(findingId)}/verify`,
      { method: "POST" }
    ),

  curateFindings: (caseId: string, payload?: { provider_id?: string; focus?: string; async_mode?: boolean }) =>
    request<{ dispatched?: boolean; actor?: string; updated_count?: number; merged_count?: number }>(
      `/api/cases/${encodeURIComponent(caseId)}/findings/curate`,
      {
        method: "POST",
        body: JSON.stringify(payload ?? { async_mode: true }),
      }
    ),

  signFinding: (
    caseId: string,
    findingId: string,
    expected_revision: number,
    approved: boolean,
    reason: string
  ) =>
    request<{
      revision: number;
      mind_palace_published?: boolean;
      mind_palace_warning?: string | null;
    }>(
      `/api/cases/${encodeURIComponent(caseId)}/findings/${encodeURIComponent(findingId)}/sign`,
      {
        method: "POST",
        body: JSON.stringify({ expected_revision, approved, reason }),
      }
    ),

  detachFindingInstance: (
    caseId: string,
    findingId: string,
    instanceId: string,
    expected_revision?: number
  ) =>
    request<{
      revision: number;
      finding_id: string;
      detached_instance_id: string;
      new_finding_id: string;
    }>(
      `/api/cases/${encodeURIComponent(caseId)}/findings/${encodeURIComponent(findingId)}/instances/${encodeURIComponent(instanceId)}/detach`,
      {
        method: "POST",
        body: JSON.stringify({ expected_revision }),
      }
    ),

  confirmFindingAppend: (caseId: string, findingId: string) =>
    request<{ revision: number; merged_into: string }>(
      `/api/cases/${encodeURIComponent(caseId)}/findings/${encodeURIComponent(findingId)}/confirm-append`,
      { method: "POST", body: JSON.stringify({}) }
    ),

  exportReport: (
    caseId: string,
    format: "md" | "json" | "sarif",
    opts?: { includeSecrets?: boolean; includeRejected?: boolean }
  ) => {
    const params = new URLSearchParams({ format });
    if (opts?.includeSecrets) params.set("include_secrets", "1");
    if (opts?.includeRejected) params.set("include_rejected", "1");
    return request<string>(`/api/cases/${encodeURIComponent(caseId)}/report?${params.toString()}`);
  },

  exportProgramReport: (
    programId: string,
    format: "md" | "json",
    opts?: { includeSecrets?: boolean; includeRejected?: boolean }
  ) => {
    const params = new URLSearchParams({ format });
    if (opts?.includeSecrets) params.set("include_secrets", "1");
    if (opts?.includeRejected) params.set("include_rejected", "1");
    return request<string>(
      `/api/programs/${encodeURIComponent(programId)}/report?${params.toString()}`
    );
  },

  allFindings: () => request<Array<{ case_id: string; finding: Finding }>>("/api/findings"),

  listMindPalace: (text?: string) => {
    const qs = text ? `?text=${encodeURIComponent(text)}` : "";
    return request<{ hits: MindPalaceHit[] }>(`/api/mind-palace${qs}`);
  },

  publishMindPalace: (payload: {
    id: string;
    title: string;
    class: string;
    mechanism: string;
    invariant_pattern: string;
    verification_hint: string;
    tags: string[];
    source_case_id: string;
    ttl_days: number;
  }) =>
    request<MindPalaceHit>("/api/mind-palace", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  revokeMindPalace: (entryId: string) =>
    request<MindPalaceHit>(`/api/mind-palace/${encodeURIComponent(entryId)}/revoke`, {
      method: "POST",
    }),

  listProviders: () => request<{ providers: ProviderConfig[] }>("/api/settings/providers"),

  saveProvider: (cfg: ProviderConfig, createOnly = false) =>
    request<{ ok: boolean }>(`/api/settings/providers${createOnly ? "?create=1" : ""}`, {
      method: "POST",
      body: JSON.stringify(cfg),
    }),

  testProvider: (cfg: Omit<ProviderConfig, "id"> & { id?: string }) =>
    request<{
      ok: boolean;
      latency_ms: number;
      model: string;
      reply_preview?: string;
      error?: string;
    }>("/api/settings/providers/test", {
      method: "POST",
      body: JSON.stringify(cfg),
    }),

  deleteProvider: (providerId: string) =>
    request<{ deleted: boolean }>(`/api/settings/providers/${encodeURIComponent(providerId)}`, {
      method: "DELETE",
    }),

  listMcp: () =>
    request<{ servers: McpServerConfig[]; tools: Array<{ server: string; name: string; description: string }> }>(
      "/api/settings/mcp"
    ),

  addMcp: (cfg: McpServerConfig) =>
    request<{ connected_tools: number }>("/api/settings/mcp", {
      method: "POST",
      body: JSON.stringify(cfg),
    }),

  deleteMcp: (serverName: string) =>
    request<{ deleted: boolean }>(`/api/settings/mcp/${encodeURIComponent(serverName)}`, {
      method: "DELETE",
    }),

  getGlobalProxy: () => request<GlobalProxySettingsResponse>("/api/settings/proxy"),

  saveGlobalProxy: (config: UpstreamProxyConfig | null) =>
    request<GlobalProxySettingsResponse>("/api/settings/proxy", {
      method: "PUT",
      body: JSON.stringify({ config }),
    }),

  testProxy: (payload: {
    config?: UpstreamProxyConfig | null;
    test_url?: string;
    case_id?: string;
  }) =>
    request<ProxyTestResponse>("/api/settings/proxy/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getEvolution: () => request<EvolutionSummaryResponse>("/api/evolution"),

  saveEvolutionTuning: (tuning: EvolutionTuning) =>
    request<{ ok: boolean; tuning: EvolutionTuning; manifest: EvolutionManifest }>(
      "/api/evolution/tuning",
      {
        method: "PUT",
        body: JSON.stringify(tuning),
      }
    ),

  saveEvolutionPlaybook: (id: string, spec: Omit<TacticalPlaybookSpec, "id">) =>
    request<{ ok: boolean; playbook: TacticalPlaybookSpec; manifest: EvolutionManifest }>(
      `/api/evolution/playbooks/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(spec),
      }
    ),

  createEvolutionOperator: (payload: {
    id?: string;
    nomination_id?: string;
    language?: GlobalOperatorLanguage;
    description: string;
    enforced_action_class?: "local_analysis" | "network_read";
    script?: string;
    source_case_id?: string;
  }) =>
    request<{ ok: boolean; operator: GlobalOperatorSpec; manifest: EvolutionManifest }>(
      "/api/evolution/operators",
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),

  toggleEvolutionOperator: (id: string, enabled: boolean) =>
    request<{ ok: boolean; operator: GlobalOperatorSpec; manifest: EvolutionManifest }>(
      `/api/evolution/operators/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      }
    ),

  snapshotEvolution: (note?: string) =>
    request<{ ok: boolean; generation: string; manifest: EvolutionManifest }>(
      "/api/evolution/snapshot",
      {
        method: "POST",
        body: JSON.stringify(note ? { note } : {}),
      }
    ),

  browserStatus: () => request<BrowserRuntimeStatus>("/api/browser/status"),

  browserInstall: (payload?: {
    mirror_base_url?: string;
    expected_sha256?: string;
    force?: boolean;
  }) =>
    request<BrowserRuntimeStatus>("/api/browser/install", {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),

  listBrowserSlots: (caseId: string) =>
    request<BrowserSlotsResponse>(
      `/api/cases/${encodeURIComponent(caseId)}/browser/slots`
    ),

  captureBrowserSlotScreenshot: (
    caseId: string,
    slot: string,
    autoCreate?: boolean
  ) =>
    request<BrowserScreenshotPayload>(
      `/api/cases/${encodeURIComponent(caseId)}/browser/slots/${encodeURIComponent(slot)}/screenshot`,
      {
        method: "POST",
        body: JSON.stringify(
          typeof autoCreate === "boolean" ? { auto_create: autoCreate } : {}
        ),
      }
    ),

  interactBrowserSlot: (
    caseId: string,
    slot: string,
    payload: {
      action:
        | "goto"
        | "click_xy"
        | "click"
        | "fill"
        | "type"
        | "press"
        | "reload"
        | "close"
        | "sync_vault";
      url?: string;
      x?: number;
      y?: number;
      selector?: string;
      action_id?: string;
      text?: string;
      key?: string;
      submit?: boolean;
      auth_profile?: string;
      wait_ms?: number;
      capture_screenshot?: boolean;
    }
  ) =>
    request<BrowserInteractResponse>(
      `/api/cases/${encodeURIComponent(caseId)}/browser/slots/${encodeURIComponent(slot)}/interact`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),

  // --- Program-level Asset Discovery subsystem (independent from Case missions) ---
  getProgramDiscovery: (
    programId: string,
    params?: {
      q?: string;
      lifecycle?: string;
      kind?: string;
      review_flag?: ReviewFlag | string;
      alive_only?: boolean;
      has_endpoints_only?: boolean;
      resolved_only?: boolean;
      root_domain?: string;
      tag?: string;
      exclude_tag?: string;
      compact?: boolean;
      sort_by?: string;
      page?: number;
      page_size?: number;
    }
  ) => {
    const qs = new URLSearchParams();
    if (params) {
      if (params.q?.trim()) qs.set("q", params.q.trim());
      if (params.lifecycle && params.lifecycle !== "all") qs.set("lifecycle", params.lifecycle);
      if (params.kind && params.kind !== "all") qs.set("kind", params.kind);
      if (params.review_flag && params.review_flag !== "all") {
        qs.set("review_flag", params.review_flag);
      }
      if (params.alive_only) qs.set("alive_only", "true");
      if (params.has_endpoints_only) qs.set("has_endpoints_only", "true");
      if (params.resolved_only) qs.set("resolved_only", "true");
      if (params.root_domain?.trim()) qs.set("root_domain", params.root_domain.trim());
      if (params.tag?.trim()) qs.set("tag", params.tag.trim());
      if (params.exclude_tag?.trim()) qs.set("exclude_tag", params.exclude_tag.trim());
      if (params.compact) qs.set("compact", "true");
      if (params.sort_by?.trim()) qs.set("sort_by", params.sort_by.trim());
      if (params.page) qs.set("page", String(params.page));
      if (params.page_size) qs.set("page_size", String(params.page_size));
    }
    const query = qs.toString();
    return request<ProgramDiscoverySnapshot>(
      `/api/programs/${encodeURIComponent(programId)}/discovery${query ? `?${query}` : ""}`
    );
  },

  exportProgramDiscovery: async (
    programId: string,
    format: "csv" | "json" | "urls" | "hosts" | "endpoints",
    params?: {
      q?: string;
      lifecycle?: string;
      kind?: string;
      review_flag?: ReviewFlag | string;
      alive_only?: boolean;
      has_endpoints_only?: boolean;
      resolved_only?: boolean;
      root_domain?: string;
      tag?: string;
      exclude_tag?: string;
      sort_by?: string;
    }
  ): Promise<{ filename: string; bytes: number }> => {
    const qs = new URLSearchParams();
    qs.set("format", format);
    if (params) {
      if (params.q?.trim()) qs.set("q", params.q.trim());
      if (params.lifecycle && params.lifecycle !== "all") qs.set("lifecycle", params.lifecycle);
      if (params.kind && params.kind !== "all") qs.set("kind", params.kind);
      if (params.review_flag && params.review_flag !== "all") {
        qs.set("review_flag", params.review_flag);
      }
      if (params.alive_only) qs.set("alive_only", "true");
      if (params.has_endpoints_only) qs.set("has_endpoints_only", "true");
      if (params.resolved_only) qs.set("resolved_only", "true");
      if (params.root_domain?.trim()) qs.set("root_domain", params.root_domain.trim());
      if (params.tag?.trim()) qs.set("tag", params.tag.trim());
      if (params.exclude_tag?.trim()) qs.set("exclude_tag", params.exclude_tag.trim());
      if (params.sort_by?.trim()) qs.set("sort_by", params.sort_by.trim());
    }
    const token = getStoredToken();
    const headers: Record<string, string> = {};
    if (token) headers["Authorization"] = `Bearer ${token}`;
    const resp = await fetch(
      `/api/programs/${encodeURIComponent(programId)}/discovery/export?${qs.toString()}`,
      { headers }
    );
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(errText || `HTTP ${resp.status}`);
    }
    const text = await resp.text();
    const extMap: Record<typeof format, { ext: string; mime: string }> = {
      csv: { ext: "csv", mime: "text/csv;charset=utf-8" },
      json: { ext: "json", mime: "application/json;charset=utf-8" },
      urls: { ext: "urls.txt", mime: "text/plain;charset=utf-8" },
      hosts: { ext: "hosts.txt", mime: "text/plain;charset=utf-8" },
      endpoints: { ext: "endpoints.txt", mime: "text/plain;charset=utf-8" },
    };
    const meta = extMap[format];
    const filename = `${programId}-assets.${meta.ext}`;
    downloadTextFile(filename, text, meta.mime);
    return { filename, bytes: text.length };
  },

  manualAddInventoryAsset: (
    programId: string,
    payload: {
      kind: "domain" | "subdomain" | "url" | "ip";
      value: string;
      root_domain?: string;
      notes?: string;
      tags?: string[];
      auto_approve?: boolean;
    }
  ) =>
    request<{ created: boolean; asset: AssetRecord; program?: AssetProgram | null }>(
      `/api/programs/${encodeURIComponent(programId)}/inventory/manual`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  manualBatchAddInventoryAssets: (
    programId: string,
    payload: {
      entries: string[];
      default_kind?: "domain" | "subdomain" | "url" | "ip";
      notes?: string;
      tags?: string[];
      auto_approve?: boolean;
    }
  ) =>
    request<{
      added_count: number;
      updated_count: number;
      blocked_by_gate: Array<{ value: string; reason: string }>;
      invalid_lines: string[];
      program?: AssetProgram | null;
    }>(`/api/programs/${encodeURIComponent(programId)}/inventory/manual-batch`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  importDiscoveryAssetsFromCases: (programId: string) =>
    request<{
      cases_scanned: number;
      imported_new: number;
      updated: number;
      blocked_by_gate: number;
    }>(`/api/programs/${encodeURIComponent(programId)}/discovery/import/from-cases`, {
      method: "POST",
      body: "{}",
    }),

  patchInventoryAssetMetadata: (
    programId: string,
    assetId: string,
    payload: {
      notes?: string;
      clear_notes?: boolean;
      tags?: string[];
      review_flag?: ReviewFlag;
    }
  ) =>
    request<{ asset: AssetRecord }>(
      `/api/programs/${encodeURIComponent(programId)}/inventory/${encodeURIComponent(assetId)}`,
      { method: "PATCH", body: JSON.stringify(payload) }
    ),

  startProgramDiscovery: (
    programId: string,
    payload: {
      provider_id?: string;
      model?: string;
      seed_target_keys?: string[];
      max_tool_calls?: number;
      max_agent_steps?: number;
      max_assets_per_run?: number;
      max_subdomains_per_run?: number;
      allow_http_probe?: boolean;
      allow_dns_enum?: boolean;
      allow_ct_search?: boolean;
      allow_alt_sources?: boolean;
      allow_rdap_lookup?: boolean;
      allow_mcp_tools?: boolean;
      run_profile?: DiscoveryRunProfile;
      wordlist_tier?: WordlistTier;
      ai_mode?: DiscoveryAiMode;
      enable_alterx?: boolean;
      enable_tlsx?: boolean;
      enable_port_scan?: boolean;
      enable_katana?: boolean;
      enable_gau?: boolean;
      enable_spa_js_harvest?: boolean;
      enable_external_intel?: boolean;
      max_review_passes?: number;
      max_pipeline_jobs?: number;
      local_rate_limit_qps?: number;
      auto_scan_verified_live?: boolean;
      auto_scan_max_assets?: number;
    } = {}
  ) =>
    request<StartDiscoveryResponse>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/start`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  cancelProgramDiscovery: (programId: string, runId: string) =>
    request<{ cancel_requested: boolean; already_terminal?: boolean; run?: unknown }>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/runs/${encodeURIComponent(runId)}/cancel`,
      { method: "POST", body: "{}" }
    ),

  getProgramDiscoveryDiff: (programId: string, runId?: string) => {
    const qs = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
    return request<DiscoveryDiffResponse>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/diff${qs}`
    );
  },

  listProgramDiscoverySchedules: (programId: string) =>
    request<{ schedules: DiscoverySchedule[] }>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/schedules`
    ),

  upsertProgramDiscoverySchedule: (
    programId: string,
    payload: {
      id?: string;
      name: string;
      enabled?: boolean;
      cron_expr: string;
      run_profile?: DiscoveryRunProfile;
      wordlist_tier?: WordlistTier;
      ai_mode?: DiscoveryAiMode;
      enable_alterx?: boolean;
      enable_tlsx?: boolean;
      enable_port_scan?: boolean;
      enable_katana?: boolean;
      enable_gau?: boolean;
      enable_spa_js_harvest?: boolean;
      enable_external_intel?: boolean;
      seed_target_keys?: string[];
      overlap_policy?: OverlapPolicy;
      max_consecutive_failures?: number;
    }
  ) =>
    request<{ schedule: DiscoverySchedule }>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/schedules`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  deleteProgramDiscoverySchedule: (programId: string, scheduleId: string) =>
    request<{ deleted: boolean; schedule_id: string }>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/schedules/${encodeURIComponent(scheduleId)}`,
      { method: "DELETE" }
    ),

  runProgramDiscoveryScheduleNow: (programId: string, scheduleId: string) =>
    request<StartDiscoveryResponse>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/schedules/${encodeURIComponent(scheduleId)}/run-now`,
      { method: "POST", body: "{}" }
    ),

  syncProgramScopeSentry: (
    programId: string,
    payload: {
      dimension: "project" | "task";
      targets: string[];
      asset_types?: string[];
      page_size?: number;
    }
  ) =>
    request<{ report: ScopeSentrySyncReport; stats?: ProgramDiscoverySnapshot["stats"] }>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/sync/scopesentry`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  importProgramExternalIntel: (
    programId: string,
    payload: { source: "fofa" | "hunter"; query: string }
  ) =>
    request<{ report: ExternalIntelImportReport; stats?: ProgramDiscoverySnapshot["stats"] }>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/import/intel`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  decideInventoryAsset: (
    programId: string,
    assetId: string,
    decision: "approve" | "reject" | "restore" | "revoke_scope",
    reason?: string,
    asWildcard?: boolean
  ) =>
    request<{ decision: string; asset: AssetRecord; program?: AssetProgram | null }>(
      `/api/programs/${encodeURIComponent(programId)}/inventory/${encodeURIComponent(assetId)}/decision`,
      {
        method: "POST",
        body: JSON.stringify({
          decision,
          reason,
          ...(asWildcard !== undefined ? { as_wildcard: asWildcard } : {}),
        }),
      }
    ),

  batchDecideInventoryAssets: (
    programId: string,
    payload: {
      asset_ids: string[];
      decision: "approve" | "reject" | "restore" | "revoke_scope";
      reason?: string;
      as_wildcard?: boolean;
    }
  ) =>
    request<BatchInventoryDecisionResponse>(
      `/api/programs/${encodeURIComponent(programId)}/inventory/batch-decision`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  markInventoryAssetsReviewed: (
    programId: string,
    assetIds: string[],
    runId?: string
  ) =>
    request<{ marked_reviewed: number }>(
      `/api/programs/${encodeURIComponent(programId)}/inventory/mark-reviewed`,
      {
        method: "POST",
        body: JSON.stringify({ asset_ids: assetIds, ...(runId ? { run_id: runId } : {}) }),
      }
    ),

  launchDiscoveryScan: (
    programId: string,
    payload: {
      asset_ids?: string[];
      campaign_id?: string;
      objective?: string;
      case_id?: string;
      provider_id?: string;
      as_wildcard?: boolean;
      auto_start?: boolean;
      mission_mode?: MissionMode;
      max_concurrent_workers?: number;
      isolate_case_scope?: boolean;
      ignore_risk_approvals?: boolean;
      sandbox?: SandboxMode;
      seed_handoff_context?: boolean;
      initial_goals?: Array<{ title: string; target?: string; priority?: number }>;
      campaign_title?: string;
      preconditions?: string[];
      web_intel?: Partial<WebIntelPolicy>;
    }
  ) =>
    request<LaunchDiscoveryScanResponse>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/launch-scan`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  runProgramDiscoveryTriage: (
    programId: string,
    payload: {
      provider_id?: string;
      model?: string;
      focus_note?: string;
      auto_annotate?: boolean;
      language?: string;
      async_mode?: boolean;
    } = {}
  ) =>
    request<{
      started?: boolean;
      already_running?: boolean;
      report?: DiscoveryTriageReport;
      triage_status?: DiscoveryTriageJobStatus;
    }>(
      `/api/programs/${encodeURIComponent(programId)}/discovery/triage`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  // --- Settings: Local Managed Toolchain, Asset Intercept Gate & External Discovery Sources ---
  getLocalToolsStatus: () => request<LocalToolchainStatus>("/api/settings/tools/local"),

  installLocalTools: (payload: { tools?: string[]; github_mirror?: string } = {}) =>
    request<{ task_id: string; status: string; task: ToolInstallTask }>(
      "/api/settings/tools/local/install",
      { method: "POST", body: JSON.stringify(payload) }
    ),

  syncLocalWordlists: (payload: { tiers?: WordlistTier[]; raw_mirror?: string } = {}) =>
    request<{ task_id: string; status: string; task: ToolInstallTask }>(
      "/api/settings/tools/local/wordlists/sync",
      { method: "POST", body: JSON.stringify(payload) }
    ),

  runLocalToolsDoctor: () =>
    request<ToolchainDoctorReport>("/api/settings/tools/local/doctor", {
      method: "POST",
      body: "{}",
    }),

  getToolTask: (taskId: string) =>
    request<ToolInstallTask>(`/api/settings/tools/tasks/${encodeURIComponent(taskId)}`),

  getDeclaredShellTools: () =>
    request<{ config: { tools: DeclaredShellTool[]; updated_at_ms: number }; statuses: DeclaredShellToolStatus[] }>(
      "/api/settings/tools/declared"
    ),

  putDeclaredShellTools: (tools: DeclaredShellTool[]) =>
    request<{ config: { tools: DeclaredShellTool[]; updated_at_ms: number }; statuses: DeclaredShellToolStatus[] }>(
      "/api/settings/tools/declared",
      { method: "PUT", body: JSON.stringify({ tools }) }
    ),

  getAssetGate: () => request<AssetGateConfig>("/api/settings/asset-gate"),

  putAssetGate: (cfg: AssetGateConfig) =>
    request<AssetGateConfig>("/api/settings/asset-gate", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),

  getDiscoverySources: () =>
    request<ExternalDiscoverySourcesView>("/api/settings/discovery-sources"),

  putDiscoverySources: (payload: {
    scopesentry_enabled?: boolean;
    scopesentry_url?: string;
    scopesentry_api_key?: string;
    clear_scopesentry_api_key?: boolean;
    scopesentry_insecure_tls?: boolean;
    fofa_enabled?: boolean;
    fofa_email?: string;
    fofa_api_key?: string;
    clear_fofa_api_key?: boolean;
    fofa_base_url?: string;
    fofa_max_results?: number;
    hunter_enabled?: boolean;
    hunter_api_key?: string;
    clear_hunter_api_key?: boolean;
    hunter_base_url?: string;
    hunter_max_results?: number;
  }) =>
    request<ExternalDiscoverySourcesView>("/api/settings/discovery-sources", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  getScopeSentryStatus: () =>
    request<ScopeSentryStatusView>("/api/settings/discovery-sources/scopesentry/status"),

  listScopeSentryProjects: (params?: { page?: number; size?: number; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.page) qs.set("page", String(params.page));
    if (params?.size) qs.set("size", String(params.size));
    if (params?.search) qs.set("search", params.search);
    const q = qs.toString();
    return request<{ projects: Array<Record<string, unknown>>; tag?: Record<string, unknown> }>(
      `/api/settings/discovery-sources/scopesentry/projects${q ? `?${q}` : ""}`
    );
  },

  listScopeSentryTasks: (params?: { page?: number; size?: number; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.page) qs.set("page", String(params.page));
    if (params?.size) qs.set("size", String(params.size));
    if (params?.search) qs.set("search", params.search);
    const q = qs.toString();
    return request<{ tasks: Array<Record<string, unknown>> }>(
      `/api/settings/discovery-sources/scopesentry/tasks${q ? `?${q}` : ""}`
    );
  },
};

/** Subscribe to a Case's live SSE telemetry stream using fetch (supports Bearer auth header & auto-reconnect). */
export function subscribeCaseStream(
  caseId: string,
  onEvent: (ev: Record<string, unknown>) => void,
  onStatus?: (connected: boolean) => void
): () => void {
  const controller = new AbortController();

  (async () => {
    let backoffMs = 1000;
    while (!controller.signal.aborted) {
      try {
        const token = getStoredToken();
        const resp = await fetch(`/api/cases/${encodeURIComponent(caseId)}/stream`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
          signal: controller.signal,
        });
        if (!resp.ok || !resp.body) {
          onStatus?.(false);
        } else {
          backoffMs = 1000;
          onStatus?.(true);
          const reader = resp.body.getReader();
          const decoder = new TextDecoder();
          let buf = "";
          while (!controller.signal.aborted) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
            const chunks = buf.split("\n\n");
            buf = chunks.pop() || "";
            for (const chunk of chunks) {
              for (const line of chunk.split("\n")) {
                if (line.startsWith("data:")) {
                  const raw = line.slice(5).trim();
                  if (!raw) continue;
                  try {
                    onEvent(JSON.parse(raw) as Record<string, unknown>);
                  } catch {
                    // ignore keepalive frames
                  }
                }
              }
            }
          }
        }
      } catch {
        // transient drop or aborted
      } finally {
        onStatus?.(false);
      }
      if (controller.signal.aborted) break;
      await new Promise((resolve) => setTimeout(resolve, backoffMs));
      backoffMs = Math.min(backoffMs * 2, 10_000);
    }
  })();

  return () => controller.abort();
}
