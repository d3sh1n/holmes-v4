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
  }) =>
    request<AssetProgram>("/api/programs", {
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
