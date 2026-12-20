import { useCallback, useEffect, useRef, useState } from "react";
import { MAX_REPO_ZIP_BYTES, api, formatByteSize } from "../api";
import { t, type Lang } from "../i18n";
import {
  canonicalTargetKey,
  formatTargetLabel,
  normalizeTargetInputPaste,
  parseTargetSpecs,
} from "../targetUtils";
import {
  DEFAULT_WEB_INTEL_POLICY,
  type AssetProgramSnapshot,
  type AuthProfileEntry,
  type DiscoveredAsset,
  type RepoZipUploadProgress,
  type SandboxMode,
  type TargetSpec,
  type WebIntelPolicy,
} from "../types";
import {
  IconAlertTriangle,
  IconArrowLeft,
  IconCheck,
  IconChevronRight,
  IconCopy,
  IconFileText,
  IconLayers,
  IconPlus,
  IconRefresh,
  IconTrash,
  IconUpload,
  IconX,
  Switch,
} from "./Icons";
import { WebIntelPolicyEditor } from "./WebIntelPolicyEditor";
import { ProgramDiscoveryPanel } from "./ProgramDiscoveryPanel";

function severityDotClass(sev?: string): string {
  const s = (sev || "").toLowerCase();
  if (s === "critical" || s === "high") return s;
  if (s === "medium") return "medium";
  if (s === "low") return "low";
  return "info";
}

import { resolveSubmittedAuthHeader } from "./CaseWorkbench";

function parseAuthProfilesSafe(raw?: string | null): AuthProfileEntry[] {
  if (!raw || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed
        .filter((item) => item && typeof item === "object")
        .map((item) => {
          const obj = item as Record<string, unknown>;
          const role = String(obj.role || obj.name || obj.id || "").trim();
          const hdrObjKeys =
            obj.headers && typeof obj.headers === "object" && !Array.isArray(obj.headers)
              ? Object.keys(obj.headers as Record<string, unknown>).filter((k) => k.trim())
              : [];
          const hdrName = String(
            (typeof obj.header_name === "string" && obj.header_name.trim()) ||
              hdrObjKeys[0] ||
              (obj.bearer || obj.token ? "Authorization" : "Cookie")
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
            secret_fingerprint:
              typeof obj.secret_fingerprint === "string" && obj.secret_fingerprint.trim()
                ? obj.secret_fingerprint.trim()
                : undefined,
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
          const hdrName = obj.bearer ? "Authorization" : "Cookie";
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
            header_name: String(obj.header_name || hdrName),
            header_value: hdrVal,
            notes: typeof obj.notes === "string" ? obj.notes : undefined,
          };
        })
        .filter((e) => Boolean(e.role));
    }
  } catch {
    // fall through
  }
  return [];
}

export type ProgramTab = "cases" | "scope" | "cognition" | "vault" | "discovery";

export function ProgramWorkbench({
  programId,
  lang,
  initialTab,
  initialDiscoveryHint,
  onClearDiscoveryHint,
  activeMissions,
  onTabChange,
  onOpenCase,
  onDeleteCase,
  onProgramMutated,
  onBack,
}: {
  programId: string;
  lang: Lang;
  initialTab?: ProgramTab;
  initialDiscoveryHint?: string | null;
  onClearDiscoveryHint?: () => void;
  activeMissions: Set<string>;
  onTabChange?: (tab: ProgramTab) => void;
  onOpenCase: (caseId: string, tab?: "exec" | "findings", findingId?: string) => void;
  onDeleteCase: (e: React.MouseEvent, caseId: string) => Promise<void>;
  onProgramMutated: () => Promise<void>;
  onBack: () => void;
}) {
  const [snap, setSnap] = useState<AssetProgramSnapshot | null>(null);
  const [tab, setTabState] = useState<ProgramTab>(initialTab || "cases");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Spawn child Case form state
  const [newCaseId, setNewCaseId] = useState("");
  const [newObj, setNewObj] = useState("");
  const [selectedFocusKeys, setSelectedFocusKeys] = useState<string[]>([]);
  const [extraTargetKind, setExtraTargetKind] = useState<TargetSpec["kind"]>("web_origin");
  const [extraTargetVal, setExtraTargetVal] = useState("");
  const [spawnZipFiles, setSpawnZipFiles] = useState<File[]>([]);
  const [spawnZipPassword, setSpawnZipPassword] = useState("");
  const [spawnZipDragOver, setSpawnZipDragOver] = useState(false);
  const [spawnZipProgress, setSpawnZipProgress] = useState<RepoZipUploadProgress | null>(null);
  const spawnZipInputRef = useRef<HTMLInputElement | null>(null);
  const spawnZipAbortRef = useRef<AbortController | null>(null);
  const [newSandbox, setNewSandbox] = useState<"local_workspace" | "docker">("local_workspace");
  const [dockerImg, setDockerImg] = useState("kalilinux/kali-rolling");
  const [newWorkers, setNewWorkers] = useState(2);
  const [customInitialGoal, setCustomInitialGoal] = useState("");
  const [spawningCase, setSpawningCase] = useState(false);
  // `#90`: web-intel policy of the Case about to be spawned; starts from the program default.
  const [webIntel, setWebIntel] = useState<WebIntelPolicy | null>(null);
  const [webIntelAsDefault, setWebIntelAsDefault] = useState(false);
  const [spawnIgnoreRisk, setSpawnIgnoreRisk] = useState<boolean | null>(null);
  const [spawnIsolateScope, setSpawnIsolateScope] = useState<boolean | null>(null);

  // Add Scope target state
  const [addKind, setAddKind] = useState<TargetSpec["kind"]>("domain_wildcard");
  const [addVal, setAddVal] = useState("");
  const [addId, setAddId] = useState("");
  const [addAliases, setAddAliases] = useState("");
  const [addIcp, setAddIcp] = useState("");
  const [addExcl, setAddExcl] = useState("");

  // Shared Vault & Recon state
  const [authProfiles, setAuthProfiles] = useState<AuthProfileEntry[]>([]);
  const [newRoleName, setNewRoleName] = useState("");
  const [newRoleKind, setNewRoleKind] = useState<"Cookie" | "Authorization" | "Custom">("Cookie");
  const [newCustomHeaderName, setNewCustomHeaderName] = useState("");
  const [newRoleVal, setNewRoleVal] = useState("");
  const [newRoleNotes, setNewRoleNotes] = useState("");
  const [authFeedback, setAuthFeedback] = useState<{ kind: "error" | "ok"; text: string } | null>(
    null
  );
  const [reconText, setReconText] = useState("");
  const [reconBaseText, setReconBaseText] = useState("");
  const reconTextRef = useRef("");
  reconTextRef.current = reconText;
  const [reconDirty, setReconDirty] = useState(false);
  const reconDirtyRef = useRef(false);
  reconDirtyRef.current = reconDirty;
  const activeProgRef = useRef(programId);
  activeProgRef.current = programId;
  const [includeSecretsExport, setIncludeSecretsExport] = useState(false);
  const [progReport, setProgReport] = useState<{ format: "md" | "json"; text: string } | null>(
    null
  );

  const selectTab = (next: ProgramTab) => {
    setTabState(next);
    onTabChange?.(next);
  };

  const flash = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 3000);
  };

  const refresh = useCallback(async () => {
    const reqId = programId;
    try {
      const data = await api.getProgram(reqId);
      if (activeProgRef.current !== reqId) return;
      setSnap(data);
      if (!reconDirtyRef.current) {
        const nextRecon = data.shared_recon || "";
        setReconText(nextRecon);
        setReconBaseText(nextRecon);
      }
      setAuthProfiles(parseAuthProfilesSafe(data.shared_auth_profiles));
    } catch (e) {
      if (activeProgRef.current === reqId) {
        setError((e as Error).message);
      }
    }
  }, [programId]);

  useEffect(() => {
    setSnap(null);
    setProgReport(null);
    setError(null);
    setNotice(null);
    setReconDirty(false);
    reconDirtyRef.current = false;
    setSelectedFocusKeys([]);
    setNewCaseId("");
    setNewObj("");
    setExtraTargetVal("");
    setSpawnZipFiles([]);
    setSpawnZipPassword("");
    setSpawnZipProgress(null);
    setSpawnIgnoreRisk(null);
    setSpawnIsolateScope(null);
    void refresh();
  }, [programId, refresh]);

  useEffect(() => {
    return () => {
      spawnZipAbortRef.current?.abort();
    };
  }, [programId]);

  useEffect(() => {
    if (initialTab) setTabState(initialTab);
  }, [initialTab]);

  if (!snap) {
    return (
      <div className="content">
        <button type="button" className="btn btn-sm" onClick={onBack}>
          <IconArrowLeft size={14} />
          {t(lang, "backToDashboard")}
        </button>
        <p className="text-secondary" style={{ marginTop: 14 }}>
          {error ? `Error: ${error}` : t(lang, "loadingPlatform")}
        </p>
      </div>
    );
  }

  const { program, overview, cases, findings } = snap;
  const targetEntries = Object.entries(program.targets);
  const autoSinglePointDefault = (() => {
    const pickedSpecs =
      selectedFocusKeys.length > 0
        ? selectedFocusKeys
            .map((k) => program.targets[k])
            .filter((s): s is TargetSpec => Boolean(s))
        : targetEntries.length === 1
          ? [targetEntries[0][1]]
          : [];
    const hasExtraRepoZips = spawnZipFiles.length > 0;
    const extraIsSinglePoint =
      !extraTargetVal.trim() || extraTargetKind !== "domain_wildcard";
    if ((extraTargetVal.trim() || hasExtraRepoZips) && selectedFocusKeys.length === 0) {
      return extraIsSinglePoint;
    }
    return (
      pickedSpecs.length > 0 &&
      pickedSpecs.every((s) => s.kind !== "organization" && s.kind !== "domain_wildcard") &&
      extraIsSinglePoint
    );
  })();
  const effectiveSpawnIsolate = spawnIsolateScope ?? autoSinglePointDefault;
  const discoveredList = Object.values(program.discovered_assets || {}).sort(
    (a, b) => b.discovered_at_revision - a.discovered_at_revision
  );

  function defaultGoalsForPreset(
    _preset: "none" | "src" | "web" | "hybrid" = "none"
  ): Array<{ title: string; priority: number }> {
    return [];
  }

  function stageSpawnZipFiles(incoming: FileList | File[]) {
    setError(null);
    const list = Array.from(incoming);
    if (list.length === 0) return;
    if (spawnZipFiles.length + list.length > 16) {
      setError(
        lang === "zh"
          ? "单次创建最多上传 16 个 .zip 源码包。"
          : "At most 16 .zip archives can be uploaded when creating a Case."
      );
      return;
    }
    let total = spawnZipFiles.reduce((acc, f) => acc + f.size, 0);
    for (const f of list) {
      if (!f.name.toLowerCase().endsWith(".zip")) {
        setError(
          lang === "zh"
            ? `仅支持 .zip 格式压缩包（当前文件：${f.name}）。`
            : `Only .zip archives are supported (got: ${f.name}).`
        );
        return;
      }
      if (f.size <= 0) {
        setError(lang === "zh" ? `文件 ${f.name} 为空。` : `File ${f.name} is empty.`);
        return;
      }
      total += f.size;
      if (total > MAX_REPO_ZIP_BYTES) {
        setError(
          lang === "zh"
            ? `所选 .zip 文件总大小超过 5 GiB 上限（当前 ${formatByteSize(total)}）。`
            : `Selected .zip files exceed the 5 GiB total limit (got ${formatByteSize(total)}).`
        );
        return;
      }
    }
    setSpawnZipFiles((prev) => [...prev, ...list]);
  }

  async function handleSpawnCase(e: React.FormEvent) {
    e.preventDefault();
    if (spawningCase) return;
    setError(null);
    const extraTargets: TargetSpec[] = [];
    if (extraTargetVal.trim()) {
      const parsed = parseTargetSpecs(extraTargetKind, extraTargetVal, "", {});
      if (parsed.error || !parsed.targets?.length) {
        setError(parsed.error || "Invalid extra target");
        return;
      }
      extraTargets.push(...parsed.targets);
    }
    const focus = [...selectedFocusKeys];
    for (const et of extraTargets) {
      const ck = canonicalTargetKey(et);
      if (!focus.includes(ck)) {
        focus.push(ck);
      }
    }
    const zipNames = spawnZipFiles.map((f) => f.name).join(", ");
    const defaultObj =
      spawnZipFiles.length > 0 && focus.length === 0
        ? lang === "zh"
          ? `对上传的源码仓库 ${zipNames} 开展白盒代码安全审计，覆盖敏感信息/硬编码凭证、认证鉴权缺陷、注入/命令执行/SSRF/反序列化/路径穿越及业务逻辑等漏洞并逐一取证入库`
          : `White-box source code security audit of uploaded archive(s): ${zipNames}`
        : spawnZipFiles.length > 0
          ? lang === "zh"
            ? `对 ${focus.join(", ")}（结合上传源码 ${zipNames}）开展灰盒安全评估与渗透测试，覆盖高/中/低危全等级安全问题并逐一取证入库`
            : `Grey-box security assessment of ${focus.join(", ")} with uploaded source ${zipNames}`
          : focus.length > 0
            ? lang === "zh"
              ? `对 ${focus.join(", ")} 开展全量安全评估与渗透测试，全面覆盖敏感信息/配置泄露、硬编码密钥与弱加密、认证枚举与会话缺陷、CORS/重定向、注入/XSS/SSRF、越权及业务逻辑等高/中/低危全等级安全问题并逐一取证入库`
              : `Comprehensive full-spectrum security assessment of ${focus.join(", ")} across all vulnerability classes and severity tiers (Critical/High/Medium/Low/Info)`
            : lang === "zh"
              ? `针对 ${program.name} 开展资产测绘与全量安全评估（高/中/低危全等级漏洞完整覆盖并逐一取证入库）`
              : `Comprehensive asset discovery and full-spectrum security assessment for ${program.name}`;
    const objective = newObj.trim() || defaultObj;
    const sandbox: SandboxMode =
      newSandbox === "docker"
        ? { mode: "docker", image: dockerImg, network_enabled: true }
        : { mode: "local_workspace" };
    const effectiveIgnoreRisk = spawnIgnoreRisk ?? Boolean(program.ignore_risk_approvals);
    setSpawningCase(true);
    try {
      const trimmedCustomGoal = customInitialGoal.trim();
      const initialGoals = trimmedCustomGoal
        ? [{ title: trimmedCustomGoal, priority: 95 }]
        : defaultGoalsForPreset();
      const reqPayload = {
        case_id: newCaseId.trim() || undefined,
        program_id: program.id,
        focus_target_keys: focus,
        objective,
        targets: extraTargets,
        sandbox,
        max_concurrent_workers: Math.max(1, Math.min(8, newWorkers || 2)),
        initial_goals: initialGoals,
        web_intel: webIntel ?? undefined,
        ignore_risk_approvals: effectiveIgnoreRisk,
        isolate_case_scope: effectiveSpawnIsolate,
      };
      let created: { case_id: string };
      if (spawnZipFiles.length > 0) {
        const ctrl = new AbortController();
        spawnZipAbortRef.current = ctrl;
        setSpawnZipProgress({
          loaded: 0,
          total: spawnZipFiles.reduce((acc, f) => acc + f.size, 0),
          percent: 0,
          phase: "uploading",
        });
        created = await api.createCaseFromRepoZip({
          files: spawnZipFiles.map((file) => ({ file })),
          password: spawnZipPassword || undefined,
          metadata: reqPayload,
          onProgress: setSpawnZipProgress,
          signal: ctrl.signal,
        });
      } else {
        created = await api.createCase(reqPayload);
      }
      setCustomInitialGoal("");
      setSpawnZipFiles([]);
      setSpawnZipPassword("");
      setSpawnZipProgress(null);
      if (webIntelAsDefault && webIntel) {
        await api.patchProgram(program.id, {
          name: program.name,
          description: program.description,
          targets: Object.values(program.targets),
          auto_promote_high_confidence_assets: program.auto_promote_high_confidence_assets,
          osint_allowed_hosts: program.osint_allowed_hosts,
          web_intel: webIntel,
          ignore_risk_approvals: program.ignore_risk_approvals,
        });
      }
      await onProgramMutated();
      onOpenCase(created.case_id, "exec");
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        setError(lang === "zh" ? "已取消上传。" : "Upload cancelled.");
      } else {
        setError((err as Error).message);
      }
    } finally {
      setSpawningCase(false);
      spawnZipAbortRef.current = null;
    }
  }

  async function handleAddProgramTarget() {
    setError(null);
    const parsed = parseTargetSpecs(addKind, addVal, addId, {
      aliasesRaw: addAliases,
      icpOrAsn: addIcp,
      excludeHostsRaw: addExcl,
    });
    if (parsed.error || !parsed.targets?.length) {
      setError(parsed.error || "Invalid target");
      return;
    }
    const targetsToAdd = parsed.targets;
    if (targetsToAdd.length === 1) {
      const candKey = canonicalTargetKey(targetsToAdd[0]);
      if (program.targets[candKey] && !addId.trim()) {
        setError(
          lang === "zh"
            ? `授权 Scope 中已存在相同键 "${candKey}"；请指定不同的目标名称或 ID。`
            : `Target "${candKey}" already exists in Program Scope.`
        );
        return;
      }
    }
    try {
      await api.updateProgramTargets(program.id, targetsToAdd, []);
      setAddVal("");
      setAddId("");
      setAddAliases("");
      setAddIcp("");
      setAddExcl("");
      flash(t(lang, "targetAdded"));
      await refresh();
      await onProgramMutated();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function handleRemoveProgramTarget(key: string) {
    try {
      await api.updateProgramTargets(program.id, [], [key]);
      flash(t(lang, "targetAdded"));
      await refresh();
      await onProgramMutated();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function handleDecideAsset(assetId: string, approve: boolean) {
    try {
      await api.decideProgramAsset(
        program.id,
        assetId,
        approve,
        approve ? "Promoted at AssetProgram level" : "Rejected at AssetProgram level"
      );
      flash(t(lang, "assetDecisionSaved"));
      await refresh();
      await onProgramMutated();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  function handlePrepareCaseForScopeTarget(key: string, targetSpec: TargetSpec) {
    // Target is already in Program Scope — do NOT call updateProgramTargets (which would undo Case-level removals, #23.1)!
    const label = formatTargetLabel(targetSpec);
    setSelectedFocusKeys([key]);
    setNewObj(
      lang === "zh"
        ? `全量安全评估 ${label}，全面覆盖敏感配置/信息泄露、前端硬编码密钥、认证会话与枚举缺陷、CORS/重定向、注入/XSS/SSRF、越权及业务逻辑等高/中/低危全等级漏洞`
        : `Full-spectrum security assessment of ${label} across all vulnerability classes and severities`
    );
    selectTab("cases");
  }

  async function handlePrepareCaseForDiscoveredAsset(asset: DiscoveredAsset) {
    const label = formatTargetLabel(asset.target);
    if (asset.status === "rejected") {
      const ok = window.confirm(
        lang === "zh"
          ? `资产 "${label}" 已被标记为拒绝；确定将其重新批准加入授权 Scope 并创建专项 Case 吗？`
          : `Asset "${label}" was previously rejected. Promote it into authorized Scope and prepare a Case?`
      );
      if (!ok) return;
    }
    try {
      if (asset.status !== "promoted") {
        await api.decideProgramAsset(
          program.id,
          asset.id,
          true,
          "Promoted by operator to spawn specialist Case"
        );
        await refresh();
        await onProgramMutated();
      }
      const key = canonicalTargetKey(asset.target);
      setSelectedFocusKeys([key]);
      setNewObj(
        lang === "zh"
          ? `全量安全评估 ${label}，全面覆盖敏感配置/信息泄露、前端硬编码密钥、认证会话与枚举缺陷、CORS/重定向、注入/XSS/SSRF、越权及业务逻辑等高/中/低危全等级漏洞`
          : `Full-spectrum security assessment of ${label} across all vulnerability classes and severities`
      );
      selectTab("cases");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function persistSharedAuth(
    entriesToWrite: AuthProfileEntry[],
    replace: boolean
  ): Promise<boolean> {
    setError(null);
    setAuthFeedback(null);
    try {
      await api.writeProgramSharedFile(
        program.id,
        "auth_profiles.json",
        JSON.stringify(entriesToWrite, null, 2),
        replace
      );
      await refresh();
      flash(t(lang, "credSaved"));
      return true;
    } catch (err) {
      const msg = (err as Error).message;
      setError(msg);
      setAuthFeedback({ kind: "error", text: msg });
      return false;
    }
  }

  async function handleAddSharedAuthProfile() {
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
    const ok = await persistSharedAuth([entry], false);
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
            ? `已保存共享凭证角色 "${role}"（Header: ${resolved.headerName}）并同步至下属 Case`
            : `Saved shared credential role "${role}" (Header: ${resolved.headerName})`,
      });
    }
  }

  async function handleDeleteWholeProgram() {
    if (
      !window.confirm(`${t(lang, "deleteProgramConfirm")}\n\nAsset: ${program.name} (${program.id})`)
    ) {
      return;
    }
    try {
      await api.deleteProgram(program.id, true);
      await onProgramMutated();
      onBack();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="wb-root">
      <div className="wb-header">
        <div className="wb-header-row">
          <div className="wb-breadcrumb">
            <button type="button" className="btn btn-sm td-nowrap" onClick={onBack}>
              <IconArrowLeft size={13} />
              {t(lang, "backToDashboard")}
            </button>
            <span className="wb-sep">/</span>
            <IconLayers size={14} className="text-secondary" />
            <span className="td-nowrap" style={{ fontWeight: 600, fontSize: 13.5 }}>
              {program.name}
            </span>
            <span className="badge mono">{program.id}</span>
            {program.description && <span className="wb-objective">· {program.description}</span>}
          </div>
          <div className="wb-telemetry-group">
            <span className="badge mono">
              {overview.cases_count} Cases · {overview.targets_count} Scope
            </span>
            <span className="badge mono">
              {overview.product_models_count}M · {overview.primitives_count}P ·{" "}
              {overview.dead_ends_count}D
            </span>
            <span className={`badge ${overview.findings_verified > 0 ? "b-green" : "b-muted"}`}>
              {overview.findings_verified}/{overview.findings_total} {t(lang, "colFindings")}
            </span>
            <span className="wb-divider-v" />
            <Switch
              size="sm"
              checked={Boolean(program.ignore_risk_approvals)}
              onChange={async (next) => {
                try {
                  await api.patchProgram(program.id, {
                    name: program.name,
                    description: program.description,
                    targets: Object.values(program.targets),
                    auto_promote_high_confidence_assets: program.auto_promote_high_confidence_assets,
                    osint_allowed_hosts: program.osint_allowed_hosts,
                    web_intel: program.web_intel,
                    ignore_risk_approvals: next,
                  });
                  flash(
                    next ? t(lang, "ignoreRiskEnabledNotice") : t(lang, "ignoreRiskDisabledNotice")
                  );
                  await refresh();
                  await onProgramMutated();
                } catch (e) {
                  setError((e as Error).message);
                }
              }}
              label={t(lang, "ignoreRiskShort")}
              title={t(lang, "ignoreRiskHint")}
            />
            <Switch
              size="sm"
              checked={includeSecretsExport}
              onChange={setIncludeSecretsExport}
              label={lang === "zh" ? "含凭证" : "Secrets"}
              title={
                lang === "zh"
                  ? "默认已自动脱敏 Cookie / Authorization / Set-Cookie；开启后导出未脱敏完整会话凭证（请勿直接外发）"
                  : "Credentials are redacted by default; enable to include live cookies/tokens"
              }
            />
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={async () => {
                try {
                  const txt = await api.exportProgramReport(programId, "md", {
                    includeSecrets: includeSecretsExport,
                  });
                  setProgReport({
                    format: "md",
                    text: typeof txt === "string" ? txt : JSON.stringify(txt, null, 2),
                  });
                } catch (e) {
                  setError((e as Error).message);
                }
              }}
            >
              <IconFileText size={13} />
              {lang === "zh" ? "导出汇总报告" : "Export Report"}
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
            <button
              type="button"
              className="btn btn-sm btn-danger"
              onClick={() => void handleDeleteWholeProgram()}
            >
              <IconTrash size={13} />
              {t(lang, "delete")}
            </button>
          </div>
        </div>
      </div>

      <div className="tab-bar">
        {(
          [
            ["cases", t(lang, "progTabCases"), String(cases.length)],
            [
              "scope",
              t(lang, "progTabScope"),
              `${targetEntries.length}+${discoveredList.length}`,
            ],
            [
              "cognition",
              t(lang, "progTabCognition"),
              String(overview.product_models_count + overview.primitives_count + findings.length),
            ],
            ["vault", t(lang, "progTabVault"), String(authProfiles.length)],
            ["discovery", lang === "zh" ? "资产发现" : "Discovery", "OSINT"],
          ] as Array<[ProgramTab, string, string]>
        ).map(([id, label, count]) => (
          <button
            key={id}
            type="button"
            className={`tab-btn ${tab === id ? "active" : ""}`}
            onClick={() => selectTab(id)}
          >
            <span>{label}</span>
            <span className="tab-count">{count}</span>
          </button>
        ))}
      </div>

      {error && (
        <div className="alert-strip alert-error">
          <span className="row" style={{ gap: 6 }}>
            <IconAlertTriangle size={14} />
            <span>{error}</span>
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

      <div className="content">
        {progReport && (
          <div className="panel panel-elevated">
            <h3>
              <span className="row" style={{ gap: 6 }}>
                <IconFileText size={14} />
                <span>
                  {lang === "zh"
                    ? "资产级 SRC 汇总报告（含原始 HTTP 证据包）"
                    : "Consolidated Asset Report"}
                </span>
              </span>
              <div className="row" style={{ gap: 6 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    void navigator.clipboard?.writeText(progReport.text);
                    flash(lang === "zh" ? "报告已复制到剪贴板" : "Copied report");
                  }}
                >
                  <IconCopy size={13} />
                  {lang === "zh" ? "复制 Markdown" : "Copy"}
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-icon"
                  aria-label={t(lang, "close")}
                  onClick={() => setProgReport(null)}
                >
                  <IconX size={13} />
                </button>
              </div>
            </h3>
            <pre className="pre-box">{progReport.text}</pre>
          </div>
        )}

        {/* TAB 1: MOUNTED CASES + QUICK SPAWN */}
        {tab === "cases" && (
          <>
            <div className="panel">
              <h3>
                <span className="row" style={{ gap: 6 }}>
                  <IconPlus size={14} />
                  <span>{t(lang, "spawnCaseUnderProgram")}</span>
                </span>
                <span className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn-ghost-xs"
                    onClick={() => selectTab("discovery")}
                  >
                    {lang === "zh"
                      ? "从资产发现台账挑选目标并移交 API 端点 →"
                      : "Pick targets & hand off APIs from Discovery →"}
                  </button>
                  <span className="badge">{t(lang, "sharedCognitionTitle").split("（")[0]}</span>
                </span>
              </h3>
              <form onSubmit={handleSpawnCase}>
                <div className="form-field">
                  <label>{t(lang, "focusTargetsLabel")}</label>
                  <div className="row" style={{ gap: 6, marginTop: 4 }}>
                    {targetEntries.map(([key, spec]) => {
                      const active = selectedFocusKeys.includes(key);
                      return (
                        <button
                          key={key}
                          type="button"
                          className={`filter-chip mono ${active ? "active" : ""}`}
                          onClick={() =>
                            setSelectedFocusKeys((prev) =>
                              prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
                            )
                          }
                        >
                          {active && <IconCheck size={12} />}
                          {formatTargetLabel(spec)}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="target-add-row" style={{ marginBottom: 10 }}>
                  <select
                    className="select"
                    style={{ flex: "0 0 185px" }}
                    value={extraTargetKind}
                    onChange={(e) => setExtraTargetKind(e.target.value as TargetSpec["kind"])}
                  >
                    <option value="web_origin">{t(lang, "kindWebOrigin")}</option>
                    <option value="domain_wildcard">{t(lang, "kindDomainWildcard")}</option>
                    <option value="host_port">{t(lang, "kindHostPort")}</option>
                    <option value="cidr">{t(lang, "kindCidr")}</option>
                    <option value="repo_path">{t(lang, "kindRepoPath")}</option>
                  </select>
                  <input
                    className="input mono"
                    style={{ flex: "1 1 260px" }}
                    value={extraTargetVal}
                    onChange={(e) => setExtraTargetVal(e.target.value)}
                    onPaste={(e) => normalizeTargetInputPaste(e, extraTargetVal, setExtraTargetVal)}
                    placeholder={
                      extraTargetKind === "cidr"
                        ? "192.168.1.10, 192.168.1.10-192.168.1.20, 10.0.0.0/24"
                        : extraTargetKind === "repo_path"
                          ? lang === "zh"
                            ? "/path/to/repo（或使用下方上传源码 .zip）"
                            : "/path/to/repo (or upload .zip below)"
                          : t(lang, "extraSubTargetLabel")
                    }
                  />
                </div>

                {(extraTargetKind === "repo_path" || spawnZipFiles.length > 0) && (
                  <div
                    className={`zip-dropzone${spawnZipDragOver ? " is-dragover" : ""}${spawningCase ? " is-disabled" : ""}`}
                    onDragOver={(e) => {
                      e.preventDefault();
                      if (!spawningCase) setSpawnZipDragOver(true);
                    }}
                    onDragLeave={() => setSpawnZipDragOver(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setSpawnZipDragOver(false);
                      if (!spawningCase && e.dataTransfer.files?.length) {
                        stageSpawnZipFiles(e.dataTransfer.files);
                      }
                    }}
                  >
                    <input
                      ref={spawnZipInputRef}
                      type="file"
                      accept=".zip,application/zip"
                      multiple
                      style={{ display: "none" }}
                      disabled={spawningCase}
                      onChange={(e) => {
                        if (e.target.files?.length) {
                          stageSpawnZipFiles(e.target.files);
                        }
                        e.target.value = "";
                      }}
                    />
                    <div className="zip-dropzone-row">
                      <span style={{ fontSize: 12 }}>
                        {lang === "zh"
                          ? "上传源码 .zip 压缩包（支持多选/拖拽，单次合计 ≤ 5 GiB，自动安全解压并挂载为 repo_path）"
                          : "Upload source .zip archive(s) (multi-select / drag & drop, ≤ 5 GiB total)"}
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm td-nowrap"
                        disabled={spawningCase}
                        onClick={() => spawnZipInputRef.current?.click()}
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
                        value={spawnZipPassword}
                        disabled={spawningCase}
                        onChange={(e) => setSpawnZipPassword(e.target.value)}
                        placeholder={
                          lang === "zh"
                            ? "解压密码（加密 ZIP 必填，留空表示无密码）"
                            : "ZIP password (optional; shared across batch)"
                        }
                      />
                      <span className="muted" style={{ fontSize: 11 }}>
                        {lang === "zh"
                          ? "支持 ZipCrypto 与 AES-256，密码仅用于本次内存解压，不落盘。"
                          : "Supports ZipCrypto & AES-256; password is never stored on disk."}
                      </span>
                    </div>
                    {spawnZipFiles.length > 0 && (
                      <div className="row" style={{ gap: 6, flexWrap: "wrap", marginTop: 2 }}>
                        {spawnZipFiles.map((f, idx) => (
                          <span key={`${f.name}-${idx}`} className="target-pill mono">
                            <span className="badge b-cyan">zip</span>
                            <span>
                              {f.name} ({formatByteSize(f.size)})
                            </span>
                            <button
                              type="button"
                              className="btn-ghost-xs"
                              disabled={spawningCase}
                              aria-label={t(lang, "remove")}
                              onClick={() =>
                                setSpawnZipFiles((prev) => prev.filter((_, i) => i !== idx))
                              }
                            >
                              <IconX size={12} />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                <div style={{ display: "grid", gridTemplateColumns: "230px 1fr", gap: 10 }}>
                  <div className="form-field">
                    <label>{t(lang, "caseIdOptional")}</label>
                    <input
                      className="input mono"
                      value={newCaseId}
                      onChange={(e) => setNewCaseId(e.target.value)}
                      placeholder={`${program.id}-case-${cases.length + 1}`}
                    />
                  </div>
                  <div className="form-field">
                    <label>{t(lang, "caseObjectiveLabel")}</label>
                    <input
                      className="input"
                      value={newObj}
                      onChange={(e) => setNewObj(e.target.value)}
                      placeholder={
                        lang === "zh"
                          ? "留空将根据所选聚焦目标自动生成专项研究指令…"
                          : "Leave blank to auto-generate objective from selected focus targets…"
                      }
                    />
                  </div>
                </div>

                <div className="form-field" style={{ marginBottom: 10 }}>
                  <label>{t(lang, "initialGoalsTitle")}</label>
                  <input
                    className="input"
                    value={customInitialGoal}
                    onChange={(e) => setCustomInitialGoal(e.target.value)}
                    placeholder={t(lang, "goalInputPlaceholder")}
                  />
                </div>

                <div className="grid-auto">
                  <div className="form-field">
                    <label>{t(lang, "sandboxBackend")}</label>
                    <select
                      className="select"
                      value={newSandbox}
                      onChange={(e) => setNewSandbox(e.target.value as "local_workspace" | "docker")}
                    >
                      <option value="local_workspace">{t(lang, "sandboxLocal")}</option>
                      <option value="docker">{t(lang, "sandboxDocker")}</option>
                    </select>
                  </div>
                  {newSandbox === "docker" && (
                    <div className="form-field">
                      <label>{t(lang, "dockerImage")}</label>
                      <input
                        className="input mono"
                        value={dockerImg}
                        onChange={(e) => setDockerImg(e.target.value)}
                      />
                    </div>
                  )}
                  <div className="form-field">
                    <label>{t(lang, "workersLabel")}</label>
                    <input
                      className="input mono"
                      type="number"
                      min={1}
                      max={8}
                      value={newWorkers}
                      onChange={(e) => setNewWorkers(Number(e.target.value) || 2)}
                    />
                  </div>
                </div>

                <WebIntelPolicyEditor
                  lang={lang}
                  value={webIntel ?? snap.program.web_intel ?? DEFAULT_WEB_INTEL_POLICY}
                  onChange={(next) => {
                    setWebIntel(next);
                    setWebIntelAsDefault(false);
                  }}
                />
                {webIntel && (
                  <div className="row" style={{ marginTop: 8 }}>
                    <Switch
                      size="sm"
                      checked={webIntelAsDefault}
                      onChange={setWebIntelAsDefault}
                      label={t(lang, "webIntelSaveAsProgramDefault")}
                    />
                  </div>
                )}

                <div className="row" style={{ marginTop: 10, flexWrap: "wrap", gap: 16 }}>
                  <Switch
                    checked={effectiveSpawnIsolate}
                    onChange={(next) => setSpawnIsolateScope(next)}
                    label={
                      lang === "zh"
                        ? "单点独立 Scope（仅授权所选目标，不继承本项目其他 Case 资产、共享凭证与跨案先验）"
                        : "Isolated Single-Point Scope (authorize only selected targets; no cross-Case Scope/Vault/prior inheritance)"
                    }
                    title={
                      lang === "zh"
                        ? "如需跨子站 SSO 联合越权或共享项目级登录态，可关闭此开关"
                        : "Turn off if you need cross-subdomain SSO chaining or shared Program credentials"
                    }
                  />
                  <Switch
                    checked={spawnIgnoreRisk ?? Boolean(program.ignore_risk_approvals)}
                    onChange={(next) => setSpawnIgnoreRisk(next)}
                    label={t(lang, "ignoreRiskLabel")}
                    title={t(lang, "ignoreRiskHint")}
                  />
                </div>

                {spawningCase && spawnZipProgress && (
                  <div className="zip-upload-status">
                    <div className="zip-dropzone-row">
                      <span className="mono" style={{ fontSize: 12 }}>
                        {spawnZipProgress.phase === "extracting"
                          ? lang === "zh"
                            ? "上传完成，正在服务端安全解压并创建 Case…"
                            : "Upload complete — safely extracting & creating Case…"
                          : lang === "zh"
                            ? `正在上传 .zip：${spawnZipProgress.percent ?? 0}%（${formatByteSize(spawnZipProgress.loaded)} / ${formatByteSize(spawnZipProgress.total)}）`
                            : `Uploading .zip: ${spawnZipProgress.percent ?? 0}% (${formatByteSize(spawnZipProgress.loaded)} / ${formatByteSize(spawnZipProgress.total)})`}
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => spawnZipAbortRef.current?.abort()}
                      >
                        {lang === "zh" ? "取消上传" : "Cancel"}
                      </button>
                    </div>
                    <div className="curator-progress-track">
                      <div
                        className="curator-progress-fill"
                        style={{ width: `${spawnZipProgress.percent ?? 100}%` }}
                      />
                    </div>
                  </div>
                )}

                <div style={{ marginTop: 12 }}>
                  <button className="btn btn-primary" type="submit" disabled={spawningCase}>
                    {spawningCase ? (
                      t(lang, "running")
                    ) : (
                      <>
                        {t(lang, "createAndEnter")}
                        <IconChevronRight size={14} />
                      </>
                    )}
                  </button>
                </div>
              </form>
            </div>

            <div className="panel">
              <h3>
                <span>
                  {t(lang, "progTabCases")} ({cases.length})
                </span>
              </h3>
              {cases.length === 0 ? (
                <div className="empty">{t(lang, "noCasesYet")}</div>
              ) : (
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
                      {cases.map((c) => {
                        const running = activeMissions.has(c.case_id);
                        const focusText =
                          c.focus_targets && c.focus_targets.length > 0
                            ? c.focus_targets.join(", ")
                            : lang === "zh"
                              ? "全资产范围"
                              : "All Asset Scope";
                        return (
                          <tr
                            key={c.case_id}
                            style={{ cursor: "pointer" }}
                            onClick={() => onOpenCase(c.case_id, "exec")}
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
                            <td className="mono td-cmd text-secondary" style={{ maxWidth: 220 }}>
                              {focusText}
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
                                onClick={async (e) => {
                                  try {
                                    await onDeleteCase(e, c.case_id);
                                    await refresh();
                                  } catch (err) {
                                    setError((err as Error).message);
                                  }
                                }}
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
          </>
        )}

        {/* TAB 2: ASSET DISCOVERY INVENTORY & OSINT AGENT */}
        {tab === "discovery" && (
          <ProgramDiscoveryPanel
            programId={programId}
            lang={lang}
            programTargets={snap.program.targets}
            initialNotice={initialDiscoveryHint}
            onClearInitialNotice={onClearDiscoveryHint}
            onOpenCase={onOpenCase}
            onProgramMutated={async () => {
              await refresh();
              await onProgramMutated();
            }}
          />
        )}

        {tab === "scope" && (
          <>
            <div className="panel">
              <h3>
                <span>
                  {t(lang, "targetsManagerTitle")} ({targetEntries.length})
                </span>
              </h3>
              <div className="row" style={{ gap: 6, marginBottom: 12 }}>
                {targetEntries.map(([key, spec]) => (
                  <span key={key} className="target-pill mono">
                    <span className="badge">{spec.kind}</span>
                    <span>{formatTargetLabel(spec)}</span>
                    <button
                      type="button"
                      className="btn-ghost-xs"
                      title={t(lang, "spawnCaseFromAsset")}
                      onClick={() => handlePrepareCaseForScopeTarget(key, spec)}
                    >
                      <IconPlus size={12} />
                    </button>
                    {targetEntries.length > 1 && (
                      <button
                        type="button"
                        className="btn-ghost-xs"
                        aria-label={t(lang, "remove")}
                        onClick={() => void handleRemoveProgramTarget(key)}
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
                  value={addKind}
                  onChange={(e) => setAddKind(e.target.value as TargetSpec["kind"])}
                >
                  <option value="organization">{t(lang, "kindOrganization")}</option>
                  <option value="domain_wildcard">{t(lang, "kindDomainWildcard")}</option>
                  <option value="web_origin">{t(lang, "kindWebOrigin")}</option>
                  <option value="host_port">{t(lang, "kindHostPort")}</option>
                  <option value="cidr">{t(lang, "kindCidr")}</option>
                  <option value="repo_path">{t(lang, "kindRepoPath")}</option>
                  <option value="binary_file">{t(lang, "kindBinaryFile")}</option>
                </select>
                {(addKind === "repo_path" || addKind === "binary_file") && (
                  <input
                    className="input mono"
                    style={{ flex: "0 0 130px" }}
                    value={addId}
                    onChange={(e) => setAddId(e.target.value)}
                  />
                )}
                <input
                  className="input mono"
                  style={{ flex: "1 1 220px" }}
                  value={addVal}
                  onChange={(e) => setAddVal(e.target.value)}
                  onPaste={(e) => normalizeTargetInputPaste(e, addVal, setAddVal)}
                  placeholder={
                    addKind === "domain_wildcard"
                      ? "*.lixiangoa.com"
                      : addKind === "web_origin"
                        ? "https://user-center-api.lixiangoa.com"
                        : addKind === "cidr"
                          ? "192.168.1.10, 192.168.1.10-192.168.1.20, 10.0.0.0/24"
                          : t(lang, "targetValue")
                  }
                />
                <button
                  type="button"
                  className="btn btn-primary td-nowrap"
                  onClick={() => void handleAddProgramTarget()}
                >
                  <IconPlus size={14} />
                  {t(lang, "add")}
                </button>
              </div>
              {addKind === "organization" && (
                <div className="grid-2" style={{ marginTop: 8 }}>
                  <input
                    className="input input-compact"
                    value={addAliases}
                    onChange={(e) => setAddAliases(e.target.value)}
                    placeholder={t(lang, "orgAliasesLabel")}
                  />
                  <input
                    className="input input-compact mono"
                    value={addIcp}
                    onChange={(e) => setAddIcp(e.target.value)}
                    placeholder={t(lang, "orgIcpLabel")}
                  />
                </div>
              )}
              {addKind === "domain_wildcard" && (
                <div style={{ marginTop: 8 }}>
                  <input
                    className="input input-compact mono"
                    value={addExcl}
                    onChange={(e) => setAddExcl(e.target.value)}
                    placeholder={t(lang, "wildcardExcludeLabel")}
                  />
                </div>
              )}
            </div>

            <div className="panel">
              <h3>
                <span>
                  {t(lang, "discoveredAssetsTitle")} ({discoveredList.length})
                </span>
              </h3>
              {discoveredList.length === 0 ? (
                <div className="empty">{t(lang, "noDiscoveredAssets")}</div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {discoveredList.map((a) => (
                    <div key={a.id} className="policy-item" style={{ flexWrap: "wrap" }}>
                      <div style={{ flex: "1 1 260px", minWidth: 0 }}>
                        <div className="row" style={{ gap: 6 }}>
                          <span
                            className={`badge ${
                              a.status === "promoted"
                                ? "b-green"
                                : a.status === "rejected"
                                  ? "b-red"
                                  : "b-amber"
                            }`}
                          >
                            {a.status}
                          </span>
                          <span className="badge">{a.confidence}</span>
                          <span className="badge mono">{a.source}</span>
                          <strong className="mono">{formatTargetLabel(a.target)}</strong>
                        </div>
                        <div className="text-secondary" style={{ fontSize: 12, marginTop: 4 }}>
                          {a.attribution_evidence}
                        </div>
                      </div>
                      <div className="row" style={{ gap: 6, marginLeft: "auto", flexShrink: 0 }}>
                        {a.status !== "rejected" && (
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            onClick={() => void handlePrepareCaseForDiscoveredAsset(a)}
                          >
                            <IconPlus size={13} />
                            {t(lang, "spawnCaseFromAsset")}
                          </button>
                        )}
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
                  ))}
                </div>
              )}
            </div>
          </>
        )}

        {/* TAB 3: SHARED COGNITION & FINDINGS */}
        {tab === "cognition" && (
          <>
            <div className="panel">
              <h3>{t(lang, "sharedCognitionTitle")}</h3>
              <div className="grid-2">
                <div>
                  <div className="stat-label" style={{ marginBottom: 6 }}>
                    ProductModels ({Object.keys(program.product_models).length}) & Invariants (
                    {Object.keys(program.invariants).length})
                  </div>
                  {Object.keys(program.product_models).length === 0 &&
                  Object.keys(program.invariants).length === 0 ? (
                    <div className="empty">
                      {lang === "zh"
                        ? "尚无沉淀的业务模型或不变量；任一下属 Case 探明后会自动汇聚至此并供全资产共享。"
                        : "No shared ProductModels or Invariants yet."}
                    </div>
                  ) : (
                    <>
                      {Object.values(program.product_models).map((pm) => {
                        const cur = pm.versions[String(pm.current_version)];
                        return (
                          <div key={pm.id} className="cognition-card">
                            <strong className="mono">
                              {pm.id}@v{pm.current_version}
                            </strong>{" "}
                            <span className="badge">{pm.target}</span>
                            {cur?.entries.map((e) => (
                              <div key={e.id} style={{ fontSize: 12, marginTop: 4 }}>
                                <span className="badge">{e.kind}</span> {e.statement}
                              </div>
                            ))}
                          </div>
                        );
                      })}
                      {Object.values(program.invariants).map((inv) => {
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
                    </>
                  )}
                </div>

                <div>
                  <div className="stat-label" style={{ marginBottom: 6 }}>
                    Primitives ({Object.keys(program.primitives).length}) & DeadEnds (
                    {Object.keys(program.dead_ends).length})
                  </div>
                  {Object.keys(program.primitives).length === 0 &&
                  Object.keys(program.dead_ends).length === 0 ? (
                    <div className="empty">{t(lang, "noPrimsYet")}</div>
                  ) : (
                    <>
                      {Object.values(program.primitives).map((p) => (
                        <div key={p.id} className="cognition-card">
                          <span className="badge b-green">{p.kind}</span>{" "}
                          <strong className="mono">{p.id}</strong> ({p.target}) — {p.summary}
                        </div>
                      ))}
                      {Object.values(program.dead_ends).map((de) => (
                        <div key={de.fingerprint} className="cognition-card">
                          <span className="badge b-red">DEAD-END</span>{" "}
                          <span className="mono">{de.fingerprint}</span> ({de.target}) — {de.reason}
                        </div>
                      ))}
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="panel">
              <h3>
                <span>
                  {t(lang, "colFindings")} ({findings.length})
                </span>
              </h3>
              {findings.length === 0 ? (
                <div className="empty">{t(lang, "noFindingsYet")}</div>
              ) : (
                <div className="table-wrap">
                  <table className="compact-table">
                    <thead>
                      <tr>
                        <th>{t(lang, "colCase")}</th>
                        <th>{t(lang, "colStatus")}</th>
                        <th>{t(lang, "colSeverity")}</th>
                        <th>{t(lang, "colTitle")}</th>
                        <th>{t(lang, "colTarget")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {findings.map(({ case_id, finding }) => (
                        <tr
                          key={`${case_id}:${finding.id}`}
                          style={{ cursor: "pointer" }}
                          onClick={() => onOpenCase(case_id, "findings", finding.id)}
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
                          <td>{finding.title}</td>
                          <td className="mono td-cmd text-secondary">{finding.target}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </>
        )}

        {/* TAB 4: SHARED CREDENTIAL VAULT & RECON BOARD */}
        {tab === "vault" && (
          <>
            <div className="panel">
              <h3>
                <span>
                  {t(lang, "credVaultTitle")} ({authProfiles.length})
                </span>
              </h3>
              <p className="panel-subnote">{t(lang, "credVaultHint")}</p>
              <div className="target-add-row" style={{ marginBottom: 8 }}>
                <input
                  className="input mono"
                  style={{ flex: "0 0 130px" }}
                  placeholder={t(lang, "credRolePlaceholder")}
                  value={newRoleName}
                  onChange={(e) => {
                    setNewRoleName(e.target.value);
                    if (authFeedback?.kind === "error") setAuthFeedback(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleAddSharedAuthProfile();
                    }
                  }}
                />
                <select
                  className="select mono"
                  style={{ flex: "0 0 150px" }}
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
                    style={{ flex: "0 0 155px" }}
                    placeholder={t(lang, "credCustomHeaderNamePlaceholder")}
                    value={newCustomHeaderName}
                    onChange={(e) => {
                      setNewCustomHeaderName(e.target.value);
                      if (authFeedback?.kind === "error") setAuthFeedback(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void handleAddSharedAuthProfile();
                      }
                    }}
                  />
                )}
                <input
                  className="input mono"
                  style={{ flex: "1 1 180px", minWidth: 120 }}
                  placeholder={t(lang, "credHeaderPlaceholder")}
                  value={newRoleVal}
                  onChange={(e) => {
                    setNewRoleVal(e.target.value);
                    if (authFeedback?.kind === "error") setAuthFeedback(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleAddSharedAuthProfile();
                    }
                  }}
                />
                <input
                  className="input"
                  style={{ flex: "0 1 120px", minWidth: 80 }}
                  placeholder={lang === "zh" ? "备注" : "Notes"}
                  value={newRoleNotes}
                  onChange={(e) => setNewRoleNotes(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleAddSharedAuthProfile();
                    }
                  }}
                />
                <button
                  type="button"
                  className="btn btn-primary td-nowrap"
                  onClick={() => void handleAddSharedAuthProfile()}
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
              {authProfiles.map((p) => (
                <div key={p.id} className="policy-item" style={{ marginBottom: 6 }}>
                  <div className="row" style={{ gap: 6, flex: 1, minWidth: 0, flexWrap: "wrap" }}>
                    <span className="badge mono">{p.role}</span>
                    <span className="badge b-blue mono">{p.header_name}</span>
                    <span
                      className="mono text-secondary"
                      style={{
                        fontSize: 12,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        maxWidth: 360,
                      }}
                    >
                      {p.header_value}
                    </span>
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
                          setNewCustomHeaderName(hn);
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
                      onClick={async () => {
                        try {
                          await api.writeProgramSharedFile(
                            program.id,
                            "auth_profiles.json",
                            "[]",
                            false,
                            { deleteRole: p.role }
                          );
                          await refresh();
                          flash(t(lang, "credSaved"));
                        } catch (err) {
                          setError((err as Error).message);
                        }
                      }}
                    >
                      <IconX size={13} />
                    </button>
                  </div>
                </div>
              ))}
            </div>

            <div className="panel">
              <h3>
                <span>{t(lang, "reconStateTitle")}</span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={!reconDirty && !reconText.trim()}
                  onClick={async () => {
                    const textSent = reconText;
                    const baseSent = reconBaseText;
                    try {
                      await api.writeProgramSharedFile(
                        program.id,
                        "RECON_STATE.md",
                        textSent,
                        false,
                        { baseContent: baseSent }
                      );
                      setReconBaseText(textSent);
                      if (reconTextRef.current === textSent) {
                        setReconDirty(false);
                        reconDirtyRef.current = false;
                      }
                      await refresh();
                      flash(t(lang, "reconSaved"));
                    } catch (err) {
                      setError((err as Error).message);
                    }
                  }}
                >
                  <IconCheck size={13} />
                  {t(lang, "save")}
                </button>
              </h3>
              <textarea
                className="textarea mono"
                rows={9}
                value={reconText}
                placeholder="# Asset-wide SSO endpoints, shared JWT keys, gateway headers, common architecture notes..."
                onChange={(e) => {
                  setReconText(e.target.value);
                  setReconDirty(true);
                }}
              />
            </div>
          </>
        )}
      </div>
    </div>
  );
}
