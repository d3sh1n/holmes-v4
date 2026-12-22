import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../api";
import type { Lang } from "../i18n";
import type {
  OperatorActionItem,
  OperatorActionKind,
  OperatorActionPriority,
  OperatorActionStatus,
  SubmitOperatorActionPayload,
  TargetSpec,
} from "../types";
import {
  IconAlertTriangle,
  IconCheck,
  IconFileText,
  IconGlobe,
  IconLock,
  IconRefresh,
  IconSparkles,
  IconUpload,
  IconX,
} from "./Icons";

type FilterBucket = "all" | "pending" | "verifying" | "verified" | "closed";

interface OperatorActionInboxProps {
  caseId: string;
  lang: Lang;
  stateOperatorActions?: Record<string, OperatorActionItem>;
  programId?: string | null;
  isolateCaseScope?: boolean;
  hasRepoTarget?: boolean;
  onRefreshCase: () => Promise<void> | void;
  onOpenArtifact: (hash: string) => void;
  onJumpToBrowser: () => void;
}

function targetSpecLabel(t: TargetSpec): string {
  switch (t.kind) {
    case "organization":
      return `org:${t.name || t.id}`;
    case "domain_wildcard":
      return t.pattern;
    case "web_origin":
      return t.origin;
    case "host_port":
      return t.port ? `${t.host}:${t.port}` : t.host;
    case "cidr":
      return t.cidr;
    case "repo_path":
      return `repo:${t.id}`;
    case "binary_file":
      return `binary:${t.id}`;
    case "container_lab":
      return `lab:${t.id} (${t.image})`;
  }
}

function statusBucket(status: OperatorActionStatus): FilterBucket {
  if (status === "open" || status === "needs_retry" || status === "expired") {
    return "pending";
  }
  if (status === "submitted" || status === "verifying") {
    return "verifying";
  }
  if (status === "verified") {
    return "verified";
  }
  return "closed";
}

function priorityRank(p: OperatorActionPriority): number {
  if (p === "critical") return 3;
  if (p === "high") return 2;
  return 1;
}

function sortItems(list: OperatorActionItem[]): OperatorActionItem[] {
  const order = (s: OperatorActionStatus) => {
    const b = statusBucket(s);
    if (b === "pending") return 0;
    if (b === "verifying") return 1;
    if (b === "verified") return 2;
    return 3;
  };
  return [...list].sort((a, b) => {
    const bo = order(a.status) - order(b.status);
    if (bo !== 0) return bo;
    const pr = priorityRank(b.priority) - priorityRank(a.priority);
    if (pr !== 0) return pr;
    const rv = (b.updated_at_revision || 0) - (a.updated_at_revision || 0);
    if (rv !== 0) return rv;
    return a.id.localeCompare(b.id);
  });
}

function kindLabel(kind: OperatorActionKind["kind"], lang: Lang): string {
  const zh = lang === "zh";
  switch (kind) {
    case "credential_delivery":
      return zh ? "凭证交付" : "Credentials";
    case "data_or_env_prep":
      return zh ? "测试数据 / 环境" : "Test Data / Env";
    case "explicit_grant":
      return zh ? "显式风险 / 计费授权" : "Explicit Grant";
    case "scope_expansion":
      return zh ? "范围扩充 / 灰盒升级" : "Scope / Greybox";
    case "manual_challenge":
      return zh ? "人工人机 / MFA 验证" : "Manual Challenge";
    case "context_or_file_delivery":
      return zh ? "架构背景 / 文件补充" : "Context / File";
  }
}

function statusLabel(status: OperatorActionStatus, lang: Lang): string {
  const zh = lang === "zh";
  switch (status) {
    case "open":
      return zh ? "待处理" : "Open";
    case "submitted":
      return zh ? "已提交 · 排队校验" : "Submitted";
    case "verifying":
      return zh ? "自动验证中…" : "Verifying…";
    case "verified":
      return zh ? "已验证就绪" : "Verified";
    case "needs_retry":
      return zh ? "校验失败 · 需重试" : "Needs Retry";
    case "expired":
      return zh ? "已失效 · 请刷新" : "Expired";
    case "declined":
      return zh ? "已跳过" : "Declined";
    case "obsolete":
      return zh ? "已自动过时" : "Obsolete";
  }
}

function priorityLabel(p: OperatorActionPriority): string {
  if (p === "critical") return "P0";
  if (p === "high") return "P1";
  return "P2";
}

interface CardDraft {
  rawCred: string;
  headerName: string;
  browserSlot: string;
  autoSlim: boolean;
  shareWithProgram: boolean;
  fixtures: Array<{ key: string; value: string }>;
  selectedTargets: boolean[];
  upgradeGreybox: boolean;
  confirmGrant: boolean;
  contextAnswer: string;
  uploadFilename: string;
  uploadContentUtf8: string;
  uploadContentBase64: string;
  operatorNote: string;
  declineOpen: boolean;
  declineReason: string;
}

function initDraft(
  item: OperatorActionItem,
  canShare: boolean,
  hasRepoTarget: boolean
): CardDraft {
  const k = item.kind;
  const fixturePairs: Array<{ key: string; value: string }> =
    k.kind === "data_or_env_prep" && k.fixture_keys && k.fixture_keys.length > 0
      ? k.fixture_keys.map((fk) => ({
          key: fk,
          value: item.submission?.fixture_values?.[fk] || "",
        }))
      : [{ key: "", value: "" }];
  const targetFlags =
    k.kind === "scope_expansion" ? k.proposed_targets.map(() => true) : [];
  return {
    rawCred: "",
    headerName: k.kind === "credential_delivery" ? k.header_hint || "" : "",
    browserSlot:
      k.kind === "credential_delivery" || k.kind === "manual_challenge"
        ? k.browser_slot_hint || ""
        : "",
    autoSlim: true,
    shareWithProgram: canShare,
    fixtures: fixturePairs,
    selectedTargets: targetFlags,
    upgradeGreybox:
      k.kind === "scope_expansion"
        ? Boolean(k.allow_greybox_online_upgrade || hasRepoTarget)
        : false,
    confirmGrant: false,
    contextAnswer: item.submission?.context_answer || "",
    uploadFilename:
      k.kind === "context_or_file_delivery" ? k.target_workspace_path || "" : "",
    uploadContentUtf8: "",
    uploadContentBase64: "",
    operatorNote: "",
    declineOpen: false,
    declineReason: "",
  };
}

export function OperatorActionInbox({
  caseId,
  lang,
  stateOperatorActions,
  programId,
  isolateCaseScope,
  hasRepoTarget = false,
  onRefreshCase,
  onOpenArtifact,
  onJumpToBrowser,
}: OperatorActionInboxProps) {
  const zh = lang === "zh";
  const [filter, setFilter] = useState<FilterBucket>("all");
  const [serverItems, setServerItems] = useState<OperatorActionItem[] | null>(null);
  const [canShare, setCanShare] = useState<boolean>(
    Boolean(programId && !isolateCaseScope)
  );
  const [serverHasRepo, setServerHasRepo] = useState<boolean>(hasRepoTarget);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedbackById, setFeedbackById] = useState<
    Record<string, { tone: "ok" | "warn" | "err"; text: string }>
  >({});
  const [drafts, setDrafts] = useState<Record<string, CardDraft>>({});

  const fetchList = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getOperatorActions(caseId);
      setServerItems(res.items || []);
      setCanShare(Boolean(res.can_share_with_program));
      setServerHasRepo(Boolean(res.has_repo_target));
    } catch {
      // Fallback cleanly to `stateOperatorActions` snapshot.
    } finally {
      setLoading(false);
    }
  }, [caseId]);

  const stateFingerprint = useMemo(() => {
    const vals = Object.values(stateOperatorActions || {});
    return vals
      .map((x) => `${x.id}:${x.status}:${x.updated_at_revision}`)
      .sort()
      .join("|");
  }, [stateOperatorActions]);

  useEffect(() => {
    void fetchList();
  }, [fetchList, stateFingerprint]);

  const items = useMemo(() => {
    if (serverItems !== null) {
      return sortItems(serverItems);
    }
    return sortItems(Object.values(stateOperatorActions || {}));
  }, [serverItems, stateOperatorActions]);

  const counts = useMemo(() => {
    let pending = 0;
    let verifying = 0;
    let verified = 0;
    let closed = 0;
    for (const it of items) {
      const b = statusBucket(it.status);
      if (b === "pending") pending += 1;
      else if (b === "verifying") verifying += 1;
      else if (b === "verified") verified += 1;
      else closed += 1;
    }
    return { all: items.length, pending, verifying, verified, closed };
  }, [items]);

  const filteredItems = useMemo(() => {
    if (filter === "all") return items;
    return items.filter((it) => statusBucket(it.status) === filter);
  }, [items, filter]);

  const getDraft = (item: OperatorActionItem): CardDraft =>
    drafts[item.id] ?? initDraft(item, canShare, serverHasRepo || hasRepoTarget);

  const patchDraft = (item: OperatorActionItem, patch: Partial<CardDraft>) => {
    setDrafts((prev) => ({
      ...prev,
      [item.id]: {
        ...(prev[item.id] ?? initDraft(item, canShare, serverHasRepo || hasRepoTarget)),
        ...patch,
      },
    }));
  };

  async function handleSubmit(item: OperatorActionItem) {
    const d = getDraft(item);
    const payload: SubmitOperatorActionPayload = {
      operator_note: d.operatorNote.trim() || undefined,
      share_with_program: canShare ? d.shareWithProgram : false,
    };

    if (
      item.kind.kind === "credential_delivery" ||
      item.kind.kind === "manual_challenge"
    ) {
      if (d.rawCred.trim()) {
        payload.raw_cookie_or_header_or_curl = d.rawCred.trim();
      }
      if (d.headerName.trim()) {
        payload.header_name = d.headerName.trim();
      }
      if (d.browserSlot.trim()) {
        payload.browser_slot = d.browserSlot.trim();
      }
      payload.auto_slim_cookie = d.autoSlim;
    } else if (item.kind.kind === "data_or_env_prep") {
      const map: Record<string, string> = {};
      for (const row of d.fixtures) {
        if (row.key.trim() && row.value.trim()) {
          map[row.key.trim()] = row.value.trim();
        }
      }
      if (Object.keys(map).length > 0) {
        payload.fixture_values = map;
      }
    } else if (item.kind.kind === "explicit_grant") {
      if (!d.confirmGrant) {
        setFeedbackById((p) => ({
          ...p,
          [item.id]: {
            tone: "err",
            text: zh
              ? "请先勾选风险与授权确认框。"
              : "Please check the explicit authorization box first.",
          },
        }));
        return;
      }
      payload.confirm_grant = true;
    } else if (item.kind.kind === "scope_expansion") {
      const chosen = item.kind.proposed_targets.filter(
        (_, idx) => d.selectedTargets[idx] !== false
      );
      if (chosen.length === 0) {
        setFeedbackById((p) => ({
          ...p,
          [item.id]: {
            tone: "err",
            text: zh ? "请至少勾选一个目标。" : "Select at least one target.",
          },
        }));
        return;
      }
      payload.approved_targets = chosen;
      payload.upgrade_to_greybox = d.upgradeGreybox;
    } else if (item.kind.kind === "context_or_file_delivery") {
      if (d.contextAnswer.trim()) {
        payload.context_answer = d.contextAnswer.trim();
      }
      if (d.uploadFilename.trim() && (d.uploadContentUtf8 || d.uploadContentBase64)) {
        payload.upload_filename = d.uploadFilename.trim();
        if (d.uploadContentBase64) {
          payload.upload_content_base64 = d.uploadContentBase64;
        } else {
          payload.upload_content_utf8 = d.uploadContentUtf8;
        }
      }
    }

    setBusyId(item.id);
    try {
      const res = await api.submitOperatorAction(caseId, item.id, payload);
      const warn = res.cookie_slim_warning;
      if (res.verified_sync === false) {
        setFeedbackById((p) => ({
          ...p,
          [item.id]: {
            tone: "err",
            text:
              res.item?.close_or_expiry_reason ||
              (zh ? "自动校验未通过，请查看详情并重试。" : "Verification failed; see details."),
          },
        }));
      } else if (warn) {
        setFeedbackById((p) => ({
          ...p,
          [item.id]: { tone: "warn", text: warn },
        }));
      } else {
        setFeedbackById((p) => ({
          ...p,
          [item.id]: {
            tone: "ok",
            text:
              res.verified_sync === true
                ? zh
                  ? "已验证通过并自动唤醒受阻测试意图！"
                  : "Verified and unparked dependent intents!"
                : zh
                  ? "已安全入库，后台验证器正在自动校验…"
                  : "Submitted securely; verifier is checking…",
          },
        }));
      }
      // Clear raw credential input immediately from browser memory.
      patchDraft(item, { rawCred: "", uploadContentBase64: "", uploadContentUtf8: "" });
      await fetchList();
      await onRefreshCase();
    } catch (e) {
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: "err",
          text: e instanceof Error ? e.message : String(e),
        },
      }));
    } finally {
      setBusyId(null);
    }
  }

  async function handleReverify(item: OperatorActionItem) {
    setBusyId(item.id);
    try {
      const res = await api.reverifyOperatorAction(caseId, item.id);
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: res.verified_sync === false ? "err" : "ok",
          text:
            res.verified_sync === true
              ? zh
                ? "重新验证通过！"
                : "Re-verification passed!"
              : res.verified_sync === false
                ? res.item?.close_or_expiry_reason ||
                  (zh ? "重新验证仍未通过。" : "Re-verification failed.")
                : zh
                  ? "已派发重新验证…"
                  : "Re-verification queued…",
        },
      }));
      await fetchList();
      await onRefreshCase();
    } catch (e) {
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: "err",
          text: e instanceof Error ? e.message : String(e),
        },
      }));
    } finally {
      setBusyId(null);
    }
  }

  async function handleDecline(item: OperatorActionItem) {
    const d = getDraft(item);
    setBusyId(item.id);
    try {
      await api.declineOperatorAction(
        caseId,
        item.id,
        d.declineReason.trim() || undefined
      );
      patchDraft(item, { declineOpen: false, declineReason: "" });
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: "warn",
          text: zh
            ? "已标记跳过并剪枝对应受阻方向，Agent 不会再重复请求。"
            : "Declined and pruned dependent parked intents.",
        },
      }));
      await fetchList();
      await onRefreshCase();
    } catch (e) {
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: "err",
          text: e instanceof Error ? e.message : String(e),
        },
      }));
    } finally {
      setBusyId(null);
    }
  }

  async function handleReopen(item: OperatorActionItem) {
    setBusyId(item.id);
    try {
      await api.reopenOperatorAction(
        caseId,
        item.id,
        zh ? "操作员重新开启此项协助" : "Reopened by operator"
      );
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: "ok",
          text: zh ? "已重新开启，可立即交付内容。" : "Reopened and ready for delivery.",
        },
      }));
      await fetchList();
      await onRefreshCase();
    } catch (e) {
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: "err",
          text: e instanceof Error ? e.message : String(e),
        },
      }));
    } finally {
      setBusyId(null);
    }
  }

  function handleFilePick(item: OperatorActionItem, file: File | null) {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setFeedbackById((p) => ({
        ...p,
        [item.id]: {
          tone: "err",
          text: zh ? "文件超过 2MB 上限。" : "File exceeds 2MB limit.",
        },
      }));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = typeof reader.result === "string" ? reader.result : "";
      const comma = dataUrl.indexOf(",");
      const b64 = comma >= 0 ? dataUrl.slice(comma + 1) : "";
      patchDraft(item, {
        uploadFilename: file.name,
        uploadContentBase64: b64,
        uploadContentUtf8: "",
      });
    };
    reader.readAsDataURL(file);
  }

  return (
    <div className="opact-wrap">
      <div className="panel opact-header-panel">
        <div className="opact-header-row">
          <div>
            <h3 style={{ margin: 0 }}>
              <span className="row" style={{ gap: 8 }}>
                <IconSparkles size={15} style={{ color: "var(--sem-amber)" }} />
                <span>
                  {zh
                    ? "待人工协助清单（Operator Action Inbox）"
                    : "Operator Action Inbox"}
                </span>
              </span>
            </h3>
            <p className="text-secondary" style={{ margin: "6px 0 0", fontSize: 12.5 }}>
              {zh
                ? "Agent 遇到必须由人工介入的前置条件（多角色登录/MFA、测试业务数据、显式风险授权、范围扩充/灰盒升级、补充架构文件）会自动归并至此；您提交后系统将自动校验并唤醒受阻测试意图，原始凭证仅写入加密 Vault，绝不落入账本。"
                : "Human-in-the-loop blockers consolidated by agents. Submissions are verified automatically to unpark blocked intents; raw secrets stay in the encrypted Vault and never enter the event ledger."}
            </p>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            disabled={loading}
            onClick={() => void fetchList()}
          >
            <IconRefresh size={13} />
            <span>{zh ? "刷新" : "Refresh"}</span>
          </button>
        </div>

        <div className="opact-filter-bar">
          {(
            [
              ["all", zh ? "全部" : "All", counts.all],
              ["pending", zh ? "待处理 / 重试 / 过期" : "Pending", counts.pending],
              ["verifying", zh ? "验证中" : "Verifying", counts.verifying],
              ["verified", zh ? "已就绪" : "Verified", counts.verified],
              ["closed", zh ? "已跳过 / 过时" : "Closed", counts.closed],
            ] as Array<[FilterBucket, string, number]>
          ).map(([bucket, label, cnt]) => (
            <button
              key={bucket}
              type="button"
              className={`opact-filter-pill ${filter === bucket ? "active" : ""} ${
                bucket === "pending" && cnt > 0 ? "has-pending" : ""
              }`}
              onClick={() => setFilter(bucket)}
            >
              <span>{label}</span>
              <span className="opact-pill-count">{cnt}</span>
            </button>
          ))}
        </div>
      </div>

      {filteredItems.length === 0 ? (
        <div className="panel">
          <div className="empty">
            {items.length === 0
              ? zh
                ? "当前没有需要人工协助的前置事项，Agent 正在自主推进。"
                : "No operator action items right now — agents are progressing autonomously."
              : zh
                ? "当前筛选分组下暂无卡片。"
                : "No cards match the selected filter."}
          </div>
        </div>
      ) : (
        <div className="opact-list">
          {filteredItems.map((item) => {
            const d = getDraft(item);
            const isBusy = busyId === item.id;
            const fb = feedbackById[item.id];
            const canSubmit =
              item.status === "open" ||
              item.status === "needs_retry" ||
              item.status === "expired" ||
              item.status === "verified";
            const lastAttempt =
              item.verification_history && item.verification_history.length > 0
                ? item.verification_history[item.verification_history.length - 1]
                : null;

            return (
              <div
                key={item.id}
                className={`panel opact-card opact-status-${item.status}`}
              >
                <div className="opact-card-head">
                  <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                    <span className={`badge opact-prio-${item.priority}`}>
                      {priorityLabel(item.priority)}
                    </span>
                    <span className={`badge opact-badge-${item.status}`}>
                      {statusLabel(item.status, lang)}
                    </span>
                    <span className="badge">{kindLabel(item.kind.kind, lang)}</span>
                    <strong className="opact-card-title">{item.title}</strong>
                  </div>
                  <span className="mono text-secondary" style={{ fontSize: 11 }}>
                    {item.id} · r{item.updated_at_revision}
                  </span>
                </div>

                <div className="opact-meta-grid">
                  <div>
                    <div className="opact-label">{zh ? "阻塞原因" : "Why Blocked"}</div>
                    <div className="opact-text">{item.why_blocked}</div>
                  </div>
                  <div>
                    <div className="opact-label">
                      {zh ? "解锁价值" : "Expected Unlock Value"}
                    </div>
                    <div className="opact-text">{item.expected_unlock_value}</div>
                  </div>
                </div>

                {item.instructions.length > 0 && (
                  <div className="opact-steps">
                    <div className="opact-label">
                      {zh ? "请按步骤操作" : "Instructions"}
                    </div>
                    <ol className="opact-step-list">
                      {item.instructions.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ol>
                  </div>
                )}

                <div className="opact-tags-row">
                  {(item.blocked_intent_ids || []).map((iid) => (
                    <span key={iid} className="badge mono">
                      Intent: {iid}
                    </span>
                  ))}
                  {(item.blocked_goal_ids || []).map((gid) => (
                    <span key={gid} className="badge mono">
                      Goal: {gid}
                    </span>
                  ))}
                  {(item.unparked_intent_ids || []).map((uid) => (
                    <span key={`unp-${uid}`} className="badge mono opact-badge-verified">
                      ✓ Unparked: {uid}
                    </span>
                  ))}
                  {(item.evidence_artifact_hashes || []).map((h) => (
                    <button
                      key={h}
                      type="button"
                      className="btn btn-xs mono"
                      onClick={() => onOpenArtifact(h)}
                    >
                      <IconFileText size={11} />
                      <span>{h.slice(0, 10)}</span>
                    </button>
                  ))}
                </div>

                {(item.status === "needs_retry" ||
                  item.status === "expired" ||
                  (lastAttempt && !lastAttempt.passed)) && (
                  <div className="opact-callout opact-callout-err">
                    <IconAlertTriangle size={14} />
                    <div style={{ flex: 1 }}>
                      <strong>
                        {item.status === "expired"
                          ? zh
                            ? "凭证 / 授权已失效，请重新交付刷新："
                            : "Expired — please refresh:"
                          : zh
                            ? "上次自动校验未通过："
                            : "Last verification failed:"}
                      </strong>{" "}
                      <span>{item.close_or_expiry_reason || lastAttempt?.summary}</span>
                    </div>
                    {item.submission && (
                      <button
                        type="button"
                        className="btn btn-xs"
                        disabled={isBusy}
                        onClick={() => void handleReverify(item)}
                      >
                        <IconRefresh size={12} />
                        <span>{zh ? "重新验证" : "Re-verify"}</span>
                      </button>
                    )}
                  </div>
                )}

                {item.status === "verified" && lastAttempt && (
                  <div className="opact-callout opact-callout-ok">
                    <IconCheck size={14} />
                    <div style={{ flex: 1 }}>
                      <strong>{zh ? "校验通过：" : "Verified:"}</strong>{" "}
                      <span>{lastAttempt.summary}</span>
                      {item.submission?.slim_profile_name && (
                        <span className="mono" style={{ marginLeft: 8 }}>
                          (slim: {item.submission.slim_profile_name})
                        </span>
                      )}
                      {item.submission?.saved_workspace_path && (
                        <span className="mono" style={{ marginLeft: 8 }}>
                          (file: {item.submission.saved_workspace_path})
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className="btn btn-xs"
                      disabled={isBusy}
                      onClick={() => void handleReverify(item)}
                    >
                      <IconRefresh size={12} />
                      <span>{zh ? "复验" : "Re-check"}</span>
                    </button>
                  </div>
                )}

                {fb && (
                  <div className={`opact-callout opact-callout-${fb.tone}`}>
                    <span>{fb.text}</span>
                  </div>
                )}

                {/* Inline Delivery Forms */}
                {canSubmit && (
                  <div className="opact-form">
                    {item.kind.kind === "credential_delivery" && (
                      <>
                        <div className="opact-inline-meta mono">
                          <span>role={item.kind.role_name}</span>
                          <span>origin={item.kind.target_origin}</span>
                          {item.kind.login_url && (
                            <a
                              href={item.kind.login_url}
                              target="_blank"
                              rel="noreferrer"
                              className="opact-link"
                            >
                              {item.kind.login_url}
                            </a>
                          )}
                        </div>
                        <textarea
                          className="input mono"
                          rows={3}
                          placeholder={
                            zh
                              ? "直接粘贴 Cookie 字符串、Authorization: Bearer ... 或浏览器复制的整段 curl 命令（仅加密写入 Vault，绝不落入账本）"
                              : "Paste Cookie string, Authorization header, or full curl command (stored in Vault only)"
                          }
                          value={d.rawCred}
                          onChange={(e) =>
                            patchDraft(item, { rawCred: e.target.value })
                          }
                        />
                        <div className="opact-form-row">
                          <input
                            className="input mono"
                            placeholder={
                              zh
                                ? "可选自定义 Header 名（如 X-Token）"
                                : "Optional header name (e.g. X-Token)"
                            }
                            value={d.headerName}
                            onChange={(e) =>
                              patchDraft(item, { headerName: e.target.value })
                            }
                          />
                          <input
                            className="input mono"
                            placeholder={
                              zh
                                ? "或填写已登录浏览器槽位名（如 browser_a）"
                                : "Or browser slot name (e.g. browser_a)"
                            }
                            value={d.browserSlot}
                            onChange={(e) =>
                              patchDraft(item, { browserSlot: e.target.value })
                            }
                          />
                        </div>
                        <div className="opact-check-row">
                          <label className="opact-checkbox">
                            <input
                              type="checkbox"
                              checked={d.autoSlim}
                              onChange={(e) =>
                                patchDraft(item, { autoSlim: e.target.checked })
                              }
                            />
                            <span>
                              {zh
                                ? "Cookie > 3.5KB 时自动生成瘦身凭证（<role>_slim）避免网关 431/400"
                                : "Auto-create <role>_slim when Cookie > 3.5KB"}
                            </span>
                          </label>
                          {canShare && (
                            <label className="opact-checkbox">
                              <input
                                type="checkbox"
                                checked={d.shareWithProgram}
                                onChange={(e) =>
                                  patchDraft(item, {
                                    shareWithProgram: e.target.checked,
                                  })
                                }
                              />
                              <span>
                                {zh
                                  ? "同步至所属资产项目共享凭证库"
                                  : "Sync to AssetProgram shared Vault"}
                              </span>
                            </label>
                          )}
                        </div>
                      </>
                    )}

                    {item.kind.kind === "manual_challenge" && (
                      <>
                        <div className="opact-inline-meta mono">
                          <span>origin={item.kind.target_origin}</span>
                          {item.kind.browser_slot_hint && (
                            <span>slot={item.kind.browser_slot_hint}</span>
                          )}
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={onJumpToBrowser}
                          >
                            <IconGlobe size={12} />
                            <span>
                              {zh ? "前往浏览器接管面板" : "Open Browser Tab"}
                            </span>
                          </button>
                        </div>
                        <textarea
                          className="input mono"
                          rows={2}
                          placeholder={
                            zh
                              ? "可选：若在外部浏览器完成了验证，可直接粘贴最新 Cookie 或 curl；若在内置浏览器槽位完成则直接点击下方确认"
                              : "Optional: paste refreshed Cookie/curl if solved externally, or click confirm to sync from browser slot"
                          }
                          value={d.rawCred}
                          onChange={(e) =>
                            patchDraft(item, { rawCred: e.target.value })
                          }
                        />
                      </>
                    )}

                    {item.kind.kind === "data_or_env_prep" && (
                      <div className="opact-kv-list">
                        <div className="opact-inline-meta mono">
                          <span>origin={item.kind.target_origin}</span>
                          <span>object={item.kind.expected_object_kind}</span>
                          {item.kind.owner_role && (
                            <span>owner={item.kind.owner_role}</span>
                          )}
                        </div>
                        {d.fixtures.map((row, idx) => (
                          <div key={idx} className="opact-form-row">
                            <input
                              className="input mono"
                              placeholder={zh ? "键名（如 order_id）" : "Key (e.g. order_id)"}
                              value={row.key}
                              onChange={(e) => {
                                const next = [...d.fixtures];
                                next[idx] = { ...row, key: e.target.value };
                                patchDraft(item, { fixtures: next });
                              }}
                            />
                            <input
                              className="input mono"
                              placeholder={zh ? "测试对象值" : "Fixture value"}
                              value={row.value}
                              onChange={(e) => {
                                const next = [...d.fixtures];
                                next[idx] = { ...row, value: e.target.value };
                                patchDraft(item, { fixtures: next });
                              }}
                            />
                          </div>
                        ))}
                        <button
                          type="button"
                          className="btn btn-xs"
                          onClick={() =>
                            patchDraft(item, {
                              fixtures: [...d.fixtures, { key: "", value: "" }],
                            })
                          }
                        >
                          {zh ? "+ 添加测试对象键值" : "+ Add fixture"}
                        </button>
                      </div>
                    )}

                    {item.kind.kind === "explicit_grant" && (
                      <div className="opact-grant-box">
                        <div className="opact-inline-meta mono">
                          <IconLock size={13} />
                          <span>grant_key={item.kind.grant_key}</span>
                          <span>capability={item.kind.capability_name}</span>
                          {item.kind.max_uses && (
                            <span>max_uses={item.kind.max_uses}</span>
                          )}
                        </div>
                        <div className="opact-text">
                          <strong>{zh ? "风险/计费说明：" : "Cost / Risk:"}</strong>{" "}
                          {item.kind.cost_or_risk_note}
                        </div>
                        {item.kind.cleanup_plan && (
                          <div className="opact-text">
                            <strong>{zh ? "清理计划：" : "Cleanup Plan:"}</strong>{" "}
                            {item.kind.cleanup_plan}
                          </div>
                        )}
                        <label className="opact-checkbox" style={{ marginTop: 6 }}>
                          <input
                            type="checkbox"
                            checked={d.confirmGrant}
                            onChange={(e) =>
                              patchDraft(item, { confirmGrant: e.target.checked })
                            }
                          />
                          <span>
                            {zh
                              ? "我已知晓上述风险/计费与清理方案，显式授权执行"
                              : "I acknowledge the risk/cost & cleanup plan and explicitly grant permission"}
                          </span>
                        </label>
                      </div>
                    )}

                    {item.kind.kind === "scope_expansion" && (
                      <div className="opact-scope-box">
                        <div className="opact-text" style={{ marginBottom: 6 }}>
                          <strong>{zh ? "扩充理由：" : "Justification:"}</strong>{" "}
                          {item.kind.justification}
                        </div>
                        <div className="opact-check-col">
                          {item.kind.proposed_targets.map((t, idx) => (
                            <label key={idx} className="opact-checkbox mono">
                              <input
                                type="checkbox"
                                checked={d.selectedTargets[idx] !== false}
                                onChange={(e) => {
                                  const next = [...d.selectedTargets];
                                  next[idx] = e.target.checked;
                                  patchDraft(item, { selectedTargets: next });
                                }}
                              />
                              <span>{targetSpecLabel(t)}</span>
                            </label>
                          ))}
                        </div>
                        <div className="opact-check-row" style={{ marginTop: 6 }}>
                          {(item.kind.allow_greybox_online_upgrade ||
                            serverHasRepo ||
                            hasRepoTarget) && (
                            <label className="opact-checkbox">
                              <input
                                type="checkbox"
                                checked={d.upgradeGreybox}
                                onChange={(e) =>
                                  patchDraft(item, {
                                    upgradeGreybox: e.target.checked,
                                  })
                                }
                              />
                              <span>
                                {zh
                                  ? "同步升级为灰盒在线验证（将受阻白盒意图升级为 HttpCore 工具链）"
                                  : "Upgrade blocked whitebox intents to Greybox HttpCore"}
                              </span>
                            </label>
                          )}
                          {canShare && (
                            <label className="opact-checkbox">
                              <input
                                type="checkbox"
                                checked={d.shareWithProgram}
                                onChange={(e) =>
                                  patchDraft(item, {
                                    shareWithProgram: e.target.checked,
                                  })
                                }
                              />
                              <span>
                                {zh
                                  ? "同步新增目标至所属资产项目"
                                  : "Sync targets to AssetProgram"}
                              </span>
                            </label>
                          )}
                        </div>
                      </div>
                    )}

                    {item.kind.kind === "context_or_file_delivery" && (
                      <>
                        <div className="opact-inline-meta mono">
                          <span>target={item.kind.target}</span>
                          {item.kind.target_workspace_path && (
                            <span>
                              path=operator_context/{item.kind.target_workspace_path}
                            </span>
                          )}
                        </div>
                        <div className="opact-text">
                          {item.kind.question_or_file_spec}
                        </div>
                        <textarea
                          className="input"
                          rows={3}
                          placeholder={
                            zh
                              ? "直接输入架构答复、网关规则或环境背景说明…"
                              : "Enter architecture clarification, gateway rules, or environment context…"
                          }
                          value={d.contextAnswer}
                          onChange={(e) =>
                            patchDraft(item, { contextAnswer: e.target.value })
                          }
                        />
                        <div className="opact-form-row">
                          <label className="btn btn-sm opact-upload-btn">
                            <IconUpload size={13} />
                            <span>
                              {d.uploadFilename
                                ? `${zh ? "已选文件" : "File"}: ${d.uploadFilename}`
                                : zh
                                  ? "可选：上传配置文件 / 文档 (≤2MB)"
                                  : "Optional: Upload file (<=2MB)"}
                            </span>
                            <input
                              type="file"
                              style={{ display: "none" }}
                              onChange={(e) =>
                                handleFilePick(item, e.target.files?.[0] ?? null)
                              }
                            />
                          </label>
                        </div>
                      </>
                    )}

                    <div className="opact-actions-row">
                      <input
                        className="input"
                        style={{ flex: 1 }}
                        placeholder={
                          zh ? "可选备注（请勿填写敏感明文）" : "Optional note (no raw secrets)"
                        }
                        value={d.operatorNote}
                        onChange={(e) =>
                          patchDraft(item, { operatorNote: e.target.value })
                        }
                      />
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={isBusy}
                        onClick={() => void handleSubmit(item)}
                      >
                        <IconCheck size={13} />
                        <span>
                          {isBusy
                            ? zh
                              ? "提交校验中…"
                              : "Verifying…"
                            : item.status === "verified"
                              ? zh
                                ? "更新并重验"
                                : "Update & Re-verify"
                              : zh
                                ? "确认已完成并自动验证"
                                : "Submit & Auto-Verify"}
                        </span>
                      </button>
                      {item.status !== "verified" && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isBusy}
                          onClick={() =>
                            patchDraft(item, { declineOpen: !d.declineOpen })
                          }
                        >
                          <IconX size={13} />
                          <span>{zh ? "暂不提供 / 跳过" : "Skip / Decline"}</span>
                        </button>
                      )}
                    </div>

                    {d.declineOpen && (
                      <div className="opact-decline-box">
                        <input
                          className="input"
                          style={{ flex: 1 }}
                          placeholder={
                            zh
                              ? "跳过原因（例如：暂无第二个测试账号，跳过跨账号方向）"
                              : "Reason for skipping (e.g. No second account available)"
                          }
                          value={d.declineReason}
                          onChange={(e) =>
                            patchDraft(item, { declineReason: e.target.value })
                          }
                        />
                        <button
                          type="button"
                          className="btn btn-sm btn-amber"
                          disabled={isBusy}
                          onClick={() => void handleDecline(item)}
                        >
                          {zh ? "确认跳过此方向" : "Confirm Decline"}
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {item.status === "declined" && (
                  <div className="opact-callout opact-callout-warn">
                    <div style={{ flex: 1 }}>
                      <strong>{zh ? "已跳过：" : "Declined:"}</strong>{" "}
                      <span>{item.close_or_expiry_reason || "-"}</span>
                    </div>
                    <button
                      type="button"
                      className="btn btn-xs"
                      disabled={isBusy}
                      onClick={() => void handleReopen(item)}
                    >
                      <IconRefresh size={12} />
                      <span>{zh ? "重新开启" : "Reopen"}</span>
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
