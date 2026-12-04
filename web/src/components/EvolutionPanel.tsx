import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import type { Lang } from "../i18n";
import type {
  EvolutionSummaryResponse,
  EvolutionTuning,
  GlobalOperatorLanguage,
  TacticalPlaybookSpec,
} from "../types";
import { IconLayers, Switch } from "./Icons";

type EvoTab = "tuning" | "playbooks" | "operators" | "audit";

function buildClientPlainDiff(existing: string, proposed: string): string {
  const oldLines = existing.replace(/\r\n/g, "\n").split("\n");
  const newLines = proposed.replace(/\r\n/g, "\n").split("\n");
  const max = Math.max(oldLines.length, newLines.length);
  const out = ["--- existing", "+++ proposed"];
  for (let i = 0; i < max; i += 1) {
    const a = oldLines[i];
    const b = newLines[i];
    if (a !== undefined && b !== undefined) {
      if (a === b) {
        out.push(`  ${a}`);
      } else {
        out.push(`- ${a}`);
        out.push(`+ ${b}`);
      }
    } else if (a !== undefined) {
      out.push(`- ${a}`);
    } else if (b !== undefined) {
      out.push(`+ ${b}`);
    }
  }
  return out.join("\n");
}

export function EvolutionPanel({
  lang,
  onError,
}: {
  lang: Lang;
  onError: (msg: string) => void;
}) {
  const zh = lang === "zh";
  const [tab, setTab] = useState<EvoTab>("tuning");
  const [data, setData] = useState<EvolutionSummaryResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Layer 3: Tuning draft
  const [tuningDraft, setTuningDraft] = useState<EvolutionTuning>({
    max_tool_output_chars: 12000,
    http_batch_preview_bytes: 240,
    max_mounted_playbooks: 6,
    enable_two_stage_settlement: true,
  });

  // Layer 2: Playbook editor state
  const [editingPlaybook, setEditingPlaybook] = useState<TacticalPlaybookSpec | null>(null);
  const [pbTriggersText, setPbTriggersText] = useState("");

  // Layer 1: Operator inspect & creation / nomination promotion state
  const [inspectOpId, setInspectOpId] = useState<string | null>(null);
  const [nomDescById, setNomDescById] = useState<Record<string, string>>({});
  const [newOpId, setNewOpId] = useState("");
  const [newOpLang, setNewOpLang] = useState<GlobalOperatorLanguage>("python");
  const [newOpClass, setNewOpClass] = useState<"local_analysis" | "network_read">("network_read");
  const [newOpDesc, setNewOpDesc] = useState("");
  const [newOpScript, setNewOpScript] = useState("");
  const [snapNote, setSnapNote] = useState("");

  const reload = useCallback(async () => {
    try {
      const res = await api.getEvolution();
      setData(res);
      setTuningDraft(res.tuning);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }, [onError]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const handleSaveTuning = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      await api.saveEvolutionTuning(tuningDraft);
      await reload();
      setNotice(zh ? "已保存调优参数并记录哈希链审计日志" : "Saved tuning.json & appended audit log");
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleTogglePlaybook = async (pb: TacticalPlaybookSpec, enabled: boolean) => {
    setBusy(true);
    setNotice(null);
    try {
      await api.saveEvolutionPlaybook(pb.id, {
        title: pb.title,
        priority: pb.priority,
        enabled,
        triggers: pb.triggers,
        content: pb.content,
      });
      await reload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSavePlaybook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingPlaybook) return;
    setBusy(true);
    setNotice(null);
    try {
      const triggers = pbTriggersText
        .split(/[,，\n]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api.saveEvolutionPlaybook(editingPlaybook.id, {
        title: editingPlaybook.title,
        priority: editingPlaybook.priority,
        enabled: editingPlaybook.enabled,
        triggers,
        content: editingPlaybook.content,
      });
      setEditingPlaybook(null);
      await reload();
      setNotice(zh ? "已更新定长战法卡" : "Saved tactical playbook card");
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCreateOperator = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      await api.createEvolutionOperator({
        id: newOpId.trim(),
        language: newOpLang,
        enforced_action_class: newOpClass,
        description: newOpDesc.trim(),
        script: newOpScript,
      });
      setNewOpId("");
      setNewOpDesc("");
      setNewOpScript("");
      await reload();
      setNotice(
        zh
          ? "全局算子已入库（默认 enabled=false，请复核后手动开启）"
          : "Global operator registered (enabled=false by default)"
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePromoteNomination = async (nominationId: string) => {
    const desc = (nomDescById[nominationId] || "").trim();
    if (!desc) {
      onError(
        zh
          ? "操作员必须亲自编写算子描述（<= 160 字节）方可晋升提名"
          : "Operator must write a description (<= 160B) before promoting a nomination"
      );
      return;
    }
    setBusy(true);
    setNotice(null);
    try {
      await api.createEvolutionOperator({
        nomination_id: nominationId,
        description: desc,
      });
      await reload();
      setNotice(
        zh
          ? "提名已晋升至全局算子库（默认禁用，开启开关后生效）"
          : "Nomination promoted to global operators (disabled until toggled on)"
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleOperator = async (id: string, enabled: boolean) => {
    setBusy(true);
    setNotice(null);
    try {
      await api.toggleEvolutionOperator(id, enabled);
      await reload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSnapshot = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.snapshotEvolution(snapNote.trim() || undefined);
      setSnapNote("");
      await reload();
      setNotice(
        zh
          ? `已固化不可变代数快照 ${res.generation}`
          : `Created immutable generation snapshot ${res.generation}`
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const pbByteLen = editingPlaybook
    ? new TextEncoder().encode(editingPlaybook.content).length
    : 0;
  const newOpDescBytes = new TextEncoder().encode(newOpDesc).length;
  const existingForNew =
    (data && newOpId.trim() && data.operator_scripts[newOpId.trim()]) || "";

  return (
    <div className="panel">
      <h3>
        <span className="row" style={{ gap: 8 }}>
          <IconLayers size={15} />
          <span>
            {zh
              ? "操作员复利演进资产 (Evolution Assets — #83)"
              : "Operator Compounding Evolution Assets (#83)"}
          </span>
          {data && (
            <span className="badge mono">
              gen-{String(data.manifest.active_generation).padStart(4, "0")}
            </span>
          )}
        </span>
        <div className="row" style={{ gap: 6 }}>
          <input
            className="input mono"
            style={{ width: 180, height: 28, fontSize: 12 }}
            placeholder={zh ? "快照备注 (可选)" : "Snapshot note (optional)"}
            value={snapNote}
            onChange={(e) => setSnapNote(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={() => void handleSnapshot()}
          >
            {zh ? "固化代数快照" : "Snapshot Gen"}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={() => void reload()}
          >
            {zh ? "刷新" : "Refresh"}
          </button>
        </div>
      </h3>

      {data && (
        <div className="row mono text-secondary" style={{ gap: 12, fontSize: 11, marginBottom: 12 }}>
          <span>tuning:{data.manifest.tuning_digest.slice(0, 10)}</span>
          <span>playbooks:{data.manifest.playbooks_digest.slice(0, 10)}</span>
          <span>operators:{data.manifest.operators_digest.slice(0, 10)}</span>
          <span>audit:{data.audit.length}</span>
        </div>
      )}

      {notice && (
        <div className="alert-strip alert-strip-inline alert-ok" style={{ marginBottom: 12 }}>
          <span>{notice}</span>
          <button type="button" className="btn-ghost-xs" onClick={() => setNotice(null)}>
            ×
          </button>
        </div>
      )}

      <div className="row" style={{ gap: 6, marginBottom: 14 }}>
        <button
          type="button"
          className={`filter-chip ${tab === "tuning" ? "active" : ""}`}
          onClick={() => setTab("tuning")}
        >
          {zh ? "Layer 3 · 调优参数 (Tuning)" : "Layer 3 · Tuning"}
        </button>
        <button
          type="button"
          className={`filter-chip ${tab === "playbooks" ? "active" : ""}`}
          onClick={() => setTab("playbooks")}
        >
          {zh
            ? `Layer 2 · 定长战法槽 (${data?.playbooks.length ?? 0})`
            : `Layer 2 · Playbooks (${data?.playbooks.length ?? 0})`}
        </button>
        <button
          type="button"
          className={`filter-chip ${tab === "operators" ? "active" : ""}`}
          onClick={() => setTab("operators")}
        >
          {zh
            ? `Layer 1 · 受审全局算子 (${data?.operators.length ?? 0})`
            : `Layer 1 · Operators (${data?.operators.length ?? 0})`}
        </button>
        <button
          type="button"
          className={`filter-chip ${tab === "audit" ? "active" : ""}`}
          onClick={() => setTab("audit")}
        >
          {zh
            ? `BLAKE3 审计链 (${data?.audit.length ?? 0})`
            : `BLAKE3 Audit (${data?.audit.length ?? 0})`}
        </button>
      </div>

      {tab === "tuning" && (
        <form onSubmit={handleSaveTuning}>
          <div className="grid-auto">
            <div className="form-field">
              <label>{zh ? "单次工具折叠上限 (2000..64000 chars)" : "max_tool_output_chars (2000..64000)"}</label>
              <input
                type="number"
                className="input mono"
                min={2000}
                max={64000}
                value={tuningDraft.max_tool_output_chars}
                onChange={(e) =>
                  setTuningDraft({
                    ...tuningDraft,
                    max_tool_output_chars: Number(e.target.value) || 12000,
                  })
                }
              />
            </div>
            <div className="form-field">
              <label>
                {zh
                  ? "http_batch 净化预览字节 (0..1024 B)"
                  : "http_batch_preview_bytes (0..1024 B)"}
              </label>
              <input
                type="number"
                className="input mono"
                min={0}
                max={1024}
                value={tuningDraft.http_batch_preview_bytes}
                onChange={(e) =>
                  setTuningDraft({
                    ...tuningDraft,
                    http_batch_preview_bytes: Math.max(0, Number(e.target.value) || 0),
                  })
                }
              />
            </div>
            <div className="form-field">
              <label>
                {zh ? "单任务挂载战法卡上限 (1..6)" : "max_mounted_playbooks (1..6)"}
              </label>
              <input
                type="number"
                className="input mono"
                min={1}
                max={6}
                value={tuningDraft.max_mounted_playbooks}
                onChange={(e) =>
                  setTuningDraft({
                    ...tuningDraft,
                    max_mounted_playbooks: Math.min(6, Math.max(1, Number(e.target.value) || 6)),
                  })
                }
              />
            </div>
          </div>
          <div className="row" style={{ gap: 14, marginTop: 8, marginBottom: 12 }}>
            <Switch
              checked={tuningDraft.enable_two_stage_settlement}
              onChange={(enable_two_stage_settlement) =>
                setTuningDraft({ ...tuningDraft, enable_two_stage_settlement })
              }
              label={
                zh
                  ? "启用 Worker 预算耗尽后的两段式只写收敛结算 (enable_two_stage_settlement)"
                  : "Enable Worker Two-Stage Settlement Convergence"
              }
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {zh ? "保存调优参数 (单次运行启动时冻结)" : "Save Tuning Parameters"}
          </button>
        </form>
      )}

      {tab === "playbooks" && data && (
        <div>
          <div className="table-wrap" style={{ marginBottom: 12 }}>
            <table className="compact-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>{zh ? "标题 / 触发词" : "Title / Triggers"}</th>
                  <th>{zh ? "优先级 / 体积" : "Priority / Size"}</th>
                  <th>{zh ? "启用" : "Enabled"}</th>
                  <th>{zh ? "操作" : "Action"}</th>
                </tr>
              </thead>
              <tbody>
                {data.playbooks.map((pb) => {
                  const bytes = new TextEncoder().encode(pb.content).length;
                  return (
                    <tr key={pb.id}>
                      <td className="mono td-nowrap">
                        <strong>{pb.id}</strong>
                      </td>
                      <td>
                        <div className="cell-stack">
                          <span>{pb.title}</span>
                          <span className="mono cell-sub">{pb.triggers.join(", ")}</span>
                        </div>
                      </td>
                      <td className="mono td-nowrap">
                        P{pb.priority} · {bytes}/1400B
                      </td>
                      <td className="td-nowrap">
                        <Switch
                          disabled={busy}
                          checked={pb.enabled}
                          onChange={(next) => void handleTogglePlaybook(pb, next)}
                        />
                      </td>
                      <td className="td-nowrap">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setEditingPlaybook({ ...pb });
                            setPbTriggersText(pb.triggers.join(", "));
                          }}
                        >
                          {zh ? "编辑" : "Edit"}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {editingPlaybook && (
            <form onSubmit={handleSavePlaybook} style={{ marginTop: 12 }}>
              <div className="grid-auto">
                <div className="form-field">
                  <label>ID</label>
                  <input className="input mono" disabled value={editingPlaybook.id} />
                </div>
                <div className="form-field">
                  <label>{zh ? "标题" : "Title"}</label>
                  <input
                    className="input"
                    value={editingPlaybook.title}
                    onChange={(e) =>
                      setEditingPlaybook({ ...editingPlaybook, title: e.target.value })
                    }
                  />
                </div>
                <div className="form-field">
                  <label>{zh ? "优先级 (priority DESC, id ASC)" : "Priority"}</label>
                  <input
                    type="number"
                    className="input mono"
                    value={editingPlaybook.priority}
                    onChange={(e) =>
                      setEditingPlaybook({
                        ...editingPlaybook,
                        priority: Number(e.target.value) || 0,
                      })
                    }
                  />
                </div>
                <div className="form-field">
                  <label>{zh ? "小写子串触发词 (逗号分隔)" : "Triggers (comma-separated)"}</label>
                  <input
                    className="input mono"
                    value={pbTriggersText}
                    onChange={(e) => setPbTriggersText(e.target.value)}
                  />
                </div>
              </div>
              <div className="form-field">
                <label>
                  {zh ? "战法正文" : "Playbook Content"} ({pbByteLen} / 1400 B)
                </label>
                <textarea
                  className="input mono"
                  rows={6}
                  value={editingPlaybook.content}
                  onChange={(e) =>
                    setEditingPlaybook({ ...editingPlaybook, content: e.target.value })
                  }
                />
              </div>
              <div className="row" style={{ gap: 8 }}>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={busy || pbByteLen === 0 || pbByteLen > 1400}
                >
                  {zh ? "保存战法卡" : "Save Playbook"}
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setEditingPlaybook(null)}
                >
                  {zh ? "取消" : "Cancel"}
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {tab === "operators" && data && (
        <div>
          {data.operators.length > 0 ? (
            <div className="table-wrap" style={{ marginBottom: 14 }}>
              <table className="compact-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>{zh ? "语言 / 只读等级" : "Lang / Enforced Class"}</th>
                    <th>{zh ? "操作员描述 (<=160B)" : "Operator Description"}</th>
                    <th>BLAKE3</th>
                    <th>{zh ? "启用" : "Enabled"}</th>
                    <th>{zh ? "源码" : "Script"}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.operators.map((op) => (
                    <tr key={op.id}>
                      <td className="mono td-nowrap">
                        <strong>{op.id}</strong>
                      </td>
                      <td className="mono td-nowrap">
                        <span className="badge">{op.language}</span>{" "}
                        <span className="badge b-green">{op.enforced_action_class}</span>
                      </td>
                      <td>{op.description}</td>
                      <td className="mono td-nowrap" title={op.blake3_hash}>
                        {op.blake3_hash.slice(0, 12)}
                      </td>
                      <td className="td-nowrap">
                        <Switch
                          disabled={busy}
                          checked={op.enabled}
                          onChange={(next) => void handleToggleOperator(op.id, next)}
                        />
                      </td>
                      <td className="td-nowrap">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            setInspectOpId(inspectOpId === op.id ? null : op.id)
                          }
                        >
                          {inspectOpId === op.id
                            ? zh
                              ? "收起"
                              : "Hide"
                            : zh
                              ? "纯文本审阅"
                              : "View Text"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="text-secondary" style={{ fontSize: 12, marginBottom: 12 }}>
              {zh
                ? "当前无已启用全局算子（Worker 提示词不输出 [GLOBAL REUSABLE OPERATORS]，run_global_operator 工具保持隐藏）。"
                : "Zero global operators registered; [GLOBAL REUSABLE OPERATORS] and run_global_operator remain hidden."}
            </div>
          )}

          {inspectOpId && data.operator_scripts[inspectOpId] !== undefined && (
            <div style={{ marginBottom: 14 }}>
              <div className="mono text-secondary" style={{ fontSize: 11, marginBottom: 4 }}>
                operators/scripts/{inspectOpId} (plain-text escaped):
              </div>
              <pre
                className="mono"
                style={{
                  maxHeight: 240,
                  overflow: "auto",
                  padding: 10,
                  borderRadius: 6,
                  background: "rgba(0,0,0,0.35)",
                  border: "1px solid var(--border-subtle, #262932)",
                  fontSize: 12,
                  whiteSpace: "pre-wrap",
                }}
              >
                {data.operator_scripts[inspectOpId]}
              </pre>
            </div>
          )}

          {data.nominations.length > 0 && (
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 8 }}>
                {zh
                  ? `待审算子提名队列 (${data.nominations.length})`
                  : `Pending Agent Nominations (${data.nominations.length})`}
              </div>
              {data.nominations.map((nom) => (
                <div
                  key={nom.id}
                  style={{
                    padding: 10,
                    marginBottom: 10,
                    borderRadius: 6,
                    border: "1px solid var(--border-subtle, #262932)",
                  }}
                >
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                    <span className="mono" style={{ fontSize: 12 }}>
                      <strong>{nom.proposed_operator_id}</strong> · {nom.language} ·{" "}
                      {nom.proposed_action_class} · case={nom.case_id} ({nom.actor_id})
                    </span>
                    <span className="badge mono">{nom.blake3_hash.slice(0, 12)}</span>
                  </div>
                  <div className="text-secondary" style={{ fontSize: 12, marginBottom: 6 }}>
                    {nom.rationale}
                  </div>
                  <pre
                    className="mono"
                    style={{
                      maxHeight: 200,
                      overflow: "auto",
                      padding: 8,
                      borderRadius: 6,
                      background: "rgba(0,0,0,0.35)",
                      fontSize: 11,
                      whiteSpace: "pre-wrap",
                      marginBottom: 8,
                    }}
                  >
                    {data.nomination_diffs[nom.id] || nom.script}
                  </pre>
                  <div className="row" style={{ gap: 8 }}>
                    <input
                      className="input"
                      style={{ flex: 1 }}
                      maxLength={160}
                      placeholder={
                        zh
                          ? "操作员手写算子描述 (必填，<= 160B)"
                          : "Operator-written description (required, <= 160B)"
                      }
                      value={nomDescById[nom.id] || ""}
                      onChange={(e) =>
                        setNomDescById({ ...nomDescById, [nom.id]: e.target.value })
                      }
                    />
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busy}
                      onClick={() => void handlePromoteNomination(nom.id)}
                    >
                      {zh ? "审阅通过并入库 (默认禁用)" : "Promote (Disabled)"}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <form onSubmit={handleCreateOperator}>
            <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 8 }}>
              {zh ? "新建 / 更新受审只读全局算子" : "Register / Update Read-Only Global Operator"}
            </div>
            <div className="grid-auto">
              <div className="form-field">
                <label>{zh ? "算子 ID (slug)" : "Operator ID"}</label>
                <input
                  className="input mono"
                  placeholder="oidc-discovery-probe"
                  value={newOpId}
                  onChange={(e) => setNewOpId(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label>{zh ? "语言" : "Language"}</label>
                <select
                  className="select"
                  value={newOpLang}
                  onChange={(e) => setNewOpLang(e.target.value as GlobalOperatorLanguage)}
                >
                  <option value="python">Python 3 (`python3 -`)</option>
                  <option value="bash">Bash (`bash -s --`)</option>
                </select>
              </div>
              <div className="form-field">
                <label>{zh ? "强制只读风险等级" : "Enforced Read-Only Class"}</label>
                <select
                  className="select"
                  value={newOpClass}
                  onChange={(e) =>
                    setNewOpClass(e.target.value as "local_analysis" | "network_read")
                  }
                >
                  <option value="network_read">network_read</option>
                  <option value="local_analysis">local_analysis</option>
                </select>
              </div>
              <div className="form-field">
                <label>
                  {zh ? "操作员手写描述" : "Operator Description"} ({newOpDescBytes}/160 B)
                </label>
                <input
                  className="input"
                  maxLength={160}
                  placeholder={
                    zh
                      ? "只读探测 /.well-known 与 OpenAPI 元数据"
                      : "Read-only /.well-known & OpenAPI metadata probe"
                  }
                  value={newOpDesc}
                  onChange={(e) => setNewOpDesc(e.target.value)}
                />
              </div>
            </div>
            <div className="form-field">
              <label>
                {zh
                  ? "单文件自包含脚本 (禁 __file__ / 相对 import / 写 HTTP 方法)"
                  : "Self-Contained Script (no __file__, relative imports, or POST/PUT/DELETE/PATCH)"}
              </label>
              <textarea
                className="input mono"
                rows={6}
                value={newOpScript}
                onChange={(e) => setNewOpScript(e.target.value)}
                placeholder={"import sys, urllib.request\nurl = sys.argv[1].rstrip('/') + '/.well-known/openid-configuration'\nprint(urllib.request.urlopen(url, timeout=5).read().decode('utf-8', 'ignore')[:400])"}
              />
            </div>
            {newOpScript.trim() && (
              <div style={{ marginBottom: 10 }}>
                <div className="mono text-secondary" style={{ fontSize: 11, marginBottom: 4 }}>
                  {zh ? "纯文本 Diff 预览：" : "Plain-text diff preview:"}
                </div>
                <pre
                  className="mono"
                  style={{
                    maxHeight: 160,
                    overflow: "auto",
                    padding: 8,
                    borderRadius: 6,
                    background: "rgba(0,0,0,0.35)",
                    fontSize: 11,
                    whiteSpace: "pre-wrap",
                  }}
                >
                  {buildClientPlainDiff(existingForNew, newOpScript)}
                </pre>
              </div>
            )}
            <button
              type="submit"
              className="btn btn-primary"
              disabled={
                busy ||
                !newOpId.trim() ||
                !newOpDesc.trim() ||
                newOpDescBytes > 160 ||
                !newOpScript.trim()
              }
            >
              {zh ? "入库全局算子 (默认 enabled=false)" : "Register Global Operator (Disabled)"}
            </button>
          </form>
        </div>
      )}

      {tab === "audit" && data && (
        <div className="table-wrap">
          <table className="compact-table">
            <thead>
              <tr>
                <th>#</th>
                <th>{zh ? "动作" : "Action"}</th>
                <th>{zh ? "摘要" : "Summary"}</th>
                <th>BLAKE3 Chain</th>
              </tr>
            </thead>
            <tbody>
              {[...data.audit].reverse().map((entry) => (
                <tr key={entry.seq}>
                  <td className="mono td-nowrap">{entry.seq}</td>
                  <td className="mono td-nowrap">
                    <span className="badge">{entry.action}</span>
                  </td>
                  <td>{entry.summary}</td>
                  <td className="mono td-nowrap" title={`${entry.prev_hash} -> ${entry.hash}`}>
                    {entry.prev_hash.slice(0, 8)} → {entry.hash.slice(0, 8)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
