import { useEffect, useState } from "react";
import { api } from "../api";
import { t, type Lang } from "../i18n";
import type {
  EndpointCoverageNode,
  EndpointCoverageView,
  EndpointMethodCoverage,
  EndpointSignal,
} from "../types";
import { IconAlertTriangle, IconCheck, IconSearch } from "./Icons";

const SIGNAL_BADGE: Record<EndpointSignal, string> = {
  allowed: "b-green",
  auth_wall: "b-amber",
  not_found: "b-muted",
  client_error: "b-muted",
  server_error: "b-red",
  soft_404: "b-amber",
  waf_block: "b-red",
  denied: "b-red",
  transport_error: "b-red",
  discovered: "b-muted",
};

function statusLabel(status: number | null, signal: EndpointSignal): string {
  if (signal === "soft_404") {
    return status !== null ? `${status} soft-404` : "soft-404";
  }
  if (signal === "waf_block") {
    return status !== null ? `${status} waf` : "waf";
  }
  if (signal === "denied" || signal === "transport_error") {
    return status !== null ? `${status} ${signal.replace(/_/g, " ")}` : signal.replace(/_/g, " ");
  }
  if (status !== null) return String(status);
  return signal === "discovered" ? "—" : signal.replace(/_/g, " ");
}

function dominantMethodSignal(coverage: EndpointMethodCoverage): EndpointSignal {
  const seen = new Set<EndpointSignal>();
  for (const vec of Object.values(coverage.vectors)) {
    for (const out of Object.values(vec.roles)) {
      if (out.request_count > 0) {
        seen.add(out.signal);
      }
    }
  }
  if (seen.has("allowed")) return "allowed";
  if (seen.has("waf_block")) return "waf_block";
  if (seen.has("soft_404")) return "soft_404";
  if (seen.has("auth_wall")) return "auth_wall";
  if (seen.has("server_error")) return "server_error";
  if (seen.has("denied")) return "denied";
  if (seen.has("transport_error")) return "transport_error";
  if (seen.has("client_error")) return "client_error";
  if (seen.has("not_found")) return "not_found";
  if (coverage.last_status !== null) {
    if (coverage.last_status >= 200 && coverage.last_status < 400) return "allowed";
    if (coverage.last_status === 401 || coverage.last_status === 403) return "auth_wall";
    if (coverage.last_status === 404 || coverage.last_status === 410) return "not_found";
    if (coverage.last_status >= 500) return "server_error";
    return "client_error";
  }
  return "discovered";
}

function hostOf(origin: string): string {
  return origin.replace(/^https?:\/\//, "");
}

/** True when the endpoint was probed and every request was a script self-report. */
function selfReportedOnly(node: EndpointCoverageNode): boolean {
  let sawAny = false;
  for (const [method, coverage] of Object.entries(node.methods)) {
    if (method === "*") continue;
    for (const vector of Object.values(coverage.vectors)) {
      for (const outcome of Object.values(vector.roles)) {
        if (outcome.request_count === 0) continue;
        sawAny = true;
        if (outcome.on_wire) return false;
      }
    }
  }
  return sawAny;
}

/**
 * Endpoint coverage ledger: what has been requested, under which identity, and what
 * is known but never requested. The ledger lives outside the Case payload, so it is
 * read from its own paged route whenever the tab is open.
 */
export function EndpointLedger({
  caseId,
  revision,
  lang,
  onOpenArtifact,
}: {
  caseId: string;
  revision: number;
  lang: Lang;
  onOpenArtifact: (hash: string) => void;
}) {
  const [view, setView] = useState<EndpointCoverageView | null>(null);
  const [failed, setFailed] = useState(false);
  const [origin, setOrigin] = useState("");
  const [debouncedOrigin, setDebouncedOrigin] = useState("");
  const [unprobed, setUnprobed] = useState(false);
  const [singleRole, setSingleRole] = useState(false);
  const [selfReported, setSelfReported] = useState(false);
  const [limit, setLimit] = useState(100);
  const filtered = Boolean(origin.trim()) || unprobed || singleRole || selfReported;

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedOrigin(origin.trim()), 180);
    return () => window.clearTimeout(timer);
  }, [origin]);

  useEffect(() => {
    setLimit(100);
  }, [caseId, debouncedOrigin, unprobed, singleRole, selfReported]);

  useEffect(() => {
    const params = new URLSearchParams();
    if (debouncedOrigin) params.set("origin", debouncedOrigin);
    if (unprobed) params.set("unprobed", "1");
    if (singleRole) params.set("single_role", "1");
    if (selfReported) params.set("self_reported", "1");
    params.set("limit", String(limit));
    const query = params.toString();
    let cancelled = false;
    const timer = window.setTimeout(() => {
      api
        .getEndpoints(caseId, query)
        .then((next) => {
          if (cancelled) return;
          setView(next);
          setFailed(false);
        })
        .catch(() => {
          if (!cancelled) setFailed(true);
        });
    }, 80);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [caseId, revision, debouncedOrigin, unprobed, singleRole, selfReported, limit]);

  const totalCount = view?.total ?? 0;
  const unprobedCount = view?.unprobed ?? 0;
  const selfOnlyCount = view?.self_reported_only ?? 0;
  const onWireCount = Math.max(0, totalCount - unprobedCount - selfOnlyCount);
  const onWirePct = totalCount > 0 ? Math.round((onWireCount / totalCount) * 100) : 0;
  const selfPct = totalCount > 0 ? Math.round((selfOnlyCount / totalCount) * 100) : 0;

  const matchedCount = view ? (view.matched_total ?? view.total) : 0;
  const droppedNodes = view?.dropped_nodes ?? 0;

  const totals =
    lang === "zh"
      ? `共 ${totalCount} · 实测 ${onWireCount} (${onWirePct}%) · 未请求 ${unprobedCount} · 单身份 ${
          view?.single_role ?? 0
        } · 仅自述 ${selfOnlyCount} · 被拒尝试 ${view?.denied_attempts ?? 0}`
      : `${totalCount} tracked · ${onWireCount} on-wire (${onWirePct}%) · ${unprobedCount} never requested · ${
          view?.single_role ?? 0
        } single-identity · ${selfOnlyCount} self-reported · ${
          view?.denied_attempts ?? 0
        } refused`;

  return (
    <div>
      <p className="panel-subnote">{t(lang, "endpointsHelp")}</p>

      <div className="endpoint-summary-bar">
        <div className="row-between">
          <span className="mono text-secondary" style={{ fontSize: 11.5 }}>
            {totals}
          </span>
          <span className="mono muted" style={{ fontSize: 11 }}>
            {onWirePct}% {lang === "zh" ? "线缆覆盖" : "on-wire"}
          </span>
        </div>
        <div className="endpoint-progress-track">
          <div className="endpoint-progress-probed" style={{ width: `${onWirePct}%` }} />
          <div className="endpoint-progress-self" style={{ width: `${selfPct}%` }} />
        </div>
      </div>

      <div className="panel-toolbar">
        <div className="search-input-wrap" style={{ flex: "1 1 220px", minWidth: 160 }}>
          <IconSearch size={13} />
          <input
            className="input input-compact mono"
            placeholder={t(lang, "endpointsOriginPlaceholder")}
            value={origin}
            onChange={(e) => setOrigin(e.target.value)}
          />
        </div>
        <button
          type="button"
          className={`filter-chip mono ${unprobed ? "active" : ""}`}
          onClick={() => setUnprobed((v) => !v)}
        >
          {unprobed && <IconCheck size={12} />}
          {t(lang, "endpointsFilterUnprobed")} ({unprobedCount})
        </button>
        <button
          type="button"
          className={`filter-chip mono ${singleRole ? "active" : ""}`}
          onClick={() => setSingleRole((v) => !v)}
        >
          {singleRole && <IconCheck size={12} />}
          {t(lang, "endpointsFilterSingle")} ({view?.single_role ?? 0})
        </button>
        <button
          type="button"
          className={`filter-chip mono ${selfReported ? "active" : ""}`}
          onClick={() => setSelfReported((v) => !v)}
        >
          {selfReported && <IconCheck size={12} />}
          {t(lang, "endpointsFilterSelf")} ({selfOnlyCount})
        </button>
      </div>

      {droppedNodes > 0 && (
        <div className="alert-strip alert-amber alert-strip-inline">
          <span className="row mono" style={{ gap: 6, fontSize: 11.5 }}>
            <IconAlertTriangle size={13} style={{ color: "var(--sem-amber)" }} />
            <span>
              {lang === "zh"
                ? `端点账本已达容量上限，已丢弃 ${droppedNodes} 条随机/未请求噪声节点以保护内存。`
                : `Endpoint ledger cap reached; ${droppedNodes} overflow node(s) were dropped to bound memory.`}
            </span>
          </span>
        </div>
      )}
      {failed && (
        <p className="mono" style={{ fontSize: 12, color: "var(--sem-crimson)" }}>
          {t(lang, "endpointsLoadError")}
        </p>
      )}
      {view && view.endpoints.length === 0 && !failed && (
        <div className="empty">
          {t(lang, filtered ? "endpointsNoMatch" : "endpointsEmpty")}
        </div>
      )}
      {view && view.endpoints.length > 0 && (
        <div className="table-wrap">
          <table className="compact-table">
            <thead>
              <tr>
                <th>{t(lang, "endpointsEndpoint")}</th>
                <th>{t(lang, "endpointsOrigin")}</th>
                <th>{t(lang, "endpointsMethods")}</th>
                <th>{t(lang, "endpointsRoles")}</th>
              </tr>
            </thead>
            <tbody>
              {view.endpoints.map((node) => (
                <EndpointRow
                  key={node.key}
                  node={node}
                  lang={lang}
                  onOpenArtifact={onOpenArtifact}
                />
              ))}
            </tbody>
          </table>
          {view.endpoints.length < matchedCount && limit < 500 && (
            <div className="row" style={{ marginTop: 8, gap: 8 }}>
              <span className="mono text-secondary" style={{ fontSize: 12 }}>
                {lang === "zh"
                  ? `当前显示前 ${view.endpoints.length} / ${matchedCount} 条匹配项`
                  : `Showing first ${view.endpoints.length} of ${matchedCount} matching rows`}
              </span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setLimit((prev) => Math.min(500, prev + 200))}
              >
                {lang === "zh" ? "加载更多 (+200)" : "Load more (+200)"}
              </button>
            </div>
          )}
          {matchedCount > 500 && view.endpoints.length >= 500 && (
            <div className="mono" style={{ marginTop: 8, fontSize: 12, color: "var(--sem-amber)" }}>
              {lang === "zh"
                ? `已显示单页上限 500 条（共 ${matchedCount} 条匹配）；请使用上方源站或筛选条件缩小范围。`
                : `Showing page cap of 500 rows (${matchedCount} matched); narrow with the origin/filter controls above.`}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function EndpointRow({
  node,
  lang,
  onOpenArtifact,
}: {
  node: EndpointCoverageNode;
  lang: Lang;
  onOpenArtifact: (hash: string) => void;
}) {
  const probed = Object.keys(node.methods).some((method) => method !== "*");
  const fromRouteList = node.provenance.includes("discovered");
  return (
    <tr>
      <td className="mono" style={{ wordBreak: "break-all" }}>
        <span>{node.path_template}</span>{" "}
        {!probed && <span className="badge">{t(lang, "endpointsNeverRequested")}</span>}{" "}
        {probed && selfReportedOnly(node) && (
          <span className="badge b-amber">{t(lang, "endpointsScriptOnly")}</span>
        )}{" "}
        {probed && fromRouteList && (
          <span className="badge">{t(lang, "endpointsDiscovered")}</span>
        )}{" "}
        {node.denied_attempts > 0 && (
          <span className="badge b-red">x{node.denied_attempts}</span>
        )}
      </td>
      <td className="mono text-secondary">
        {(node.origins && node.origins.length > 0 ? node.origins : [node.origin])
          .map(hostOf)
          .join(" · ")}
      </td>
      <td className="mono" style={{ whiteSpace: "nowrap" }}>
        {Object.entries(node.methods)
          .filter(([method]) => method !== "*")
          .map(([method, coverage]) => {
            const sig = dominantMethodSignal(coverage);
            return (
              <span
                key={method}
                className={`badge ${SIGNAL_BADGE[sig] || "b-muted"}`}
                style={{ marginRight: 4 }}
                title={`${coverage.request_count} request(s) · signal=${sig} · statuses ${
                  coverage.statuses.join(", ") || "—"
                }`}
              >
                {method} {statusLabel(coverage.last_status, sig)}
              </span>
            );
          })}
      </td>
      <td className="mono" style={{ wordBreak: "break-all" }}>
        {Object.entries(node.methods)
          .filter(([method]) => method !== "*")
          .flatMap(([method, coverage]) =>
            Object.entries(coverage.vectors).flatMap(([vector, vc]) =>
              Object.entries(vc.roles).map(([role, outcome]) => {
                const sigSuffix =
                  outcome.signal === "soft_404"
                    ? " [soft-404]"
                    : outcome.signal === "waf_block"
                      ? " [waf]"
                      : "";
                const label = `${method}${vector ? ` ${vector}` : ""} · ${role}=${
                  outcome.status !== null
                    ? `${outcome.status}${outcome.on_wire ? "" : "?"}${sigSuffix}`
                    : outcome.signal.replace(/_/g, " ")
                }`;
                const badgeCls = SIGNAL_BADGE[outcome.signal] || "b-muted";
                return outcome.artifact_hash ? (
                  <button
                    key={`${method}|${vector}|${role}`}
                    type="button"
                    className={`badge ${badgeCls} mono`}
                    style={{ cursor: "pointer", margin: 2 }}
                    title={t(lang, "endpointsOpenArtifact")}
                    onClick={() => onOpenArtifact(outcome.artifact_hash as string)}
                  >
                    {label}
                  </button>
                ) : (
                  <span
                    key={`${method}|${vector}|${role}`}
                    className={`badge ${badgeCls} mono`}
                    style={{ margin: 2 }}
                  >
                    {label}
                  </span>
                );
              })
            )
          )}
      </td>
    </tr>
  );
}
