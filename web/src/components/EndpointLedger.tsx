import { useEffect, useState } from "react";
import { api } from "../api";
import { t, type Lang } from "../i18n";
import type { EndpointCoverageNode, EndpointCoverageView, EndpointSignal } from "../types";

const SIGNAL_BADGE: Record<EndpointSignal, string> = {
  allowed: "b-green",
  auth_wall: "b-amber",
  not_found: "b-muted",
  client_error: "b-amber",
  server_error: "b-red",
  soft_404: "b-amber",
  waf_block: "b-red",
  denied: "b-red",
  transport_error: "b-red",
  discovered: "b-cyan",
};

function statusLabel(status: number | null, signal: EndpointSignal): string {
  if (status !== null) return String(status);
  return signal === "discovered" ? "—" : signal.replace(/_/g, " ");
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

  const totals =
    lang === "zh"
      ? `共 ${view?.total ?? 0} · 未请求 ${view?.unprobed ?? 0} · 单身份 ${view?.single_role ?? 0} · 仅自述 ${
          view?.self_reported_only ?? 0
        } · 被拒尝试 ${view?.denied_attempts ?? 0}`
      : `${view?.total ?? 0} tracked · ${view?.unprobed ?? 0} never requested · ${
          view?.single_role ?? 0
        } single-identity · ${view?.self_reported_only ?? 0} self-reported only · ${
          view?.denied_attempts ?? 0
        } refused`;

  return (
    <div>
      <p style={{ margin: "0 0 8px", fontSize: 12, color: "var(--text-dim)" }}>
        {t(lang, "endpointsHelp")}
      </p>
      <div className="target-add-row" style={{ marginBottom: 8, alignItems: "center" }}>
        <span className="badge b-muted mono">{totals}</span>
        <input
          className="input mono"
          style={{ flex: "1 1 220px", minWidth: 160 }}
          placeholder={t(lang, "endpointsOriginPlaceholder")}
          value={origin}
          onChange={(e) => setOrigin(e.target.value)}
        />
        <label className="mono" style={{ fontSize: 12 }}>
          <input type="checkbox" checked={unprobed} onChange={(e) => setUnprobed(e.target.checked)} />{" "}
          {t(lang, "endpointsFilterUnprobed")}
        </label>
        <label className="mono" style={{ fontSize: 12 }}>
          <input
            type="checkbox"
            checked={singleRole}
            onChange={(e) => setSingleRole(e.target.checked)}
          />{" "}
          {t(lang, "endpointsFilterSingle")}
        </label>
        <label className="mono" style={{ fontSize: 12 }}>
          <input
            type="checkbox"
            checked={selfReported}
            onChange={(e) => setSelfReported(e.target.checked)}
          />{" "}
          {t(lang, "endpointsFilterSelf")}
        </label>
      </div>
      {failed && (
        <p className="mono" style={{ fontSize: 12, color: "var(--red)" }}>
          {t(lang, "endpointsLoadError")}
        </p>
      )}
      {view && view.endpoints.length === 0 && !failed && (
        <p className="mono" style={{ fontSize: 12, color: "var(--text-dim)" }}>
          {t(lang, filtered ? "endpointsNoMatch" : "endpointsEmpty")}
        </p>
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
          {view.endpoints.length >= limit && limit < 500 && view.total > view.endpoints.length && (
            <div style={{ marginTop: 8, display: "flex", alignItems: "center", gap: 8 }}>
              <span className="mono" style={{ fontSize: 12, color: "var(--text-dim)" }}>
                {lang === "zh"
                  ? `当前显示前 ${view.endpoints.length} 条`
                  : `Showing first ${view.endpoints.length} rows`}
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
        {node.path_template}{" "}
        {!probed && <span className="badge b-cyan">{t(lang, "endpointsNeverRequested")}</span>}{" "}
        {probed && selfReportedOnly(node) && (
          <span className="badge b-amber">{t(lang, "endpointsScriptOnly")}</span>
        )}{" "}
        {probed && fromRouteList && (
          <span className="badge b-muted">{t(lang, "endpointsDiscovered")}</span>
        )}{" "}
        {node.denied_attempts > 0 && (
          <span className="badge b-red">×{node.denied_attempts}</span>
        )}
      </td>
      <td className="mono">{hostOf(node.origin)}</td>
      <td className="mono" style={{ whiteSpace: "nowrap" }}>
        {Object.entries(node.methods)
          .filter(([method]) => method !== "*")
          .map(([method, coverage]) => (
            <span
              key={method}
              className={`badge ${coverage.last_status !== null ? statusBadge(coverage.last_status) : "b-muted"}`}
              title={`${coverage.request_count} request(s) · statuses ${coverage.statuses.join(", ") || "—"}`}
            >
              {method} {statusLabel(coverage.last_status, "discovered")}
            </span>
          ))}
      </td>
      <td className="mono" style={{ wordBreak: "break-all" }}>
        {Object.entries(node.methods)
          .filter(([method]) => method !== "*")
          .flatMap(([method, coverage]) =>
            Object.entries(coverage.vectors).flatMap(([vector, vc]) =>
              Object.entries(vc.roles).map(([role, outcome]) => {
                const label = `${method}${vector ? ` ${vector}` : ""} · ${
                  role
                }=${
                  outcome.status !== null
                    ? `${outcome.status}${outcome.on_wire ? "" : "?"}`
                    : outcome.signal.replace(/_/g, " ")
                }`;
                return outcome.artifact_hash ? (
                  <button
                    key={`${method}|${vector}|${role}`}
                    className="badge b-muted mono"
                    style={{ cursor: "pointer", margin: 2 }}
                    title={t(lang, "endpointsOpenArtifact")}
                    onClick={() => onOpenArtifact(outcome.artifact_hash as string)}
                  >
                    {label}
                  </button>
                ) : (
                  <span key={`${method}|${vector}|${role}`} className="badge b-muted mono" style={{ margin: 2 }}>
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

function statusBadge(status: number): string {
  if (status >= 200 && status < 400) return SIGNAL_BADGE.allowed;
  if (status === 401 || status === 403) return SIGNAL_BADGE.auth_wall;
  if (status === 404 || status === 410) return SIGNAL_BADGE.not_found;
  if (status >= 500) return SIGNAL_BADGE.server_error;
  return SIGNAL_BADGE.client_error;
}
