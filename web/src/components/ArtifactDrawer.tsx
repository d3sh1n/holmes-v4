import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { t, type Lang } from "../i18n";
import {
  IconAlertTriangle,
  IconCheck,
  IconChevronRight,
  IconCopy,
  IconCornerDownRight,
  IconMaximize,
  IconMinimize,
  IconSend,
  IconX,
  Switch,
} from "./Icons";

interface HttpCaptureShape {
  request: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: string | null;
    body_preview?: string | null;
    drawer_body_truncated?: boolean;
  };
  response: {
    status: number;
    final_url?: string | null;
    redirect_location?: string | null;
    headers?: Record<string, string>;
    set_cookies?: string[];
    is_binary?: boolean;
    body_len?: number;
    body?: string;
    body_preview?: string;
  };
}

interface ShellCaptureShape {
  command: string;
  args?: string[];
  cwd?: string | null;
  exit_code?: number | null;
  timed_out?: boolean;
  duration_ms?: number;
  stdout?: string;
  stderr?: string;
}

function tryParseJson(raw: string): unknown | null {
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function isHttpCapture(obj: unknown): obj is HttpCaptureShape {
  if (!obj || typeof obj !== "object") return false;
  const o = obj as Record<string, unknown>;
  const req = o.request as Record<string, unknown> | undefined;
  const resp = o.response as Record<string, unknown> | undefined;
  return Boolean(
    req &&
      resp &&
      typeof req.method === "string" &&
      typeof req.url === "string" &&
      typeof resp.status === "number"
  );
}

function isShellCapture(obj: unknown): obj is ShellCaptureShape {
  if (!obj || typeof obj !== "object") return false;
  const o = obj as Record<string, unknown>;
  return typeof o.command === "string" && ("stdout" in o || "stderr" in o);
}

function formatBodySmart(body: string): string {
  const trimmed = body.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch {
      return body;
    }
  }
  return body;
}

function shellSingleQuoteEscape(raw: string): string {
  return String(raw).replace(/'/g, "'\\''");
}

function buildCurlCommand(cap: HttpCaptureShape): string {
  const safeMethod = shellSingleQuoteEscape(cap.request.method || "GET");
  const parts = [`curl -i -k -X '${safeMethod}'`];
  const headers = cap.request.headers || {};
  for (const [k, v] of Object.entries(headers)) {
    const escapedKey = shellSingleQuoteEscape(k);
    const escapedVal = shellSingleQuoteEscape(v);
    parts.push(`-H '${escapedKey}: ${escapedVal}'`);
  }
  const body = cap.request.body ?? cap.request.body_preview;
  if (body) {
    const escaped = shellSingleQuoteEscape(body);
    parts.push(`--data-raw '${escaped}'`);
  }
  parts.push(`'${shellSingleQuoteEscape(cap.request.url)}'`);
  return parts.join(" \\\n  ");
}

function serializeHeadersLines(headers?: Record<string, string>): string {
  if (!headers) return "";
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

function parseHeadersLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf(":");
    if (idx > 0) {
      out[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim();
    }
  }
  return out;
}

function statusBadgeClass(code: number): string {
  if (code >= 200 && code < 300) return "b-green";
  if (code >= 300 && code < 400) return "b-muted";
  if (code >= 400 && code < 500) return "b-amber";
  return "b-red";
}

export function ArtifactDrawer({
  caseId,
  artifact,
  lang,
  onClose,
  onOpenArtifact,
  onCaseMutated,
}: {
  caseId?: string;
  artifact: {
    hash: string;
    byte_len?: number;
    content: string;
    truncated?: boolean;
    envelope?: unknown;
  } | null;
  lang: Lang;
  onClose: () => void;
  onOpenArtifact?: (hash: string) => void;
  onCaseMutated?: () => void;
}) {
  const [wide, setWide] = useState(false);
  const [subTab, setSubTab] = useState<"primary" | "secondary" | "repeater" | "raw">("primary");
  const [copiedFlag, setCopiedFlag] = useState<string | null>(null);

  // HTTP Repeater state
  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState("");
  const [repHeaders, setRepHeaders] = useState("");
  const [repBody, setRepBody] = useState("");
  const [repFollow, setRepFollow] = useState(false);
  const [repBusy, setRepBusy] = useState(false);
  const [repError, setRepError] = useState<string | null>(null);
  const [repResult, setRepResult] = useState<{
    status: number;
    duration_ms: number;
    body_preview: string;
    artifact_hash: string;
    set_cookies: string[];
  } | null>(null);

  const backdropMouseDownRef = useRef(false);

  const parsed = useMemo(
    () => (artifact ? (artifact.envelope ?? tryParseJson(artifact.content)) : null),
    [artifact]
  );
  const httpCap = isHttpCapture(parsed) ? parsed : null;
  const shellCap = !httpCap && isShellCapture(parsed) ? parsed : null;

  useEffect(() => {
    setSubTab("primary");
    setRepResult(null);
    setRepError(null);
    if (httpCap) {
      setRepMethod(httpCap.request.method || "GET");
      setRepUrl(httpCap.request.url || "");
      setRepHeaders(serializeHeadersLines(httpCap.request.headers));
      setRepBody(httpCap.request.body ?? httpCap.request.body_preview ?? "");
    }
  }, [artifact?.hash]);

  useEffect(() => {
    if (!artifact) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [artifact, onClose]);

  if (!artifact) return null;

  function doCopy(label: string, text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedFlag(label);
    setTimeout(() => setCopiedFlag(null), 1500);
  }

  async function handleSendReplay() {
    if (!caseId || !repUrl.trim()) return;
    setRepBusy(true);
    setRepError(null);
    try {
      const res = await api.replayHttp(caseId, {
        method: repMethod,
        url: repUrl.trim(),
        headers: parseHeadersLines(repHeaders),
        body: repBody ? repBody : null,
        follow_redirects: repFollow,
      });
      setRepResult({
        status: res.status,
        duration_ms: res.duration_ms,
        body_preview: res.body_preview,
        artifact_hash: res.artifact_hash,
        set_cookies: res.set_cookies || [],
      });
      onCaseMutated?.();
    } catch (e) {
      setRepError((e as Error).message);
    } finally {
      setRepBusy(false);
    }
  }

  const responseHeaderEntries = Object.entries(httpCap?.response.headers || {}).filter(
    ([k]) =>
      !(
        k.toLowerCase() === "set-cookie" &&
        httpCap?.response.set_cookies &&
        httpCap.response.set_cookies.length > 0
      )
  );

  const standardMethods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
  const methodOptions = standardMethods.includes(repMethod.toUpperCase())
    ? standardMethods
    : [repMethod, ...standardMethods];

  return (
    <div
      className="drawer-backdrop"
      onMouseDown={(e) => {
        backdropMouseDownRef.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget && backdropMouseDownRef.current) {
          onClose();
        }
        backdropMouseDownRef.current = false;
      }}
    >
      <div
        className={`drawer-panel ${wide ? "drawer-wide" : ""}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-header">
          <div className="row" style={{ gap: 6, minWidth: 0 }}>
            <span className="badge mono">BLAKE3</span>
            <strong className="mono" style={{ fontSize: 12.5 }}>
              {artifact.hash.slice(0, 20)}…
            </strong>
            {httpCap && <span className="badge mono">HTTP</span>}
            {shellCap && <span className="badge b-green mono">SHELL</span>}
            {artifact.truncated && <span className="badge b-amber mono">TRUNCATED</span>}
          </div>
          <div className="row" style={{ gap: 6 }}>
            {httpCap && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={Boolean(httpCap.request?.drawer_body_truncated)}
                title={
                  httpCap.request?.drawer_body_truncated
                    ? "Request body exceeds 256 KB preview cap; cURL export disabled to avoid truncated payload"
                    : undefined
                }
                onClick={() => doCopy("curl", buildCurlCommand(httpCap))}
              >
                {copiedFlag === "curl" ? <IconCheck size={13} /> : <IconCopy size={13} />}
                {copiedFlag === "curl" ? t(lang, "copied") : t(lang, "copyCurl")}
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => doCopy("raw", artifact.content)}
            >
              {copiedFlag === "raw" ? <IconCheck size={13} /> : <IconCopy size={13} />}
              {copiedFlag === "raw" ? t(lang, "copied") : t(lang, "copy")}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-icon"
              title={wide ? t(lang, "drawerNarrow") : t(lang, "drawerWide")}
              aria-label={wide ? t(lang, "drawerNarrow") : t(lang, "drawerWide")}
              onClick={() => setWide((w) => !w)}
            >
              {wide ? <IconMinimize size={14} /> : <IconMaximize size={14} />}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-icon"
              title={t(lang, "close")}
              aria-label={t(lang, "close")}
              onClick={onClose}
            >
              <IconX size={14} />
            </button>
          </div>
        </div>

        <div className="drawer-body">
          {httpCap ? (
            <>
              <div className="http-banner">
                <span className="badge mono">{httpCap.request.method}</span>
                <span className={`badge ${statusBadgeClass(httpCap.response.status)}`}>
                  HTTP {httpCap.response.status}
                </span>
                {httpCap.response.body_len !== undefined && (
                  <span className="badge mono">
                    {httpCap.response.body_len.toLocaleString()} B
                  </span>
                )}
                {httpCap.response.is_binary && <span className="badge b-amber mono">BINARY</span>}
                <div className="mono http-url">{httpCap.request.url}</div>
                {httpCap.response.redirect_location && (
                  <div className="mono http-hop-line" style={{ color: "var(--sem-amber)" }}>
                    <IconCornerDownRight size={12} />
                    <span>Location: {httpCap.response.redirect_location}</span>
                  </div>
                )}
                {httpCap.response.final_url && (
                  <div className="mono http-hop-line">
                    <IconCornerDownRight size={12} />
                    <span>Final URL: {httpCap.response.final_url}</span>
                  </div>
                )}
              </div>

              <div style={{ marginBottom: 12 }}>
                <div className="seg-control" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={subTab === "primary"}
                    className={`seg-btn ${subTab === "primary" ? "active" : ""}`}
                    onClick={() => setSubTab("primary")}
                  >
                    {t(lang, "tabResponse")}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={subTab === "secondary"}
                    className={`seg-btn ${subTab === "secondary" ? "active" : ""}`}
                    onClick={() => setSubTab("secondary")}
                  >
                    {t(lang, "tabRequest")}
                  </button>
                  {caseId && (
                    <button
                      type="button"
                      role="tab"
                      aria-selected={subTab === "repeater"}
                      className={`seg-btn ${subTab === "repeater" ? "active" : ""}`}
                      onClick={() => setSubTab("repeater")}
                    >
                      {t(lang, "tabRepeater")}
                    </button>
                  )}
                  <button
                    type="button"
                    role="tab"
                    aria-selected={subTab === "raw"}
                    className={`seg-btn ${subTab === "raw" ? "active" : ""}`}
                    onClick={() => setSubTab("raw")}
                  >
                    {t(lang, "tabRawJson")}
                  </button>
                </div>
              </div>

              {subTab === "primary" && (
                <>
                  {httpCap.response.set_cookies && httpCap.response.set_cookies.length > 0 && (
                    <div className="drawer-section">
                      <div className="stat-label" style={{ marginBottom: 6 }}>
                        {t(lang, "setCookiesLabel")} ({httpCap.response.set_cookies.length})
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        {httpCap.response.set_cookies.map((ck, idx) => (
                          <div key={idx} className="cookie-pill mono">
                            {ck}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  <div className="drawer-section">
                    <div className="stat-label" style={{ marginBottom: 6 }}>
                      {t(lang, "respHeadersLabel")}
                    </div>
                    <table className="kv-table">
                      <tbody>
                        {responseHeaderEntries.map(([k, v]) => (
                          <tr key={k}>
                            <td className="mono kv-key">{k}</td>
                            <td className="mono kv-val">{v}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="drawer-section">
                    <div className="stat-label" style={{ marginBottom: 6 }}>
                      {t(lang, "bodyLabel")}
                    </div>
                    <div className="pre-box pre-tall">
                      {formatBodySmart(
                        httpCap.response.body ?? httpCap.response.body_preview ?? ""
                      ) || "(empty)"}
                    </div>
                  </div>
                </>
              )}

              {subTab === "secondary" && (
                <>
                  <div className="drawer-section">
                    <div className="stat-label" style={{ marginBottom: 6 }}>
                      {t(lang, "reqHeadersLabel")}
                    </div>
                    {Object.keys(httpCap.request.headers || {}).length === 0 ? (
                      <div className="empty" style={{ padding: 12 }}>
                        (no custom headers)
                      </div>
                    ) : (
                      <table className="kv-table">
                        <tbody>
                          {Object.entries(httpCap.request.headers || {}).map(([k, v]) => (
                            <tr key={k}>
                              <td className="mono kv-key">{k}</td>
                              <td className="mono kv-val">{v}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                  <div className="drawer-section">
                    <div className="stat-label" style={{ marginBottom: 6 }}>
                      {t(lang, "bodyLabel")}
                    </div>
                    <div className="pre-box pre-tall">
                      {formatBodySmart(
                        httpCap.request.body ?? httpCap.request.body_preview ?? ""
                      ) || "(empty)"}
                    </div>
                  </div>
                </>
              )}

              {subTab === "repeater" && caseId && (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {repError && (
                    <div className="alert-strip alert-error alert-strip-inline">
                      <span className="row" style={{ gap: 6 }}>
                        <IconAlertTriangle size={14} />
                        <span>{repError}</span>
                      </span>
                      <button
                        type="button"
                        className="btn-ghost-xs"
                        aria-label={t(lang, "close")}
                        onClick={() => setRepError(null)}
                      >
                        <IconX size={13} />
                      </button>
                    </div>
                  )}
                  <div className="target-add-row">
                    <select
                      className="select mono"
                      style={{ flex: "0 0 115px" }}
                      value={repMethod}
                      onChange={(e) => setRepMethod(e.target.value)}
                    >
                      {methodOptions.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </select>
                    <input
                      className="input mono"
                      style={{ flex: "1 1 220px" }}
                      value={repUrl}
                      onChange={(e) => setRepUrl(e.target.value)}
                    />
                  </div>
                  <div className="form-field" style={{ marginBottom: 0 }}>
                    <label>{t(lang, "reqHeadersLabel")} (Key: Value)</label>
                    <textarea
                      className="textarea mono"
                      rows={4}
                      value={repHeaders}
                      placeholder={"Cookie: session=...\nAuthorization: Bearer ..."}
                      onChange={(e) => setRepHeaders(e.target.value)}
                    />
                  </div>
                  <div className="form-field" style={{ marginBottom: 0 }}>
                    <label>{t(lang, "bodyLabel")}</label>
                    <textarea
                      className="textarea mono"
                      rows={4}
                      value={repBody}
                      onChange={(e) => setRepBody(e.target.value)}
                    />
                  </div>
                  <div className="row-between">
                    <Switch
                      checked={repFollow}
                      onChange={setRepFollow}
                      label={t(lang, "followRedirects")}
                    />
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={repBusy || Boolean(httpCap?.request?.drawer_body_truncated)}
                      title={
                        httpCap?.request?.drawer_body_truncated
                          ? "Request body exceeded preview cap and was truncated; edit or send via CLI/Python instead."
                          : undefined
                      }
                      onClick={() => void handleSendReplay()}
                    >
                      <IconSend size={13} />
                      {repBusy ? t(lang, "replaying") : t(lang, "sendReplay")}
                    </button>
                  </div>

                  {repResult && (
                    <div className="panel panel-elevated" style={{ marginTop: 6 }}>
                      <div className="row-between" style={{ marginBottom: 8 }}>
                        <div className="row" style={{ gap: 6 }}>
                          <span className={`badge ${statusBadgeClass(repResult.status)}`}>
                            HTTP {repResult.status}
                          </span>
                          <span className="badge mono">{repResult.duration_ms} ms</span>
                          <span className="badge mono">{repResult.artifact_hash.slice(0, 10)}</span>
                        </div>
                        {onOpenArtifact && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onOpenArtifact(repResult.artifact_hash)}
                          >
                            {t(lang, "openNewArtifact")}
                            <IconChevronRight size={13} />
                          </button>
                        )}
                      </div>
                      <div className="pre-box">
                        {formatBodySmart(repResult.body_preview) || "(empty)"}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {subTab === "raw" && <div className="pre-box pre-tall">{artifact.content}</div>}
            </>
          ) : shellCap ? (
            <>
              <div className="http-banner">
                <span className={`badge ${shellCap.exit_code === 0 ? "b-green" : "b-red"}`}>
                  EXIT {shellCap.exit_code ?? "?"}
                </span>
                {shellCap.timed_out && <span className="badge b-amber mono">TIMED OUT</span>}
                {shellCap.duration_ms !== undefined && (
                  <span className="badge mono">{shellCap.duration_ms} ms</span>
                )}
                <div className="mono http-url">
                  $ {shellCap.command} {(shellCap.args || []).join(" ")}
                </div>
              </div>
              <div style={{ marginBottom: 12 }}>
                <div className="seg-control" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={subTab === "primary"}
                    className={`seg-btn ${subTab === "primary" ? "active" : ""}`}
                    onClick={() => setSubTab("primary")}
                  >
                    STDOUT ({(shellCap.stdout || "").length})
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={subTab === "secondary"}
                    className={`seg-btn ${subTab === "secondary" ? "active" : ""}`}
                    onClick={() => setSubTab("secondary")}
                  >
                    STDERR ({(shellCap.stderr || "").length})
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={subTab === "raw"}
                    className={`seg-btn ${subTab === "raw" ? "active" : ""}`}
                    onClick={() => setSubTab("raw")}
                  >
                    {t(lang, "tabRawJson")}
                  </button>
                </div>
              </div>
              {subTab === "primary" && (
                <div className="pre-box pre-tall">{shellCap.stdout || "(empty stdout)"}</div>
              )}
              {subTab === "secondary" && (
                <div className="pre-box pre-tall">{shellCap.stderr || "(empty stderr)"}</div>
              )}
              {subTab === "raw" && <div className="pre-box pre-tall">{artifact.content}</div>}
            </>
          ) : (
            <div className="pre-box pre-tall">{artifact.content}</div>
          )}
        </div>
      </div>
    </div>
  );
}
