import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { api } from "../api";
import { t, type Lang } from "../i18n";
import type {
  BrowserRuntimeStatus,
  BrowserScreenshotPayload,
  BrowserSlotSummary,
  TargetSpec,
} from "../types";
import {
  IconAlertTriangle,
  IconCheck,
  IconGlobe,
  IconLock,
  IconRefresh,
  IconSend,
  IconX,
} from "./Icons";

interface BrowserTakeoverPanelProps {
  caseId: string;
  lang: Lang;
  targets: Record<string, TargetSpec>;
  onCaseMutated: () => void;
}

export function BrowserTakeoverPanel({
  caseId,
  lang,
  targets,
  onCaseMutated,
}: BrowserTakeoverPanelProps) {
  const defaultStartUrl = useMemo(() => {
    for (const spec of Object.values(targets)) {
      if (spec.kind === "web_origin" && spec.origin) {
        return spec.origin;
      }
    }
    return "";
  }, [targets]);

  const [runtime, setRuntime] = useState<BrowserRuntimeStatus | null>(null);
  const [slots, setSlots] = useState<BrowserSlotSummary[]>([]);
  const [activeSlot, setActiveSlot] = useState<string>("operator");
  const [screenshot, setScreenshot] = useState<BrowserScreenshotPayload | null>(null);
  const [urlInput, setUrlInput] = useState<string>(defaultStartUrl);
  const [typeInput, setTypeInput] = useState<string>("");
  const [livePoll, setLivePoll] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [installing, setInstalling] = useState<boolean>(false);
  const [syncing, setSyncing] = useState<boolean>(false);
  const [showDialogs, setShowDialogs] = useState<boolean>(false);
  const [lastClickMarker, setLastClickMarker] = useState<{ pctX: number; pctY: number } | null>(
    null
  );
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; msg: string } | null>(null);
  const urlEditedRef = useRef<boolean>(false);

  const loadSlotsAndStatus = useCallback(async () => {
    try {
      const res = await api.listBrowserSlots(caseId);
      setRuntime(res.runtime);
      setSlots(res.slots || []);
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    }
  }, [caseId]);

  const refreshFrame = useCallback(
    async (slotName: string, autoCreate = false) => {
      try {
        const shot = await api.captureBrowserSlotScreenshot(caseId, slotName, autoCreate);
        setScreenshot(shot);
        if (!urlEditedRef.current && shot.url && shot.url !== "about:blank") {
          setUrlInput(shot.url);
        }
      } catch {
        // Slot not yet opened; clear stale screenshot for inactive worker slots.
        setScreenshot((prev) => (prev && prev.slot === slotName ? prev : null));
      }
    },
    [caseId]
  );

  useEffect(() => {
    void loadSlotsAndStatus();
  }, [loadSlotsAndStatus]);

  useEffect(() => {
    urlEditedRef.current = false;
    void refreshFrame(activeSlot, false);
  }, [activeSlot, refreshFrame]);

  useEffect(() => {
    if (!urlEditedRef.current && !urlInput && defaultStartUrl) {
      setUrlInput(defaultStartUrl);
    }
  }, [defaultStartUrl, urlInput]);

  useEffect(() => {
    if (!livePoll) return;
    const timer = window.setInterval(() => {
      void loadSlotsAndStatus();
      void refreshFrame(activeSlot, false);
    }, 2000);
    return () => window.clearInterval(timer);
  }, [livePoll, activeSlot, loadSlotsAndStatus, refreshFrame]);

  const slotOptions = useMemo(() => {
    const names = new Set<string>(["operator"]);
    for (const s of slots) {
      names.add(s.slot);
    }
    return Array.from(names);
  }, [slots]);

  const activeSummary = useMemo(
    () => slots.find((s) => s.slot === activeSlot) ?? null,
    [slots, activeSlot]
  );

  const handleInstallRuntime = async () => {
    setInstalling(true);
    setNotice(null);
    try {
      const st = await api.browserInstall();
      setRuntime(st);
      setNotice({
        kind: "ok",
        msg:
          lang === "zh"
            ? `已安装独立浏览器运行时 (${st.platform})`
            : `Installed standalone browser runtime (${st.platform})`,
      });
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setInstalling(false);
    }
  };

  const handleNavigate = async () => {
    const target = urlInput.trim();
    if (!target) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.interactBrowserSlot(caseId, activeSlot, {
        action: "goto",
        url: target,
        wait_ms: 1000,
        capture_screenshot: true,
      });
      urlEditedRef.current = false;
      if (res.screenshot) {
        setScreenshot(res.screenshot);
        if (res.screenshot.url && res.screenshot.url !== "about:blank") {
          setUrlInput(res.screenshot.url);
        }
      } else {
        await refreshFrame(activeSlot, false);
      }
      await loadSlotsAndStatus();
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCanvasClick = async (e: MouseEvent<HTMLImageElement>) => {
    if (!screenshot || busy) return;
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const relX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    const relY = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
    const vw = screenshot.viewport_width || 1280;
    const vh = screenshot.viewport_height || 800;
    const remoteX = Math.round(relX * vw);
    const remoteY = Math.round(relY * vh);

    setLastClickMarker({ pctX: relX * 100, pctY: relY * 100 });
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.interactBrowserSlot(caseId, activeSlot, {
        action: "click_xy",
        x: remoteX,
        y: remoteY,
        wait_ms: 220,
        capture_screenshot: true,
      });
      if (res.screenshot) {
        setScreenshot(res.screenshot);
        if (!urlEditedRef.current && res.screenshot.url && res.screenshot.url !== "about:blank") {
          setUrlInput(res.screenshot.url);
        }
      } else {
        await refreshFrame(activeSlot, false);
      }
      await loadSlotsAndStatus();
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSendText = async (submitAfter: boolean) => {
    if (!typeInput || busy) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.interactBrowserSlot(caseId, activeSlot, {
        action: "type",
        text: typeInput,
        submit: submitAfter,
        wait_ms: 200,
        capture_screenshot: true,
      });
      setTypeInput("");
      if (res.screenshot) {
        setScreenshot(res.screenshot);
      } else {
        await refreshFrame(activeSlot, false);
      }
      await loadSlotsAndStatus();
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleKeyPress = async (keyName: string) => {
    if (busy) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.interactBrowserSlot(caseId, activeSlot, {
        action: "press",
        key: keyName,
        wait_ms: 180,
        capture_screenshot: true,
      });
      if (res.screenshot) {
        setScreenshot(res.screenshot);
      } else {
        await refreshFrame(activeSlot, false);
      }
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleReloadOrClose = async (act: "reload" | "close") => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await api.interactBrowserSlot(caseId, activeSlot, {
        action: act,
        capture_screenshot: act === "reload",
      });
      if (act === "close") {
        setScreenshot(null);
      } else if (res.screenshot) {
        setScreenshot(res.screenshot);
      }
      await loadSlotsAndStatus();
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSyncVault = async () => {
    setSyncing(true);
    setNotice(null);
    try {
      const res = await api.interactBrowserSlot(caseId, activeSlot, {
        action: "sync_vault",
      });
      if (res.synced_profile) {
        setNotice({
          kind: "ok",
          msg: `${t(lang, "browserSyncSuccess")}: ${res.synced_profile}`,
        });
        onCaseMutated();
      } else {
        setNotice({
          kind: "err",
          msg: t(lang, "browserSyncEmpty"),
        });
      }
    } catch (err) {
      setNotice({
        kind: "err",
        msg: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSyncing(false);
    }
  };

  const dialogs = screenshot?.dialogs ?? [];
  const networkCount = screenshot?.network_count ?? activeSummary?.network_count ?? 0;
  const dialogsCount = dialogs.length || activeSummary?.dialogs_count || 0;
  const blockedReason = screenshot?.last_blocked_reason ?? activeSummary?.last_blocked_reason;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      {/* Runtime & Slot Header Bar */}
      <div
        className="card"
        style={{
          padding: "10px 12px",
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
        }}
      >
        <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <span
            className={`badge ${runtime?.ready ? "emerald" : "amber"}`}
            title={runtime?.binary_path || runtime?.source || ""}
          >
            <span
              className={`pulse-dot ${runtime?.ready ? "emerald" : "amber"}`}
              style={{ marginRight: 5 }}
            />
            {runtime?.ready ? t(lang, "browserRuntimeReady") : t(lang, "browserRuntimeMissing")}
            {runtime?.platform ? ` · ${runtime.platform}` : ""}
          </span>

          <span className="badge mono" title="--use-mock-keychain --password-store=basic">
            Zero-Keyring · CDP
          </span>

          {!runtime?.ready && (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={installing}
              onClick={() => void handleInstallRuntime()}
            >
              {installing ? t(lang, "browserInstallingCft") : t(lang, "browserInstallCft")}
            </button>
          )}

          <div
            className="row"
            style={{
              gap: 4,
              paddingLeft: 6,
              borderLeft: "1px solid var(--border-subtle, rgba(255,255,255,0.08))",
            }}
          >
            {slotOptions.map((slotName) => {
              const isAct = activeSlot === slotName;
              const isOpen = slots.some((s) => s.slot === slotName);
              return (
                <button
                  key={slotName}
                  type="button"
                  className={`btn btn-sm mono ${isAct ? "btn-primary" : ""}`}
                  onClick={() => setActiveSlot(slotName)}
                >
                  {slotName === "operator"
                    ? lang === "zh"
                      ? "operator (人工接管)"
                      : "operator (Takeover)"
                    : slotName}
                  {isOpen && (
                    <span
                      style={{
                        display: "inline-block",
                        width: 6,
                        height: 6,
                        borderRadius: "50%",
                        background: "#10b981",
                        marginLeft: 5,
                      }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        </div>

        <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <span className="badge mono">
            {lang === "zh" ? "网络捕获" : "Network"}: {networkCount}
          </span>
          <button
            type="button"
            className={`btn btn-sm mono ${dialogsCount > 0 ? "amber" : ""}`}
            onClick={() => setShowDialogs((v) => !v)}
          >
            {lang === "zh" ? "JS 弹窗" : "Dialogs"}: {dialogsCount}
          </button>
          <button
            type="button"
            className={`btn btn-sm ${livePoll ? "btn-primary" : ""}`}
            onClick={() => setLivePoll((v) => !v)}
          >
            {lang === "zh" ? (livePoll ? "实时轮询中 (2s)" : "实时轮询") : livePoll ? "Live 2s" : "Live"}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={() => {
              void loadSlotsAndStatus();
              void refreshFrame(activeSlot, activeSlot === "operator");
            }}
          >
            <IconRefresh size={13} />
            {t(lang, "refresh")}
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={syncing || (!screenshot && !slots.some((s) => s.slot === activeSlot))}
            onClick={() => void handleSyncVault()}
          >
            <IconLock size={13} />
            {t(lang, "browserSyncVaultBtn")}
          </button>
        </div>
      </div>

      {notice && (
        <div
          className="card"
          style={{
            padding: "8px 12px",
            borderColor: notice.kind === "ok" ? "rgba(16,185,129,0.45)" : "rgba(239,68,68,0.45)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <span className="row" style={{ gap: 6, fontSize: 12 }}>
            {notice.kind === "ok" ? <IconCheck size={14} /> : <IconAlertTriangle size={14} />}
            <span>{notice.msg}</span>
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setNotice(null)}
            aria-label="Dismiss"
          >
            <IconX size={12} />
          </button>
        </div>
      )}

      {blockedReason && (
        <div
          className="card"
          style={{
            padding: "7px 12px",
            fontSize: 12,
            borderColor: "rgba(245,158,11,0.4)",
          }}
        >
          <span className="mono">
            {lang === "zh" ? "最近边界拦截: " : "Last policy block: "}
            {blockedReason}
          </span>
        </div>
      )}

      {showDialogs && dialogs.length > 0 && (
        <div className="card" style={{ padding: "8px 12px", fontSize: 12 }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>
            {lang === "zh" ? "已捕获并自动放行的 JS 弹窗" : "Captured & Auto-Dismissed JS Dialogs"}
          </div>
          {dialogs.map((d, idx) => (
            <div key={`${d.timestamp_ms}-${idx}`} className="mono" style={{ padding: "2px 0" }}>
              [{d.dialog_type}] {d.message} <span className="muted">({d.url})</span>
            </div>
          ))}
        </div>
      )}

      {/* Navigation + Remote Keyboard Bar */}
      <div
        className="card"
        style={{ padding: "10px 12px", display: "flex", flexDirection: "column", gap: 8 }}
      >
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          <IconGlobe size={14} />
          <input
            className="input input-compact mono"
            style={{ flex: 1, minWidth: 240 }}
            value={urlInput}
            onChange={(e) => {
              urlEditedRef.current = true;
              setUrlInput(e.target.value);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                void handleNavigate();
              }
            }}
            placeholder={
              lang === "zh"
                ? "输入 Scope 内目标地址（如 https://sso.target.com/login）回车跳转…"
                : "Enter in-scope URL (e.g. https://sso.target.com/login) and press Enter…"
            }
          />
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={busy || !urlInput.trim()}
            onClick={() => void handleNavigate()}
          >
            {lang === "zh" ? "访问" : "Go"}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !screenshot}
            onClick={() => void handleReloadOrClose("reload")}
          >
            {lang === "zh" ? "刷新页面" : "Reload"}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || (!screenshot && !slots.some((s) => s.slot === activeSlot))}
            onClick={() => void handleReloadOrClose("close")}
          >
            {lang === "zh" ? "关闭槽位" : "Close Slot"}
          </button>
        </div>

        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          <input
            className="input input-compact mono"
            style={{ flex: 1, minWidth: 200 }}
            value={typeInput}
            onChange={(e) => setTypeInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                void handleSendText(true);
              }
            }}
            placeholder={
              lang === "zh"
                ? "先点击下方画面聚焦输入框，在此输入账号 / 密码 / MFA 验证码后发送…"
                : "Click an input on the viewport below, then type username / password / MFA code…"
            }
          />
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !typeInput}
            onClick={() => void handleSendText(false)}
          >
            <IconSend size={12} />
            {lang === "zh" ? "仅输入" : "Type"}
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={busy || !typeInput}
            onClick={() => void handleSendText(true)}
          >
            {lang === "zh" ? "输入并回车" : "Type + Enter"}
          </button>
          {(["Enter", "Tab", "Backspace", "Escape"] as const).map((k) => (
            <button
              key={k}
              type="button"
              className="btn btn-sm mono"
              disabled={busy || !screenshot}
              onClick={() => void handleKeyPress(k)}
            >
              {k}
            </button>
          ))}
        </div>
      </div>

      {/* Interactive Remote Screenshot Viewport */}
      <div
        className="card"
        style={{
          padding: 0,
          overflow: "hidden",
          minHeight: 420,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          background: "#090b10",
          position: "relative",
        }}
      >
        {screenshot && screenshot.data_base64 ? (
          <div style={{ position: "relative", width: "100%", lineHeight: 0 }}>
            <img
              src={`data:${screenshot.mime_type || "image/png"};base64,${screenshot.data_base64}`}
              alt={screenshot.title || screenshot.url || activeSlot}
              onClick={(e) => void handleCanvasClick(e)}
              style={{
                width: "100%",
                height: "auto",
                display: "block",
                cursor: busy ? "wait" : "crosshair",
                userSelect: "none",
              }}
            />
            {lastClickMarker && (
              <span
                style={{
                  position: "absolute",
                  left: `${lastClickMarker.pctX}%`,
                  top: `${lastClickMarker.pctY}%`,
                  width: 16,
                  height: 16,
                  marginLeft: -8,
                  marginTop: -8,
                  borderRadius: "50%",
                  border: "2px solid #38bdf8",
                  background: "rgba(56, 189, 248, 0.25)",
                  pointerEvents: "none",
                }}
              />
            )}
          </div>
        ) : (
          <div
            className="muted"
            style={{ padding: "48px 24px", textAlign: "center", maxWidth: 520, fontSize: 13 }}
          >
            {lang === "zh"
              ? `当前槽位 "${activeSlot}" 尚未打开页面。在上方地址栏输入授权 Scope 内的 URL 并点击「访问」，即可在无 GUI 服务器上远程点击登录并一键同步 Cookie / JWT 至案件凭证箱。`
              : `Slot "${activeSlot}" has no active page yet. Enter an in-scope URL above and click "Go" to remotely click/type through SSO or MFA and sync session cookies/JWTs directly into the Case Vault.`}
          </div>
        )}
      </div>
    </div>
  );
}
