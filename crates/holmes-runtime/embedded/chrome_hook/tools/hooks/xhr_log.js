// xhr_log.js — XMLHttpRequest 采样 hook（JSReverser 移植 P0-4）
// 用法：chrome-hook browser_eval 注入本文件全文；之后 eval window.__hookDump()
// 取回 JSON 数组（并清空缓冲），追加到 evidence/<feature>/hooks/xhr_log.jsonl
// 只记录，不修改请求/响应。
(() => {
  if (window.__xhrHookInstalled) return "xhr-hook: already installed";
  window.__xhrHookInstalled = true;
  window.__hookLog = window.__hookLog || [];
  const MAX_EVENTS = 2000;
  const BODY_PREVIEW = 4000;

  const push = (e) => {
    try {
      if (window.__hookLog.length >= MAX_EVENTS) window.__hookLog.shift();
      window.__hookLog.push(e);
    } catch (_) {}
  };
  const stackTop = () => {
    try {
      return (new Error().stack || "").split("\n").slice(2, 7).join("\n");
    } catch (_) { return ""; }
  };
  const bodyStr = (b) => {
    if (b == null) return "";
    if (typeof b === "string") return b.slice(0, BODY_PREVIEW);
    if (typeof FormData !== "undefined" && b instanceof FormData) {
      const o = {};
      try { b.forEach((v, k) => { o[k] = String(v).slice(0, 200); }); } catch (_) {}
      return "[FormData] " + JSON.stringify(o).slice(0, BODY_PREVIEW);
    }
    try { return "[" + (b.constructor && b.constructor.name || typeof b) + "]"; }
    catch (_) { return "[unreadable body]"; }
  };

  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;
  const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;

  XMLHttpRequest.prototype.open = function (method, url) {
    try {
      this.__hookMeta = { method: String(method || "GET"), url: String(url || ""), headers: {} };
    } catch (_) {}
    return origOpen.apply(this, arguments);
  };
  XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
    try { if (this.__hookMeta) this.__hookMeta.headers[String(k)] = String(v).slice(0, 500); }
    catch (_) {}
    return origSetHeader.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function (body) {
    try {
      const m = this.__hookMeta || {};
      push({
        type: "xhr", ts: new Date().toISOString(),
        url: m.url || "", method: m.method || "",
        headers: m.headers || {},
        body: bodyStr(body),
        page: location.href,
        stack: stackTop(),
      });
    } catch (_) {}
    return origSend.apply(this, arguments);
  };

  if (!window.__hookDump) {
    window.__hookDump = () => {
      const out = window.__hookLog.splice(0, window.__hookLog.length);
      return JSON.stringify(out);
    };
  }
  return "xhr-hook: installed (" + (window.__hookLog.length) + " buffered)";
})();
