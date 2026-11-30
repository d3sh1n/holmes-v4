// fetch_log.js — window.fetch 采样 hook（JSReverser 移植 P0-4）
// 用法：chrome-hook browser_eval 注入本文件全文；之后任意时刻 eval
//   window.__hookDump()
// 取回 JSON 数组（并清空缓冲），追加到 evidence/<feature>/hooks/fetch_log.jsonl
// 只记录，不修改请求/响应。
(() => {
  if (window.__fetchHookInstalled) return "fetch-hook: already installed";
  window.__fetchHookInstalled = true;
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

  const origFetch = window.fetch;
  window.fetch = function (input, init) {
    try {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      const method = (init && init.method) || (input && input.method) || "GET";
      const body = bodyStr(init && init.body);
      push({
        type: "fetch", ts: new Date().toISOString(),
        url, method, body,
        page: location.href,
        stack: stackTop(),
      });
    } catch (_) {}
    return origFetch.apply(this, arguments);
  };

  if (!window.__hookDump) {
    window.__hookDump = () => {
      const out = window.__hookLog.splice(0, window.__hookLog.length);
      return JSON.stringify(out);
    };
  }
  return "fetch-hook: installed (" + (window.__hookLog.length) + " buffered)";
})();
