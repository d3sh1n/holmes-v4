// crypto_log.js — crypto.subtle / CryptoJS 采样 hook（JSReverser 移植 P0-4）
// 用途：签名/token/加密参数生成点定位。记录算法名 + 输入预览 + 调用栈。
// 用法：chrome-hook browser_eval 注入本文件全文；之后 eval window.__hookDump()
// 取回 JSON 数组（并清空缓冲），追加到 evidence/<feature>/hooks/crypto_log.jsonl
// 只记录，不修改加解密行为。
(() => {
  if (window.__cryptoHookInstalled) return "crypto-hook: already installed";
  window.__cryptoHookInstalled = true;
  window.__hookLog = window.__hookLog || [];
  const MAX_EVENTS = 2000;
  const INPUT_PREVIEW = 512;

  const push = (e) => {
    try {
      if (window.__hookLog.length >= MAX_EVENTS) window.__hookLog.shift();
      window.__hookLog.push(e);
    } catch (_) {}
  };
  const stackTop = () => {
    try {
      return (new Error().stack || "").split("\n").slice(2, 8).join("\n");
    } catch (_) { return ""; }
  };
  const hexPreview = (buf) => {
    try {
      const bytes = new Uint8Array(buf).slice(0, 64);
      let s = Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
      // also try utf8 — most signing inputs are JSON/text
      try {
        const txt = new TextDecoder().decode(bytes);
        if (/^[\x20-\x7e{}\[\]":,.\-_+=/@\w]*$/.test(txt)) s += " | utf8: " + txt.slice(0, INPUT_PREVIEW);
      } catch (_) {}
      return s;
    } catch (_) { return "[unreadable]"; }
  };
  const argPreview = (a) => {
    if (a == null) return "";
    if (typeof a === "string") return a.slice(0, INPUT_PREVIEW);
    if (a instanceof ArrayBuffer || ArrayBuffer.isView(a)) return hexPreview(a.buffer ? a.buffer : a);
    try { return JSON.stringify(a).slice(0, INPUT_PREVIEW); } catch (_) { return String(a).slice(0, 200); }
  };

  // --- crypto.subtle ---
  try {
    const subtle = window.crypto && window.crypto.subtle;
    if (subtle) {
      for (const name of ["digest", "sign", "verify", "encrypt", "decrypt", "deriveBits", "importKey"]) {
        const orig = subtle[name] && subtle[name].bind(subtle);
        if (!orig) continue;
        subtle[name] = function (...args) {
          try {
            push({
              type: "crypto.subtle." + name, ts: new Date().toISOString(),
              algorithm: argPreview(args[0]),
              input: name === "importKey" ? "[" + args[0] + "] " + argPreview(args[1]) : argPreview(args[1]),
              page: location.href,
              stack: stackTop(),
            });
          } catch (_) {}
          return orig(...args);
        };
      }
    }
  } catch (_) {}

  // --- CryptoJS（注入时已加载才有效） ---
  try {
    const C = window.CryptoJS;
    if (C) {
      for (const ns of ["HmacSHA256", "HmacSHA1", "HmacMD5", "SHA256", "SHA1", "MD5", "AES"]) {
        const target = C[ns];
        const fn = target && (typeof target === "function" ? target : target.encrypt);
        if (!fn) continue;
        const wrap = (obj, key) => {
          const orig = obj[key].bind(obj);
          obj[key] = function (...args) {
            try {
              push({
                type: "CryptoJS." + ns + "." + key, ts: new Date().toISOString(),
                input: args.map(argPreview).join(" | ").slice(0, INPUT_PREVIEW),
                page: location.href,
                stack: stackTop(),
              });
            } catch (_) {}
            return orig(...args);
          };
        };
        if (typeof target === "function") wrap(C, ns);
        else if (target.encrypt) wrap(target, "encrypt");
      }
    }
  } catch (_) {}

  if (!window.__hookDump) {
    window.__hookDump = () => {
      const out = window.__hookLog.splice(0, window.__hookLog.length);
      return JSON.stringify(out);
    };
  }
  return "crypto-hook: installed (" + (window.__hookLog.length) + " buffered)";
})();
