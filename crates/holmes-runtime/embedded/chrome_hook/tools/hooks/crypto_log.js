// crypto_log.js — crypto.subtle / CryptoJS / JSEncrypt / JSON.stringify 采样 hook
// 用途：签名/token/加密参数生成点定位。记录算法名 + 明文输入预览 + 调用栈。
// 只记录，不修改加解密行为。支持在 add_init_script 预载阶段惰性捕获后续加载的库。
(() => {
  window.__hookLog = window.__hookLog || [];
  window.__stringifyLog = window.__stringifyLog || [];
  const MAX_EVENTS = 2000;
  const MAX_STRINGIFY_EVENTS = 80;
  const INPUT_PREVIEW = 512;
  const SENSITIVE_KEY_RE = /(?:pass|pwd|token|secret|auth|jwt|cookie|card|sign|cipher|encrypt|decrypt|nonce|apikey|api_key|api-key|session|credential)/i;
  let inHook = false;
  const origStringify = JSON.stringify.bind(JSON);

  const push = (e) => {
    try {
      if (window.__hookLog.length >= MAX_EVENTS) window.__hookLog.shift();
      window.__hookLog.push(e);
    } catch (_) {}
  };
  const pushStringify = (e) => {
    try {
      if (window.__stringifyLog.length >= MAX_STRINGIFY_EVENTS) window.__stringifyLog.shift();
      window.__stringifyLog.push(e);
    } catch (_) {}
  };
  const stackTop = () => {
    try {
      return (new Error().stack || "").split("\n").slice(2, 8).join("\n");
    } catch (_) { return ""; }
  };
  const bytesPreview = (u8) => {
    try {
      const hexBytes = u8.subarray(0, 64);
      let s = Array.from(hexBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
      try {
        const txtSlice = u8.subarray(0, INPUT_PREVIEW);
        const txt = new TextDecoder("utf-8", { fatal: false }).decode(txtSlice);
        const printable = txt.replace(/[^\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]/g, "");
        if (printable.length > 0 && printable.length * 4 >= txt.length * 3) {
          s += " | utf8: " + printable.slice(0, INPUT_PREVIEW);
        }
      } catch (_) {}
      return s;
    } catch (_) { return "[unreadable]"; }
  };
  const argPreview = (a) => {
    if (a == null) return "";
    if (typeof a === "string") return a.slice(0, INPUT_PREVIEW);
    if (ArrayBuffer.isView(a)) {
      return bytesPreview(new Uint8Array(a.buffer, a.byteOffset, Math.min(a.byteLength, INPUT_PREVIEW)));
    }
    if (a instanceof ArrayBuffer) {
      return bytesPreview(new Uint8Array(a, 0, Math.min(a.byteLength, INPUT_PREVIEW)));
    }
    try { return origStringify(a).slice(0, INPUT_PREVIEW); } catch (_) { return String(a).slice(0, 200); }
  };

  // --- 1. WebCrypto crypto.subtle ---
  const installSubtleHook = () => {
    try {
      const subtle = window.crypto && window.crypto.subtle;
      if (!subtle) return;
      for (const name of ["digest", "sign", "verify", "encrypt", "decrypt", "deriveBits", "deriveKey", "importKey"]) {
        const fn = subtle[name];
        if (!fn || fn.__holmesWrapped) continue;
        const orig = fn.bind(subtle);
        const wrapped = function (...args) {
          if (!inHook) {
            inHook = true;
            try {
              let input = "";
              if (name === "importKey") {
                input = "[" + args[0] + "] " + argPreview(args[1]);
              } else if (name === "digest") {
                input = argPreview(args[1]);
              } else if (name === "sign" || name === "encrypt" || name === "decrypt") {
                input = argPreview(args[2]);
              } else if (name === "verify") {
                input = argPreview(args[3]) + " | sig: " + argPreview(args[2]);
              } else {
                input = argPreview(args[0]);
              }
              push({
                type: "crypto.subtle." + name,
                ts: new Date().toISOString(),
                algorithm: argPreview(args[0]),
                input,
                page: location.href,
                stack: stackTop(),
              });
            } catch (_) {} finally {
              inHook = false;
            }
          }
          return orig(...args);
        };
        wrapped.__holmesWrapped = true;
        subtle[name] = wrapped;
      }
    } catch (_) {}
  };

  // --- 2. CryptoJS (immediate + lazy setter + poll) ---
  const installCryptoJsHook = (C) => {
    if (!C || typeof C !== "object") return;
    try {
      const namespaces = [
        "AES", "DES", "TripleDES", "RC4", "Rabbit",
        "HmacSHA256", "HmacSHA512", "HmacSHA1", "HmacMD5",
        "SHA256", "SHA512", "SHA384", "SHA1", "MD5",
      ];
      const wrapMethod = (obj, key, label) => {
        const fn = obj && obj[key];
        if (typeof fn !== "function" || fn.__holmesWrapped) return;
        const orig = fn.bind(obj);
        const wrapped = function (...args) {
          if (!inHook) {
            inHook = true;
            try {
              push({
                type: label,
                ts: new Date().toISOString(),
                input: args.map(argPreview).join(" | ").slice(0, INPUT_PREVIEW),
                page: location.href,
                stack: stackTop(),
              });
            } catch (_) {} finally {
              inHook = false;
            }
          }
          return orig(...args);
        };
        wrapped.__holmesWrapped = true;
        obj[key] = wrapped;
      };
      for (const ns of namespaces) {
        const target = C[ns];
        if (!target) continue;
        if (typeof target === "function") {
          wrapMethod(C, ns, "CryptoJS." + ns);
        }
        if (typeof target === "object" || typeof target === "function") {
          wrapMethod(target, "encrypt", "CryptoJS." + ns + ".encrypt");
          wrapMethod(target, "decrypt", "CryptoJS." + ns + ".decrypt");
        }
      }
    } catch (_) {}
  };

  // --- 3. JSEncrypt (RSA public-key encryption / signing) ---
  const installJsEncryptHook = (Ctor) => {
    const proto = Ctor && Ctor.prototype;
    if (!proto) return;
    for (const m of ["encrypt", "decrypt", "sign", "setPublicKey", "setPrivateKey"]) {
      const fn = proto[m];
      if (typeof fn !== "function" || fn.__holmesWrapped) continue;
      const wrapped = function (...args) {
        if (!inHook) {
          inHook = true;
          try {
            push({
              type: "JSEncrypt." + m,
              ts: new Date().toISOString(),
              input: args.map(argPreview).join(" | ").slice(0, INPUT_PREVIEW),
              page: location.href,
              stack: stackTop(),
            });
          } catch (_) {} finally {
            inHook = false;
          }
        }
        return fn.apply(this, args);
      };
      wrapped.__holmesWrapped = true;
      proto[m] = wrapped;
    }
  };

  // --- 4. JSON.stringify (filtered pre-encryption payload capture in isolated buffer) ---
  const hasSensitiveKey = (obj, serialized) => {
    try {
      if (Array.isArray(obj)) return SENSITIVE_KEY_RE.test(serialized.slice(0, 1024));
      const keys = Object.keys(obj);
      for (let i = 0; i < keys.length && i < 64; i += 1) {
        if (SENSITIVE_KEY_RE.test(keys[i])) return true;
      }
      return SENSITIVE_KEY_RE.test(serialized.slice(0, 512));
    } catch (_) {
      return false;
    }
  };
  const installJsonHook = () => {
    try {
      if (JSON.stringify && !JSON.stringify.__holmesWrapped) {
        const rawStringify = JSON.stringify.bind(JSON);
        const wrapped = function stringify(value, ...rest) {
          const out = rawStringify(value, ...rest);
          if (
            !inHook &&
            typeof out === "string" &&
            out.length >= 8 &&
            out.length <= 16384 &&
            value &&
            typeof value === "object" &&
            hasSensitiveKey(value, out)
          ) {
            inHook = true;
            try {
              pushStringify({
                type: "JSON.stringify",
                ts: new Date().toISOString(),
                input: out.slice(0, INPUT_PREVIEW),
                page: location.href,
                stack: stackTop(),
              });
            } catch (_) {} finally {
              inHook = false;
            }
          }
          return out;
        };
        try {
          Object.defineProperty(wrapped, "__holmesWrapped", { value: true, enumerable: false });
          Object.defineProperty(wrapped, "toString", {
            value: () => "function stringify() { [native code] }",
            configurable: true,
            enumerable: false,
          });
        } catch (_) {
          wrapped.__holmesWrapped = true;
        }
        JSON.stringify = wrapped;
      }
    } catch (_) {}
  };

  const watchGlobal = (prop, installer) => {
    try {
      if (window[prop]) installer(window[prop]);
      const desc = Object.getOwnPropertyDescriptor(window, prop);
      if (!desc || desc.configurable) {
        let cur = window[prop];
        Object.defineProperty(window, prop, {
          configurable: true,
          enumerable: true,
          get() { return cur; },
          set(v) {
            cur = v;
            try { installer(v); } catch (_) {}
          },
        });
      }
    } catch (_) {}
  };

  installSubtleHook();
  installJsonHook();
  if (!window.__cryptoHookInstalled) {
    window.__cryptoHookInstalled = true;
    watchGlobal("CryptoJS", installCryptoJsHook);
    watchGlobal("JSEncrypt", installJsEncryptHook);
    let ticks = 0;
    const timer = setInterval(() => {
      ticks += 1;
      if (window.CryptoJS) installCryptoJsHook(window.CryptoJS);
      if (window.JSEncrypt) installJsEncryptHook(window.JSEncrypt);
      if (ticks >= 60) clearInterval(timer);
    }, 250);
  } else {
    if (window.CryptoJS) installCryptoJsHook(window.CryptoJS);
    if (window.JSEncrypt) installJsEncryptHook(window.JSEncrypt);
  }

  if (!window.__hookDump) {
    window.__hookDump = () => {
      const prev = inHook;
      inHook = true;
      try {
        const mainEvents = window.__hookLog.splice(0, window.__hookLog.length);
        const strEvents = (window.__stringifyLog || []).splice(0, (window.__stringifyLog || []).length);
        return origStringify(mainEvents.concat(strEvents));
      } finally {
        inHook = prev;
      }
    };
  }
  return "crypto-hook: installed (" + window.__hookLog.length + " buffered)";
})();
