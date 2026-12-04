import type { TargetSpec } from "./types";

export interface TargetExtraOptions {
  aliasesRaw?: string;
  icpOrAsn?: string;
  excludeHostsRaw?: string;
}

function splitCommaList(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(/[,，\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function shortDeterministicHash(input: string): string {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h.toString(36).slice(0, 6);
}

function deriveSlugId(prefix: string, rawVal: string): string {
  const base = rawVal
    .trim()
    .replace(/\\/g, "/")
    .split("/")
    .filter(Boolean)
    .pop() || rawVal.trim();
  const ascii = base
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 36);
  if (ascii && /[a-z0-9]/.test(ascii)) {
    return ascii;
  }
  return `${prefix}-${shortDeterministicHash(rawVal.trim())}`;
}

export function canonicalTargetKey(spec: TargetSpec): string {
  switch (spec.kind) {
    case "organization":
      return `org:${spec.id}`;
    case "domain_wildcard":
      return spec.pattern.trim().toLowerCase();
    case "web_origin":
      return spec.origin.trim().replace(/\/+$/, "").toLowerCase();
    case "host_port": {
      const h = spec.host.trim().replace(/^\[|\]$/g, "").toLowerCase();
      return spec.port ? `${h}:${spec.port}` : h;
    }
    case "cidr":
      return spec.cidr.trim().toLowerCase();
    case "repo_path":
      return `repo:${spec.id}`;
    case "binary_file":
      return `binary:${spec.id}`;
    case "container_lab":
      return `lab:${spec.id}`;
  }
}

/** Parse MCP command arguments supporting JSON arrays OR shell-style single/double quotes (#25.3). */
export function parseMcpArgs(raw: string): { args: string[]; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { args: [] };
  if (trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed) && parsed.every((x) => typeof x === "string")) {
        return { args: parsed };
      }
      return { args: [], error: "JSON MCP args must be an array of strings." };
    } catch (e) {
      return { args: [], error: `Invalid JSON MCP args: ${(e as Error).message}` };
    }
  }
  const out: string[] = [];
  let cur = "";
  let inToken = false;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < trimmed.length) {
        cur += trimmed[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      inToken = true;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
    } else if (ch === "\\" && i + 1 < trimmed.length) {
      cur += trimmed[++i];
      inToken = true;
    } else if (/\s/.test(ch)) {
      if (inToken) {
        out.push(cur);
        cur = "";
        inToken = false;
      }
    } else {
      cur += ch;
      inToken = true;
    }
  }
  if (quote) {
    return { args: [], error: `Unterminated ${quote} quote in MCP arguments.` };
  }
  if (inToken) {
    out.push(cur);
  }
  return { args: out };
}

const DEFAULT_PLACEHOLDER_IDS = new Set(["", "target-1", "target-extra"]);

function stripIpBrackets(raw: string): string {
  const t = raw.trim();
  return t.startsWith("[") && t.endsWith("]") ? t.slice(1, -1) : t;
}

function parseIpv4ToBigInt(raw: string): bigint | null {
  const s = stripIpBrackets(raw);
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return null;
  const parts = s.split(".");
  let acc = 0n;
  for (const p of parts) {
    if (p.length > 1 && p.startsWith("0")) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    acc = (acc << 8n) | BigInt(n);
  }
  return acc;
}

function formatBigIntToIpv4(val: bigint): string {
  return `${(val >> 24n) & 255n}.${(val >> 16n) & 255n}.${(val >> 8n) & 255n}.${val & 255n}`;
}

function parseIpv6ToBigInt(raw: string): bigint | null {
  const s = stripIpBrackets(raw).toLowerCase();
  if (!s.includes(":")) return null;
  const dblIdx = s.indexOf("::");
  if (dblIdx !== -1 && s.indexOf("::", dblIdx + 2) !== -1) return null;

  const parseGroups = (seg: string, allowTrailingV4: boolean): number[] | null => {
    if (!seg) return [];
    const pieces = seg.split(":");
    const groups: number[] = [];
    for (let i = 0; i < pieces.length; i++) {
      const part = pieces[i];
      if (!part) return null;
      if (allowTrailingV4 && i === pieces.length - 1 && part.includes(".")) {
        const v4 = parseIpv4ToBigInt(part);
        if (v4 === null) return null;
        groups.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
        groups.push(parseInt(part, 16));
      }
    }
    return groups;
  };

  let fullGroups: number[];
  if (dblIdx !== -1) {
    const leftStr = s.slice(0, dblIdx);
    const rightStr = s.slice(dblIdx + 2);
    const left = parseGroups(leftStr, rightStr.length === 0);
    const right = parseGroups(rightStr, true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    fullGroups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const parsed = parseGroups(s, true);
    if (!parsed || parsed.length !== 8) return null;
    fullGroups = parsed;
  }

  let acc = 0n;
  for (const g of fullGroups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

function formatBigIntToIpv6(val: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((val >> BigInt(i * 16)) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen >= 2 && curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestStart === -1) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

function decomposeRangeToMinimalCidrs(
  start: bigint,
  end: bigint,
  totalBits: 32 | 128
): Array<[bigint, number]> {
  const out: Array<[bigint, number]> = [];
  let cur = start;
  while (cur <= end) {
    let alignBits = 0;
    if (cur === 0n) {
      alignBits = totalBits;
    } else {
      let tmp = cur;
      while ((tmp & 1n) === 0n && alignBits < totalBits) {
        alignBits++;
        tmp >>= 1n;
      }
    }
    const rem = end - cur + 1n;
    let spanBits = 0;
    let spanTmp = rem;
    while (spanTmp > 1n && spanBits < totalBits) {
      spanTmp >>= 1n;
      spanBits++;
    }
    const hostBits = Math.min(alignBits, spanBits);
    out.push([cur, totalBits - hostBits]);
    cur += 1n << BigInt(hostBits);
  }
  return out;
}

function mergeBigIntIntervals(intervals: Array<[bigint, bigint]>): Array<[bigint, bigint]> {
  if (intervals.length === 0) return [];
  const sorted = [...intervals].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0
  );
  const merged: Array<[bigint, bigint]> = [];
  let [curS, curE] = sorted[0];
  for (let i = 1; i < sorted.length; i++) {
    const [s, e] = sorted[i];
    if (s <= curE + 1n) {
      if (e > curE) curE = e;
    } else {
      merged.push([curS, curE]);
      curS = s;
      curE = e;
    }
  }
  merged.push([curS, curE]);
  return merged;
}

function tokenizeCidrOrRangeList(raw: string): string[] {
  const tokens: string[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    let line = rawLine.trim().replace(/^(?:•|\*|-)\s+/, "");
    if (!line) continue;
    line = line
      .replace(/([^\s,;，；])[ \t]*([~–—-])[ \t]*([^\s,;，；])/g, "$1$2$3")
      .replace(/[–—]/g, "-");
    for (const part of line.split(/[\s,;，；]+/)) {
      const p = part.trim();
      if (p) tokens.push(p);
    }
  }
  return tokens;
}

/**
 * Expand bare IPs (`192.168.1.10`, `2001:db8::1`), explicit `start-end` / `start~end` ranges
 * (`192.168.1.10-192.168.1.20`, `192.168.1.10-20`), standard CIDRs, or mixed multiline/comma
 * lists into the minimal canonical CIDR list (#97).
 */
export function expandIpRangeOrCidrList(raw: string): string[] {
  const tokens = tokenizeCidrOrRangeList(raw);
  if (tokens.length === 0) {
    throw new Error("CIDR or IP range value is required.");
  }
  const v4Intervals: Array<[bigint, bigint]> = [];
  const v6Intervals: Array<[bigint, bigint]> = [];
  const MAX_V4 = (1n << 32n) - 1n;
  const MAX_V6 = (1n << 128n) - 1n;

  for (const tok of tokens) {
    const slashIdx = tok.indexOf("/");
    if (slashIdx !== -1) {
      const addrStr = tok.slice(0, slashIdx);
      const prefStr = tok.slice(slashIdx + 1);
      if (!/^\d{1,3}$/.test(prefStr)) {
        throw new Error(`Invalid CIDR prefix '${prefStr}' in '${tok}'.`);
      }
      const prefix = Number(prefStr);
      const v4 = parseIpv4ToBigInt(addrStr);
      if (v4 !== null) {
        if (prefix > 32) throw new Error(`IPv4 CIDR prefix out of range in '${tok}'.`);
        const hostBits = BigInt(32 - prefix);
        const mask = prefix === 0 ? 0n : (MAX_V4 << hostBits) & MAX_V4;
        const start = v4 & mask;
        const end = start | (~mask & MAX_V4);
        v4Intervals.push([start, end]);
        continue;
      }
      const v6 = parseIpv6ToBigInt(addrStr);
      if (v6 !== null) {
        if (prefix > 128) throw new Error(`IPv6 CIDR prefix out of range in '${tok}'.`);
        const hostBits = BigInt(128 - prefix);
        const mask = prefix === 0 ? 0n : (MAX_V6 << hostBits) & MAX_V6;
        const start = v6 & mask;
        const end = start | (~mask & MAX_V6);
        v6Intervals.push([start, end]);
        continue;
      }
      throw new Error(`Invalid CIDR IP '${addrStr}' in '${tok}'.`);
    }

    const rangeSepIdx = tok.includes("~") ? tok.indexOf("~") : tok.indexOf("-");
    if (rangeSepIdx !== -1) {
      const lhs = tok.slice(0, rangeSepIdx);
      const rhs = tok.slice(rangeSepIdx + 1);
      const v4Start = parseIpv4ToBigInt(lhs);
      if (v4Start !== null) {
        let v4End = parseIpv4ToBigInt(rhs);
        if (v4End === null && /^\d{1,3}$/.test(rhs.trim())) {
          const lastOctet = Number(rhs.trim());
          if (lastOctet >= 0 && lastOctet <= 255) {
            v4End = (v4Start & 0xffffff00n) | BigInt(lastOctet);
          }
        }
        if (v4End === null) {
          throw new Error(`Invalid IPv4 range end '${rhs}' in '${tok}'.`);
        }
        if (v4Start > v4End) {
          throw new Error(`IP range start must be <= end in '${tok}'.`);
        }
        v4Intervals.push([v4Start, v4End]);
        continue;
      }
      const v6Start = parseIpv6ToBigInt(lhs);
      if (v6Start !== null) {
        const v6End = parseIpv6ToBigInt(rhs);
        if (v6End === null) {
          throw new Error(`Invalid IPv6 range end '${rhs}' in '${tok}'.`);
        }
        if (v6Start > v6End) {
          throw new Error(`IPv6 range start must be <= end in '${tok}'.`);
        }
        v6Intervals.push([v6Start, v6End]);
        continue;
      }
      throw new Error(`Invalid IP range '${tok}'.`);
    }

    const v4 = parseIpv4ToBigInt(tok);
    if (v4 !== null) {
      v4Intervals.push([v4, v4]);
      continue;
    }
    const v6 = parseIpv6ToBigInt(tok);
    if (v6 !== null) {
      v6Intervals.push([v6, v6]);
      continue;
    }
    throw new Error(`Invalid IP address, start-end range, or CIDR '${tok}'.`);
  }

  const out: string[] = [];
  for (const [s, e] of mergeBigIntIntervals(v4Intervals)) {
    for (const [addr, prefix] of decomposeRangeToMinimalCidrs(s, e, 32)) {
      out.push(`${formatBigIntToIpv4(addr)}/${prefix}`);
    }
  }
  for (const [s, e] of mergeBigIntIntervals(v6Intervals)) {
    for (const [addr, prefix] of decomposeRangeToMinimalCidrs(s, e, 128)) {
      out.push(`${formatBigIntToIpv6(addr)}/${prefix}`);
    }
  }
  return out;
}

function tryExpandIpRangeOrCidrList(raw: string): string[] | null {
  try {
    return expandIpRangeOrCidrList(raw);
  } catch {
    return null;
  }
}

export function normalizeTargetInputPaste(
  e: { clipboardData: DataTransfer | null; preventDefault: () => void },
  currentValue: string,
  setValue: (next: string) => void
): void {
  const text = e.clipboardData?.getData("text");
  if (!text || !/[\r\n]/.test(text)) return;
  e.preventDefault();
  const joined = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .join(", ");
  if (!joined) return;
  setValue(currentValue.trim() ? `${currentValue.trim()}, ${joined}` : joined);
}

export function parseTargetSpec(
  kind: TargetSpec["kind"],
  rawValue: string,
  targetId = "",
  extra?: TargetExtraOptions
): { target?: TargetSpec; error?: string } {
  const val = rawValue.trim();
  if (!val) {
    return { error: "Target value is required." };
  }
  const rawIdTrim = targetId.trim();
  const hasCustomId = !DEFAULT_PLACEHOLDER_IDS.has(rawIdTrim);
  const cleanCustomId = rawIdTrim
    .toLowerCase()
    .replace(/[^a-z0-9._:-]+/g, "-")
    .replace(/^-+|-+$/g, "");

  const effectiveKind: TargetSpec["kind"] = (() => {
    if (kind !== "organization") return kind;
    const strippedWc = val.replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    if (/^\*\.[a-z0-9.-]+\.[a-z]{2,}$/i.test(strippedWc)) return "domain_wildcard";
    if (/^https?:\/\//i.test(val)) return "web_origin";
    if (/^[0-9a-f:.]+\/\d{1,3}$/i.test(val)) return "cidr";
    if (
      /^\[[0-9a-f:]+\]:\d{1,5}$/i.test(val) ||
      (/^[a-z0-9.-]+:\d{1,5}$/i.test(val) && !val.includes("://"))
    ) {
      return "host_port";
    }
    const autoCidrs = tryExpandIpRangeOrCidrList(val);
    if (autoCidrs && autoCidrs.length === 1) return "cidr";
    return kind;
  })();

  switch (effectiveKind) {
    case "organization": {
      const id =
        hasCustomId && cleanCustomId
          ? cleanCustomId
          : deriveSlugId("org", val);
      const aliases = splitCommaList(extra?.aliasesRaw);
      const icp = extra?.icpOrAsn?.trim() || undefined;
      return {
        target: {
          kind: "organization",
          id,
          name: val,
          aliases: aliases.length ? aliases : undefined,
          icp_or_asn: icp,
        },
      };
    }
    case "domain_wildcard": {
      const norm = val.toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
      const pattern = norm.startsWith("*.") ? norm : `*.${norm.replace(/^\.+/, "")}`;
      if (!pattern.slice(2).includes(".")) {
        return { error: "Wildcard domain must look like *.example.com" };
      }
      const exclude_hosts = splitCommaList(extra?.excludeHostsRaw).map((ex) => {
        const cleaned = ex.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").trim();
        return cleaned;
      });
      for (const ex of exclude_hosts) {
        if (ex.includes(":")) {
          return {
            error: `Excluded host '${ex}' must be a hostname or *.domain without a port.`,
          };
        }
      }
      return {
        target: {
          kind: "domain_wildcard",
          pattern,
          exclude_hosts: exclude_hosts.length ? exclude_hosts : undefined,
        },
      };
    }
    case "web_origin": {
      if (!/^https?:\/\//i.test(val)) {
        return { error: "Web origin must start with http:// or https://" };
      }
      try {
        const parsed = new URL(val);
        if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password) {
          return { error: "Web origin must be http(s)://host[:port] without embedded credentials." };
        }
        return { target: { kind: "web_origin", origin: parsed.origin } };
      } catch {
        return { error: "Invalid Web origin URL." };
      }
    }
    case "host_port": {
      let host = val;
      let port: number | undefined;
      if (val.startsWith("[")) {
        const end = val.indexOf("]");
        if (end < 0) return { error: "Invalid IPv6 host_port (missing ']')." };
        host = val.slice(1, end);
        const rest = val.slice(end + 1);
        if (rest) {
          if (!rest.startsWith(":")) return { error: "Invalid IPv6 host_port (expected ']:port')." };
          const p = Number(rest.slice(1));
          if (!Number.isInteger(p) || p < 1 || p > 65535) {
            return { error: "Port must be an integer between 1 and 65535." };
          }
          port = p;
        }
      } else {
        const firstColon = val.indexOf(":");
        const lastColon = val.lastIndexOf(":");
        if (firstColon !== -1 && firstColon === lastColon) {
          host = val.slice(0, lastColon);
          const portStr = val.slice(lastColon + 1);
          const p = Number(portStr);
          if (!portStr || !Number.isInteger(p) || p < 1 || p > 65535) {
            return { error: "Port must be an integer between 1 and 65535." };
          }
          port = p;
        }
      }
      return { target: { kind: "host_port", host, port } };
    }
    case "cidr": {
      try {
        const cidrs = expandIpRangeOrCidrList(val);
        return { target: { kind: "cidr", cidr: cidrs.length === 1 ? cidrs[0] : val } };
      } catch (e) {
        return { error: (e as Error).message };
      }
    }
    case "repo_path":
      return {
        target: {
          kind: "repo_path",
          id: hasCustomId && cleanCustomId ? cleanCustomId : deriveSlugId("repo", val),
          path: val,
        },
      };
    case "binary_file":
      return {
        target: {
          kind: "binary_file",
          id: hasCustomId && cleanCustomId ? cleanCustomId : deriveSlugId("bin", val),
          path: val,
        },
      };
    case "container_lab":
      return {
        target: {
          kind: "container_lab",
          id: hasCustomId && cleanCustomId ? cleanCustomId : deriveSlugId("lab", val),
          image: val,
        },
      };
  }
}

export function parseTargetSpecs(
  kind: TargetSpec["kind"],
  rawValue: string,
  targetId = "",
  extra?: TargetExtraOptions
): { targets?: TargetSpec[]; error?: string } {
  const val = rawValue.trim();
  if (!val) {
    return { error: "Target value is required." };
  }
  if (kind === "cidr") {
    try {
      const cidrs = expandIpRangeOrCidrList(val);
      return { targets: cidrs.map((cidr) => ({ kind: "cidr", cidr })) };
    } catch (e) {
      return { error: (e as Error).message };
    }
  }
  if (kind === "organization" && !extra?.aliasesRaw?.trim() && !extra?.icpOrAsn?.trim()) {
    const autoCidrs = tryExpandIpRangeOrCidrList(val);
    if (autoCidrs && autoCidrs.length > 0) {
      return { targets: autoCidrs.map((cidr) => ({ kind: "cidr", cidr })) };
    }
  }
  const single = parseTargetSpec(kind, val, targetId, extra);
  if (single.error || !single.target) {
    return { error: single.error || "Invalid target." };
  }
  return { targets: [single.target] };
}

export function formatTargetLabel(spec: TargetSpec): string {
  switch (spec.kind) {
    case "organization":
      return `${spec.name}${spec.aliases?.length ? ` (${spec.aliases.join(", ")})` : ""}`;
    case "domain_wildcard":
      return `${spec.pattern}${spec.exclude_hosts?.length ? ` [${spec.exclude_hosts.length} excl]` : ""}`;
    case "web_origin":
      return spec.origin;
    case "host_port":
      return spec.port ? `${spec.host}:${spec.port}` : spec.host;
    case "cidr":
      return spec.cidr;
    case "repo_path":
      return `repo:${spec.id} (${spec.path})`;
    case "binary_file":
      return `binary:${spec.id} (${spec.path})`;
    case "container_lab":
      return `lab:${spec.id} (${spec.image})`;
  }
}
