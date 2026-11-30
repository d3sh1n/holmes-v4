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
      return `wildcard:${spec.pattern.trim().toLowerCase()}`;
    case "web_origin":
      return `origin:${spec.origin.trim().replace(/\/+$/, "").toLowerCase()}`;
    case "host_port": {
      const h = spec.host.trim().replace(/^\[|\]$/g, "").toLowerCase();
      return spec.port ? `host:${h}:${spec.port}` : `host:${h}`;
    }
    case "cidr":
      return `cidr:${spec.cidr.trim()}`;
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
    case "cidr":
      return { target: { kind: "cidr", cidr: val } };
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
