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

export function parseTargetSpec(
  kind: TargetSpec["kind"],
  rawValue: string,
  targetId = "target-1",
  extra?: TargetExtraOptions
): { target?: TargetSpec; error?: string } {
  const val = rawValue.trim();
  if (!val) {
    return { error: "Target value is required." };
  }
  const cleanId =
    targetId
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._:-]+/g, "-")
      .replace(/^-+|-+$/g, "") || `target-${Date.now().toString(36).slice(-4)}`;

  let effectiveKind: TargetSpec["kind"] = (() => {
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
      const asciiSlug = val
        .toLowerCase()
        .replace(/[^a-z0-9._:-]+/g, "-")
        .replace(/^-+|-+$/g, "");
      const id =
        targetId.trim() && targetId.trim() !== "target-1"
          ? cleanId
          : asciiSlug || `org-${Date.now().toString(36).slice(-5)}`;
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
      const exclude_hosts = splitCommaList(extra?.excludeHostsRaw);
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
      return { target: { kind: "repo_path", id: cleanId, path: val } };
    case "binary_file":
      return { target: { kind: "binary_file", id: cleanId, path: val } };
    case "container_lab":
      return { target: { kind: "container_lab", id: cleanId, image: val } };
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
