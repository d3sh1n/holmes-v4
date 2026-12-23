//! Dedicated Asset Discovery Agent (decoupled from the Case / GraphReactor testing engine).
//!
//! The agent loops over a bounded set of read-only OSINT/discovery tools (plus optional
//! whitelisted read-only MCP intelligence tools), persists every tool call on the
//! `DiscoveryRun`, enforces runtime observation-backed attribution, and upserts candidate
//! assets into the Program-level `AssetInventory`. It cannot approve assets or perform any
//! web exploitation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use holmes_kernel::{
    AssetConfidence, AssetInventory, AssetKind, AssetLifecycle, AssetRecord, AssetSource,
    AttributionEvidence, DiscoveryAiMode, DiscoveryPolicy, DiscoveryRun, DiscoveryRunProfile,
    DiscoveryRunStatus, DiscoveryStore, DiscoveryToolLogEntry, DiscoveryTriageReport,
    InventoryQuery, LivenessFacts, ReviewFlag, TargetSpec, TriageCampaignRecommendation,
    TriageExpansionLead, TriageNoiseExclusion, TriageShadowEnvPair, TriageSurfaceCluster,
    UpstreamProxyConfig, WordlistTier, asset_priority_score, canonical_asset_id,
    evaluate_asset_gate, format_declared_shell_tools_prompt, is_cloud_storage_bucket,
    is_deterministic_attribution_kind, is_multi_tenant_cloud_lb_host, is_non_prod_env_host,
    load_asset_gate_config, load_external_sources_config, new_asset_record,
    new_discovery_triage_id, normalize_asset_value, putative_prod_counterpart_host, unix_millis,
};
use holmes_runtime::{
    LocalPipelineReport, LocalPipelineRequest, discovery_ct_search_with_proxy,
    discovery_dns_lookup, discovery_dns_lookup_batch, discovery_doh_records,
    discovery_http_probe_batch, discovery_http_probe_with_proxy, discovery_ip_is_public,
    discovery_rdap_lookup_with_proxy, discovery_seeds_allow_host, discovery_subdomain_enum,
    import_external_intel_into_program, inspect_declared_shell_tools, is_reserved_test_domain,
    local_toolchain_status, normalize_discovery_host, run_local_discovery_pipeline, url_asset_host,
};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::mcp::{McpRegistry, McpToolInfo};
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, ToolChoicePolicy, ToolDefinition};
use crate::{AgentError, Result};

const MAX_ASSET_SEARCH_RESULTS: usize = 50;
const MAX_OBSERVED_TITLE_CHARS: usize = 200;
const MAX_BATCH_UPSERT_ASSETS: usize = 50;
const MAX_BATCH_DNS_HOSTS: usize = 50;
const MAX_BATCH_HTTP_URLS: usize = 20;
const MAX_TOOL_RESULT_CHARS: usize = 12_000;
const MAX_PRE_SEED_WILDCARDS: usize = 3;
const MAX_EXPOSED_MCP_TOOLS: usize = 16;
const DEFAULT_DISCOVERY_MAX_TOKENS: u32 = 8_192;
const RETRY_DISCOVERY_MAX_TOKENS: u32 = 16_384;

pub struct DiscoveryAgentOptions {
    /// Optional LLM provider. May be `None` for pure 0-token `DiscoveryAiMode::PipelineOnly` runs.
    pub provider: Option<Arc<dyn LlmProvider>>,
    pub provider_config_id: Option<String>,
    pub model: String,
    pub store: DiscoveryStore,
    /// Platform root directory (`<root>/runtime/{tools,wordlists,configs}`) for managed local tools,
    /// Asset Intercept Gate rules, declared shell CLIs, and external intel credentials.
    pub platform_root: Option<PathBuf>,
    pub program_id: String,
    pub program_name: String,
    pub program_description: String,
    pub run_id: String,
    pub mcp: Option<McpRegistry>,
    pub proxy_cfg: Option<UpstreamProxyConfig>,
}

fn tool_def(name: &str, description: &str, parameters: Value) -> ToolDefinition {
    ToolDefinition {
        name: name.to_string(),
        description: description.to_string(),
        parameters,
    }
}

fn asset_item_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": { "type": "string", "enum": ["domain", "subdomain", "ip", "url"] },
            "value": { "type": "string" },
            "root_domain": { "type": "string" },
            "parent_asset_id": { "type": "string" },
            "confidence": { "type": "string", "enum": ["low", "medium", "high"] },
            "source": { "type": "string" },
            "source_detail": { "type": "string" },
            "source_url": { "type": "string" },
            "notes": { "type": "string" },
            "tags": { "type": "array", "items": { "type": "string" } },
            "attribution": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string" },
                        "summary": { "type": "string" },
                        "source_url": { "type": "string" }
                    },
                    "required": ["kind", "summary"]
                }
            },
            "dns": {
                "type": "object",
                "properties": {
                    "ips": { "type": "array", "items": { "type": "string" } },
                    "cname": { "type": "string" },
                    "txt": { "type": "array", "items": { "type": "string" } },
                    "ns": { "type": "array", "items": { "type": "string" } },
                    "mx": { "type": "array", "items": { "type": "string" } }
                }
            },
            "liveness": {
                "type": "object",
                "properties": {
                    "probed": { "type": "boolean" },
                    "alive": { "type": "boolean" },
                    "status": { "type": "integer" },
                    "title": { "type": "string" },
                    "url": { "type": "string" },
                    "server": { "type": "string" },
                    "redirect_location": { "type": "string" },
                    "checked_at_ms": { "type": "integer" }
                }
            }
        },
        "required": ["kind", "value"]
    })
}

fn finish_tool_definition() -> ToolDefinition {
    tool_def(
        "finish_discovery_run",
        "Finish this discovery run with a concise summary of newly discovered, verified, and unresolved assets.",
        json!({
            "type": "object",
            "properties": { "summary": { "type": "string" } },
            "required": ["summary"]
        }),
    )
}

/// Built-in tool definitions exposed to the Discovery Agent. Deliberately small and read-only
/// except `inventory_upsert_asset` / `inventory_upsert_assets` / `finish_discovery_run`.
pub fn discovery_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        tool_def(
            "list_execution_capabilities",
            "Inspect local managed toolchain readiness (subfinder/dnsx/alterx/tlsx/httpx/naabu/katana/gau), DNS wordlist tiers, operator-declared local CLI tools, external intel sources (ScopeSentry/FOFA/Hunter), and active Asset Intercept Gate rules.",
            json!({ "type": "object", "properties": {} }),
        ),
        tool_def(
            "dispatch_discovery_pipeline",
            "Execute the 0-token local discovery pipeline (subfinder -> dnsx wildcard+wordlist -> alterx -> dnsx public-IP gate -> tlsx -> optional naabu -> httpx -> optional gau/katana/SPA JS chunk harvest -> atomic batch sync into AssetInventory) for one or more authorized root domains. Prefer this over manual subdomain_enum/dns_lookup loops whenever discovering a domain.",
            json!({
                "type": "object",
                "properties": {
                    "domains": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 10 },
                    "wordlist_tier": { "type": "string", "enum": ["off", "quick", "standard", "deep"] },
                    "enable_alterx": { "type": "boolean" },
                    "enable_tlsx": { "type": "boolean" },
                    "enable_port_scan": { "type": "boolean" },
                    "enable_katana": { "type": "boolean" },
                    "enable_gau": { "type": "boolean" },
                    "enable_spa_js_harvest": { "type": "boolean" },
                    "enable_external_intel": { "type": "boolean" }
                },
                "required": ["domains"]
            }),
        ),
        tool_def(
            "query_external_intel",
            "Query a configured read-only spatial search engine (fofa or hunter) and import matching assets through the Asset Intercept Gate directly into AssetInventory.",
            json!({
                "type": "object",
                "properties": {
                    "source": { "type": "string", "enum": ["fofa", "hunter"] },
                    "query": { "type": "string", "description": "Engine query, e.g. domain=\"example.com\" or icp=\"...\"" }
                },
                "required": ["source", "query"]
            }),
        ),
        tool_def(
            "inventory_annotate",
            "Annotate an existing AssetInventory record with tags, priority notes, or a review_flag without re-sending the entire asset payload. Prefer inventory_annotate_batch when annotating 2+ assets.",
            json!({
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string" },
                    "notes": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "review_flag": { "type": "string", "enum": ["new_in_latest_run", "changed_since_review", "stale_offline", "reviewed"] }
                },
                "required": ["asset_id"]
            }),
        ),
        tool_def(
            "inventory_annotate_batch",
            "Batch annotate up to 30 existing AssetInventory records with merged tags, concise red-team triage notes, and optional review_flag in a single tool call.",
            json!({
                "type": "object",
                "properties": {
                    "annotations": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 30,
                        "items": {
                            "type": "object",
                            "properties": {
                                "asset_id": { "type": "string" },
                                "notes": { "type": "string" },
                                "tags": { "type": "array", "items": { "type": "string" } },
                                "review_flag": { "type": "string", "enum": ["new_in_latest_run", "changed_since_review", "stale_offline", "reviewed"] }
                            },
                            "required": ["asset_id"]
                        }
                    }
                },
                "required": ["annotations"]
            }),
        ),
        tool_def(
            "subdomain_enum",
            "Multi-source passive subdomain enumeration for a root domain (aggregates crt.sh + HackerTarget + OTX + URLScan according to policy). Prefer this over ct_search when enumerating a domain.",
            json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000 }
                },
                "required": ["domain"]
            }),
        ),
        tool_def(
            "ct_search",
            "Query Certificate Transparency (crt.sh) for hostnames under a domain. Returns a bounded list of subdomains; do not assume ownership without attribution evidence.",
            json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000 }
                },
                "required": ["domain"]
            }),
        ),
        tool_def(
            "dns_lookup",
            "Resolve A/AAAA records for a hostname (bounded, read-only), and optionally fetch DoH CNAME/TXT/NS/MX records (useful for SPF/verification attribution clues).",
            json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Hostname such as api.example.com" },
                    "include_records": { "type": "boolean", "description": "Also query DoH for CNAME/TXT/NS/MX records" }
                },
                "required": ["host"]
            }),
        ),
        tool_def(
            "dns_lookup_batch",
            "Resolve A/AAAA (and optional DoH CNAME/TXT/NS/MX) for up to 50 hostnames in a single tool call using bounded concurrency.",
            json!({
                "type": "object",
                "properties": {
                    "hosts": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": 50
                    },
                    "include_records": { "type": "boolean" }
                },
                "required": ["hosts"]
            }),
        ),
        tool_def(
            "rdap_lookup",
            "Look up RDAP registration data for a domain (follows official HTTPS TLD redirects safely) and distinguishes registrant orgs from registrars.",
            json!({
                "type": "object",
                "properties": { "domain": { "type": "string" } },
                "required": ["domain"]
            }),
        ),
        tool_def(
            "http_probe",
            "Read-only GET liveness probe of an http(s) URL (follows up to 2 safe same-host redirects, public IP only, reads first 64 KiB for title/server/redirect). Returns status, alive, title, server, redirect_location.",
            json!({
                "type": "object",
                "properties": { "url": { "type": "string" } },
                "required": ["url"]
            }),
        ),
        tool_def(
            "http_probe_batch",
            "Read-only GET liveness probe for up to 20 http(s) URLs in a single tool call using bounded concurrency.",
            json!({
                "type": "object",
                "properties": {
                    "urls": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": 20
                    }
                },
                "required": ["urls"]
            }),
        ),
        tool_def(
            "inventory_upsert_asset",
            "Create or enrich one asset in the Program AssetInventory. Never approves Scope. Deterministic attribution kinds (rdap_org, rdap, certificate, certificate_transparency, ct, icp, asn, whois, dns_zone) MUST be backed by a real tool observation from this run to obtain lifecycle=verified and confidence=high; unbacked claims are automatically downgraded to verifying/medium.",
            asset_item_schema(),
        ),
        tool_def(
            "inventory_upsert_assets",
            "Batch create or enrich up to 50 assets in the Program AssetInventory in a single tool call. Enforces the same seed scope and runtime observation-backed attribution gate as inventory_upsert_asset.",
            json!({
                "type": "object",
                "properties": {
                    "assets": {
                        "type": "array",
                        "items": asset_item_schema(),
                        "minItems": 1,
                        "maxItems": 50
                    }
                },
                "required": ["assets"]
            }),
        ),
        tool_def(
            "inventory_search",
            "Query the Program AssetInventory with full tactical filters and compact red-team cards (default sort_by='priority' so alive portals, SPA APIs, non-prod twins, and high-signal leads rank first).",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Substring across host, title, server, tech, endpoints, tags, notes, or IP" },
                    "kind": { "type": "string", "enum": ["domain", "subdomain", "ip", "url"] },
                    "lifecycle": { "type": "string", "enum": ["discovered", "verifying", "verified", "approved", "rejected", "archived"] },
                    "review_flag": { "type": "string", "enum": ["new_in_latest_run", "changed_since_review", "stale_offline", "reviewed"] },
                    "alive_only": { "type": "boolean" },
                    "has_endpoints_only": { "type": "boolean" },
                    "resolved_only": { "type": "boolean" },
                    "root_domain": { "type": "string" },
                    "tag": { "type": "string", "description": "Exact tag or comma-separated OR list (e.g. 'non_prod_env' or 'takeover_lead,bucket_404_takeover_lead')" },
                    "exclude_tag": { "type": "string", "description": "Exclude exact tag(s), e.g. 'cloud_bucket'" },
                    "sort_by": { "type": "string", "enum": ["priority", "endpoints", "last_seen", "value"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        ),
        finish_tool_definition(),
    ]
}

fn sanitize_tool_segment(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if out.len() > 24 {
        out.truncate(24);
    }
    if out.is_empty() {
        out.push_str("tool");
    }
    out
}

fn is_readonly_discovery_mcp_tool(info: &McpToolInfo) -> bool {
    let srv = info.server.to_ascii_lowercase();
    let name = info.name.to_ascii_lowercase();
    let blocked_servers = [
        "chrome-hook",
        "browser",
        "playwright",
        "shell",
        "terminal",
        "sandbox",
        "nuclei",
        "sqlmap",
    ];
    if blocked_servers.iter().any(|b| srv.contains(b)) {
        return false;
    }
    if name.starts_with("browser_") {
        return false;
    }
    let blocked_keywords = [
        "click", "type", "write", "delete", "remove", "create", "update", "exec", "shell", "run_",
        "upload", "eval", "exploit", "attack", "fuzz", "login", "auth", "submit", "post_", "put_",
        "patch_", "send_", "kill", "close", "open_", "launch", "install", "persist", "navigate",
        "cookie", "storage", "press", "replay", "modify", "set_",
    ];
    !blocked_keywords.iter().any(|kw| name.contains(kw))
}

async fn collect_readonly_mcp_tools(
    mcp: &McpRegistry,
) -> (Vec<ToolDefinition>, HashMap<String, (String, String)>) {
    let mut defs = Vec::new();
    let mut routing = HashMap::new();
    let all = mcp.all_tools().await;
    for info in all {
        if defs.len() >= MAX_EXPOSED_MCP_TOOLS {
            break;
        }
        if !is_readonly_discovery_mcp_tool(&info) {
            continue;
        }
        let mut exposed = format!(
            "mcp__{}__{}",
            sanitize_tool_segment(&info.server),
            sanitize_tool_segment(&info.name)
        );
        let mut suffix = 2u32;
        while routing.contains_key(&exposed) {
            exposed = format!(
                "mcp__{}__{}_{}",
                sanitize_tool_segment(&info.server),
                sanitize_tool_segment(&info.name),
                suffix
            );
            suffix += 1;
        }
        let desc = if info.description.trim().is_empty() {
            format!(
                "Read-only external OSINT MCP tool '{}/{}'.",
                info.server, info.name
            )
        } else {
            format!(
                "[MCP {}/{}] {}",
                info.server,
                info.name,
                info.description.chars().take(360).collect::<String>()
            )
        };
        defs.push(tool_def(&exposed, &desc, info.input_schema.clone()));
        routing.insert(exposed, (info.server, info.name));
    }
    (defs, routing)
}

fn system_prompt(mcp_tool_names: &[String], declared_shell_block: &str) -> String {
    let mut lines = vec![
        "You are the Holmes Asset Discovery Commander. Your job is strategic asset discovery, cross-domain attribution, and delta review for a Program: orchestrate 0-token local tool pipelines, verify attribution evidence, and curate the Program AssetInventory.".to_string(),
        "Operating rules:".to_string(),
        "1. Prefer dispatch_discovery_pipeline for bulk domain discovery (it runs subfinder/dnsx/alterx/tlsx/httpx/naabu/katana/gau/SPA JS chunk harvesting at 0 LLM tokens and syncs directly into AssetInventory). Reserve manual batch tools for targeted follow-ups.".to_string(),
        "2. Strictly read-only reconnaissance only. Never perform vulnerability exploitation, brute-force logins, or mutating HTTP requests. Asset Intercept Gate rules (default blocking .gov/.gov.cn/.edu/.edu.cn and private/IMDS IPs) are enforced automatically.".to_string(),
        "3. Attribution gate: deterministic kinds (rdap_org, rdap, certificate_transparency, ct, certificate, icp, asn, whois, dns_zone) ONLY grant lifecycle=verified / confidence=high when backed by a real tool observation from this run. Never confuse a domain registrar with the registrant organization.".to_string(),
        "4. For an Organization seed given as a brand or Chinese short name without explicit domain aliases: inspect list_execution_capabilities first, leverage configured query_external_intel (FOFA/Hunter) or mcp__* OSINT tools if available, then corroborate candidate domains via dns_lookup_batch(include_records=true) / rdap_lookup and dispatch_discovery_pipeline. Note: .cn TLD RDAP frequently returns HTTP 404 — prefer dns_lookup_batch(include_records=true) for NS/TXT corroboration on .cn domains.".to_string(),
        "5. Never waste turns manually copying pipeline assets into inventory_upsert_assets — dispatch_discovery_pipeline already persists them atomically. When triaging post-pipeline results: (a) use inventory_search with alive_only=true, exclude_tag='cloud_bucket', sort_by='priority' instead of blind searches; (b) use inventory_annotate_batch to tag/annotate multiple key portals, non-prod shadow twins, and high-value gateways in ONE call; (c) recognize root domains with many private/CGNAT IPs and 0 public alive hosts as internal VPC zones (valuable as SSRF internal targets, NOT external web apps); (d) follow corroborated cross-domain SAN/CNAME leads (depth <= 1) with wordlist_tier='off' first.".to_string(),
        "6. End the run by calling finish_discovery_run with a concise red-team executive summary using the exact latest inventory stats (new/total assets, verified cross-domain roots, top P0/P1 attack surfaces, non-prod shadow pairs, third-party/VPC exclusions, and unresolved leads).".to_string(),
        "Reply with at most a few sentences before tool calls; do not output long essays.".to_string(),
    ];
    if !declared_shell_block.is_empty() {
        lines.push(declared_shell_block.to_string());
    }
    if !mcp_tool_names.is_empty() {
        lines.push(format!(
            "Additional read-only MCP intelligence tools available in this run: {}",
            mcp_tool_names.join(", ")
        ));
    }
    lines.join("\n")
}

fn compact_asset_card(a: &AssetRecord) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".into(), json!(a.id));
    obj.insert("kind".into(), json!(a.kind));
    obj.insert("value".into(), json!(a.value));
    if let Some(ref rd) = a.root_domain {
        obj.insert("root_domain".into(), json!(rd));
    }
    obj.insert("lifecycle".into(), json!(a.lifecycle));
    if a.liveness.probed {
        obj.insert("alive".into(), json!(a.liveness.alive));
        if let Some(st) = a.liveness.status {
            obj.insert("status".into(), json!(st));
        }
        if let Some(ref t) = a.liveness.title {
            obj.insert("title".into(), json!(truncate_chars(t, 120)));
        }
        if let Some(ref s) = a.liveness.server {
            obj.insert("server".into(), json!(s));
        }
    }
    if !a.tech.is_empty() {
        obj.insert(
            "tech".into(),
            json!(a.tech.iter().take(6).collect::<Vec<_>>()),
        );
    }
    if let Some(ref w) = a.waf_or_cdn {
        obj.insert("waf_or_cdn".into(), json!(w));
    }
    if !a.open_ports.is_empty() {
        obj.insert(
            "open_ports".into(),
            json!(a.open_ports.iter().take(8).collect::<Vec<_>>()),
        );
    }
    if let Some(ref cname) = a.dns.cname {
        obj.insert("cname".into(), json!(cname));
    }
    if !a.dns.ips.is_empty() {
        obj.insert("ips_count".into(), json!(a.dns.ips.len()));
    }
    if !a.tags.is_empty() {
        obj.insert("tags".into(), json!(a.tags));
    }
    if !a.discovered_endpoints.is_empty() {
        obj.insert(
            "endpoints_count".into(),
            json!(a.discovered_endpoints.len()),
        );
        obj.insert(
            "top_endpoints".into(),
            json!(a.discovered_endpoints.iter().take(6).collect::<Vec<_>>()),
        );
    }
    if let Some(ref n) = a.notes {
        obj.insert("notes".into(), json!(truncate_chars(n, 160)));
    }
    Value::Object(obj)
}

/// Build a token-efficient red-team digest of a `LocalPipelineReport` + current `AssetInventory`.
/// Intentionally omits raw 1,000-ID arrays (`created_ids`, `updated_ids`) that previously bloated
/// Turn 1/3 prompts by 25k+ tokens and truncated critical summary fields mid-JSON.
fn build_pipeline_digest(report: &LocalPipelineReport, inv: &AssetInventory) -> Value {
    let mut ranked: Vec<&AssetRecord> = inv
        .assets
        .values()
        .filter(|a| {
            !matches!(
                a.lifecycle,
                AssetLifecycle::Rejected | AssetLifecycle::Archived
            )
        })
        .collect();
    ranked.sort_by(|a, b| {
        asset_priority_score(b)
            .cmp(&asset_priority_score(a))
            .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
            .then_with(|| a.value.cmp(&b.value))
    });
    let top_priority: Vec<Value> = ranked
        .iter()
        .take(20)
        .map(|a| compact_asset_card(a))
        .collect();

    let mut delta_cards: Vec<Value> = Vec::new();
    let mut seen_delta = BTreeSet::new();
    for id in report
        .diff
        .newly_alive_ids
        .iter()
        .chain(report.diff.changed_asset_ids.iter())
        .chain(report.diff.new_asset_ids.iter())
    {
        if delta_cards.len() >= 15 {
            break;
        }
        if seen_delta.insert(id.as_str())
            && let Some(a) = inv.assets.get(id)
        {
            delta_cards.push(compact_asset_card(a));
        }
    }

    json!({
        "job_id": report.job_id,
        "tools_used": report.tools_used,
        "stages": report.stages,
        "delta_counts": {
            "created": report.batch_outcome.created_ids.len(),
            "updated": report.batch_outcome.updated_ids.len(),
            "newly_alive": report.diff.newly_alive_ids.len(),
            "high_signal_changes": report.diff.high_signal_changes,
            "went_offline": report.diff.went_offline_ids.len(),
            "blocked_by_gate": report.blocked_by_gate_count,
            "wildcard_filtered": report.wildcard_filtered_count,
            "private_ip_filtered": report.private_ip_filtered_count,
            "shared_cdn_cert_filtered": report.shared_cdn_cert_filtered_count,
        },
        "inventory_stats": inv.stats(),
        "candidate_cross_domain_roots": report.candidate_cross_domain_roots,
        "top_priority_assets": top_priority,
        "top_delta_assets": delta_cards,
    })
}

fn seed_prompt(
    program_name: &str,
    program_description: &str,
    run: &DiscoveryRun,
    seed_snapshot: &str,
    pre_seed_summary: Option<&Value>,
    post_pipeline_mode: bool,
) -> String {
    let pre_seed_block = match pre_seed_summary {
        Some(v) => format!(
            "\n\n{}:\n{}",
            if post_pipeline_mode {
                "Completed 0-token local pipeline tactical digest (all assets already synced into AssetInventory)"
            } else {
                "Pre-collected deterministic OSINT (0-token step 0; already recorded in observation ledger)"
            },
            serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into())
        ),
        None => String::new(),
    };
    let closing_instruction = if post_pipeline_mode {
        "Post-pipeline Red-Team Curation Mode: the 0-token local pipeline has ALREADY persisted assets and live fingerprints above. Do NOT re-run discovery on already-enumerated seeds. Focus your bounded tool budget on: (1) verifying corroborated cross-domain leads (prefer dns_lookup_batch(include_records=true) over RDAP on .cn domains; use wordlist_tier='off' when dispatching follow-up pipeline jobs), (2) distinguishing internal VPC/CGNAT zones & third-party tenants from real public attack surface, (3) batch-annotating top portals/non-prod shadow twins/gateways via inventory_annotate_batch, and (4) calling finish_discovery_run with exact latest inventory counts."
    } else {
        "Begin discovery. Prefer dispatch_discovery_pipeline / batch tools (dns_lookup_batch, http_probe_batch, inventory_upsert_assets, inventory_annotate_batch) and call finish_discovery_run when complete."
    };
    format!(
        "Program: {program_name} ({})\nDescription: {program_description}\n\nDiscovery run: {}\nPolicy: allow_dns_enum={}, allow_ct_search={}, allow_alt_sources={}, allow_rdap_lookup={}, allow_http_probe={}, allow_mcp_tools={}, max_tool_calls={}, max_subdomains_per_run={}, max_assets_per_run={}\n\nAuthorized discovery seeds (JSON):\n{}\n\nTop-priority inventory snapshot (JSON):\n{}{}\n\n{closing_instruction}",
        run.program_id,
        run.id,
        run.policy.allow_dns_enum,
        run.policy.allow_ct_search,
        run.policy.allow_alt_sources,
        run.policy.allow_rdap_lookup,
        run.policy.allow_http_probe,
        run.policy.allow_mcp_tools,
        run.policy.max_tool_calls,
        run.policy.max_subdomains_per_run,
        run.policy.max_assets_per_run,
        serde_json::to_string_pretty(&run.seeds).unwrap_or_else(|_| "[]".into()),
        seed_snapshot,
        pre_seed_block,
    )
}

fn parse_kind(raw: &str) -> Option<AssetKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "domain" => Some(AssetKind::Domain),
        "subdomain" => Some(AssetKind::Subdomain),
        "ip" => Some(AssetKind::Ip),
        "url" => Some(AssetKind::Url),
        _ => None,
    }
}

fn parse_confidence(raw: Option<&str>) -> AssetConfidence {
    match raw.unwrap_or("medium").trim().to_ascii_lowercase().as_str() {
        "high" => AssetConfidence::High,
        "low" => AssetConfidence::Low,
        _ => AssetConfidence::Medium,
    }
}

fn cap_confidence(conf: AssetConfidence, allow_high: bool) -> AssetConfidence {
    if allow_high {
        conf
    } else {
        match conf {
            AssetConfidence::High => AssetConfidence::Medium,
            other => other,
        }
    }
}

fn record_host_and_scope(
    run: &DiscoveryRun,
    kind: AssetKind,
    value: &str,
) -> std::result::Result<(), String> {
    match kind {
        AssetKind::Domain | AssetKind::Subdomain => {
            if !discovery_seeds_allow_host(&run.seeds, value) {
                return Err(format!(
                    "host '{value}' is not covered by this discovery run's seed targets"
                ));
            }
        }
        AssetKind::Url => {
            let host = url_asset_host(value).ok_or_else(|| "URL asset has no host".to_string())?;
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !run
                    .seeds
                    .iter()
                    .any(|s| matches!(s, TargetSpec::Organization { .. }))
                {
                    return Err(
                        "IP URL assets require an Organization seed; wildcard-only runs are DNS/domain scoped"
                            .to_string(),
                    );
                }
                if !discovery_ip_is_public(ip) {
                    return Err(format!("URL host IP '{ip}' is not a public address"));
                }
            } else if !discovery_seeds_allow_host(&run.seeds, &host) {
                return Err(format!(
                    "URL host '{host}' is not covered by this discovery run's seed targets"
                ));
            }
        }
        AssetKind::Ip => {
            if !run
                .seeds
                .iter()
                .any(|s| matches!(s, TargetSpec::Organization { .. }))
            {
                return Err(
                    "IP assets require an Organization seed; wildcard-only runs are DNS/domain scoped"
                        .to_string(),
                );
            }
            let ip: IpAddr = value
                .parse()
                .map_err(|_| format!("invalid IP asset '{value}'"))?;
            if !discovery_ip_is_public(ip) {
                return Err(format!("IP asset '{ip}' is not a public address"));
            }
        }
    }
    Ok(())
}

fn derive_root_domain(seeds: &[TargetSpec], host: &str) -> Option<String> {
    let host_lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
    for seed in seeds {
        if let TargetSpec::DomainWildcard { pattern, .. } = seed
            && let Some(base) = pattern.trim().strip_prefix("*.")
        {
            let base_lc = base.trim_end_matches('.').to_ascii_lowercase();
            if host_lc == base_lc || host_lc.ends_with(&format!(".{base_lc}")) {
                return Some(base_lc);
            }
        }
    }
    None
}

fn host_and_parents(host: &str) -> Vec<String> {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for start in 0..=(labels.len() - 2) {
        out.push(labels[start..].join("."));
    }
    out
}

fn host_covered_by_wildcard_seed(seeds: &[TargetSpec], host: &str) -> bool {
    let wildcards: Vec<TargetSpec> = seeds
        .iter()
        .filter(|s| matches!(s, TargetSpec::DomainWildcard { .. }))
        .cloned()
        .collect();
    !wildcards.is_empty() && discovery_seeds_allow_host(&wildcards, host)
}

fn observation_hash(tag: &str, payload: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag.as_bytes());
    hasher.update(b":");
    hasher.update(payload.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    let mut iter = raw.chars();
    let prefix: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{prefix}... [truncated]")
    } else {
        prefix
    }
}

/// Merge an AI-generated triage note with any existing operator note without ever overwriting
/// manual operator text:
/// - Empty or pure `[AI]` existing note -> replaced cleanly with `[AI] <incoming>`.
/// - Existing operator text -> preserves operator text verbatim and refreshes the trailing
///   `\n[AI] ...` section (capped at `max_chars`).
fn merge_ai_triage_note(existing: Option<&str>, incoming: &str, max_chars: usize) -> String {
    let clean_in = incoming
        .trim()
        .trim_start_matches("[AI]")
        .trim()
        .chars()
        .take(max_chars.min(1200))
        .collect::<String>();
    if clean_in.is_empty() {
        return existing
            .unwrap_or("")
            .trim()
            .chars()
            .take(max_chars)
            .collect();
    }
    let ai_line = format!("[AI] {clean_in}");
    let Some(prev_raw) = existing.map(str::trim).filter(|s| !s.is_empty()) else {
        return ai_line;
    };
    if prev_raw.starts_with("[AI]") {
        return ai_line;
    }
    let operator_part = if let Some(idx) = prev_raw.find("\n[AI]") {
        prev_raw[..idx].trim_end()
    } else {
        prev_raw
    };
    if operator_part.is_empty() {
        ai_line
    } else {
        format!("{operator_part}\n{ai_line}")
            .chars()
            .take(max_chars)
            .collect()
    }
}

fn lead_detail_cites_multi_tenant_lb(detail: &str) -> bool {
    detail.split_whitespace().any(|tok| {
        let host = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-');
        host.contains('.') && is_multi_tenant_cloud_lb_host(host)
    })
}

#[derive(Clone, Debug)]
struct RdapObservation {
    hash: String,
    has_registrant_or_entity: bool,
}

#[derive(Clone, Debug)]
struct McpObservation {
    hash: String,
    text_lc: String,
}

/// Per-run in-memory counters and runtime observation ledger (for anti-spoofing attribution checks).
#[derive(Default)]
struct RunCounters {
    assets_recorded: u32,
    subdomains_recorded: u32,
    pipeline_jobs_dispatched: u32,
    finished: bool,
    summary: Option<String>,
    observed_rdap: BTreeMap<String, RdapObservation>,
    observed_ct: BTreeMap<String, String>,
    observed_dns: BTreeMap<String, String>,
    observed_ips: BTreeMap<String, String>,
    observed_http: BTreeMap<String, String>,
    observed_mcp: Vec<McpObservation>,
}

impl RunCounters {
    fn matching_mcp_hash(&self, tokens: &[String]) -> Option<String> {
        for obs in &self.observed_mcp {
            if tokens
                .iter()
                .any(|t| !t.is_empty() && obs.text_lc.contains(t.as_str()))
            {
                return Some(obs.hash.clone());
            }
        }
        None
    }

    fn verify_deterministic_evidence(
        &self,
        run: &DiscoveryRun,
        kind: AssetKind,
        value: &str,
        ev_kind: &str,
    ) -> Option<String> {
        let ev_lc = ev_kind.trim().to_ascii_lowercase();
        if ev_lc == "operator" {
            // Operator attribution can never be self-claimed by the Discovery Agent.
            return None;
        }
        let subject_host = match kind {
            AssetKind::Domain | AssetKind::Subdomain => Some(value.to_string()),
            AssetKind::Url => url_asset_host(value).filter(|h| h.parse::<IpAddr>().is_err()),
            AssetKind::Ip => None,
        };
        let host_chain: Vec<String> = subject_host
            .as_deref()
            .map(host_and_parents)
            .unwrap_or_default();
        let search_tokens: Vec<String> = if !host_chain.is_empty() {
            host_chain.clone()
        } else {
            vec![value.to_ascii_lowercase()]
        };
        let wildcard_covered = subject_host
            .as_deref()
            .is_some_and(|h| host_covered_by_wildcard_seed(&run.seeds, h));

        match ev_lc.as_str() {
            "rdap" | "rdap_org" | "whois" => {
                for candidate in &host_chain {
                    if let Some(obs) = self.observed_rdap.get(candidate)
                        && (obs.has_registrant_or_entity || wildcard_covered)
                    {
                        return Some(obs.hash.clone());
                    }
                }
                self.matching_mcp_hash(&search_tokens)
            }
            "ct" | "certificate_transparency" | "certificate" => {
                if let Some(h) = subject_host.as_deref()
                    && let Some(hash) = self.observed_ct.get(h)
                {
                    return Some(hash.clone());
                }
                self.matching_mcp_hash(&search_tokens)
            }
            "dns_zone" => {
                for candidate in &host_chain {
                    if let Some(hash) = self.observed_dns.get(candidate) {
                        return Some(hash.clone());
                    }
                }
                if kind == AssetKind::Ip
                    && let Some(hash) = self.observed_ips.get(value)
                {
                    return Some(hash.clone());
                }
                self.matching_mcp_hash(&search_tokens)
            }
            "icp" | "asn" => {
                if let Some(hash) = self.matching_mcp_hash(&search_tokens) {
                    return Some(hash);
                }
                for candidate in &host_chain {
                    if let Some(obs) = self.observed_rdap.get(candidate)
                        && obs.has_registrant_or_entity
                    {
                        return Some(obs.hash.clone());
                    }
                }
                let seed_has_icp = run.seeds.iter().any(|s| {
                    matches!(
                        s,
                        TargetSpec::Organization {
                            icp_or_asn: Some(v),
                            ..
                        } if !v.trim().is_empty()
                    )
                });
                if seed_has_icp {
                    if let Some(h) = subject_host.as_deref() {
                        if let Some(hash) = self
                            .observed_ct
                            .get(h)
                            .or_else(|| self.observed_dns.get(h))
                            .or_else(|| self.observed_http.get(h))
                        {
                            return Some(hash.clone());
                        }
                    } else if let Some(hash) = self.observed_ips.get(value) {
                        return Some(hash.clone());
                    }
                }
                None
            }
            _ => None,
        }
    }
}

fn upsert_one_asset(
    opts: &DiscoveryAgentOptions,
    run: &DiscoveryRun,
    counters: &mut RunCounters,
    args: &Value,
) -> std::result::Result<Value, String> {
    if counters.assets_recorded >= run.policy.max_assets_per_run {
        return Err(format!(
            "per-run max_assets_per_run ({}) reached; call finish_discovery_run",
            run.policy.max_assets_per_run
        ));
    }
    let kind_raw = args
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "asset requires 'kind'".to_string())?;
    let kind = parse_kind(kind_raw).ok_or_else(|| format!("unknown asset kind '{kind_raw}'"))?;
    let value_raw = args
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| "asset requires 'value'".to_string())?;
    let value = normalize_asset_value(kind, value_raw).map_err(|e| e.to_string())?;
    record_host_and_scope(run, kind, &value)?;

    let gate_cfg = opts
        .platform_root
        .as_deref()
        .and_then(|root| load_asset_gate_config(root).ok())
        .unwrap_or_default();
    let cand_ips: Vec<String> = args
        .get("dns")
        .and_then(|d| d.get("ips"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let cand_url = args
        .get("liveness")
        .and_then(|l| l.get("url"))
        .and_then(Value::as_str);
    let gate_decision =
        evaluate_asset_gate(&gate_cfg.rules, &[], kind, &value, &cand_ips, cand_url);
    if !gate_decision.allowed {
        return Err(gate_decision
            .reason
            .unwrap_or_else(|| format!("asset '{value}' blocked by Asset Intercept Gate")));
    }

    if kind == AssetKind::Subdomain
        && counters.subdomains_recorded >= run.policy.max_subdomains_per_run
    {
        return Err(format!(
            "per-run max_subdomains_per_run ({}) reached",
            run.policy.max_subdomains_per_run
        ));
    }

    let requested_conf = parse_confidence(args.get("confidence").and_then(Value::as_str));
    let mut attribution: Vec<AttributionEvidence> = Vec::new();
    let mut backed_deterministic = false;
    let mut downgrade_reasons: Vec<String> = Vec::new();

    if let Some(arr) = args.get("attribution").and_then(Value::as_array) {
        for item in arr.iter().take(32) {
            let ev_kind = item
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let summary = item
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if ev_kind.is_empty() || summary.is_empty() {
                return Err("attribution items require non-empty 'kind' and 'summary'".into());
            }
            let mut artifact_hashes = BTreeSet::new();
            let final_kind = if is_deterministic_attribution_kind(&ev_kind) {
                if let Some(hash) =
                    counters.verify_deterministic_evidence(run, kind, &value, &ev_kind)
                {
                    artifact_hashes.insert(hash);
                    backed_deterministic = true;
                    ev_kind
                } else {
                    let lc = ev_kind.to_ascii_lowercase();
                    downgrade_reasons.push(format!(
                        "claimed deterministic attribution '{ev_kind}' lacks a matching runtime tool observation for '{value}'"
                    ));
                    format!("unverified_{lc}")
                }
            } else {
                ev_kind
            };
            attribution.push(AttributionEvidence {
                kind: final_kind,
                summary: summary.chars().take(2000).collect(),
                source_url: item
                    .get("source_url")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                artifact_hashes,
            });
        }
    }

    // Preserve deterministic status if the existing record in inventory already holds verified
    // deterministic evidence (e.g., when enriching with HTTP probe facts in a later step).
    let canonical_id = canonical_asset_id(&opts.program_id, kind, &value);
    let existing_deterministic = opts
        .store
        .load_inventory(&opts.program_id)
        .ok()
        .and_then(|inv| inv.assets.get(&canonical_id).cloned())
        .is_some_and(|existing| existing.has_deterministic_attribution());

    let effective_deterministic = backed_deterministic || existing_deterministic;
    let confidence = cap_confidence(requested_conf, effective_deterministic);
    let downgraded = !downgrade_reasons.is_empty() && !effective_deterministic;

    let mut record =
        new_asset_record(&opts.program_id, kind, &value, confidence).map_err(|e| e.to_string())?;
    record.attribution = attribution;
    record.lifecycle = if effective_deterministic {
        AssetLifecycle::Verified
    } else {
        AssetLifecycle::Verifying
    };
    let source = args
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("discovery_agent")
        .to_string();
    record.sources.push(AssetSource {
        source,
        detail: args
            .get("source_detail")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(500)
            .collect(),
        url: args
            .get("source_url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    });
    if let Some(root) = args.get("root_domain").and_then(Value::as_str) {
        record.root_domain =
            Some(normalize_asset_value(AssetKind::Domain, root).map_err(|e| e.to_string())?);
    } else if kind == AssetKind::Url {
        if let Some(h) = url_asset_host(&value)
            && h.parse::<IpAddr>().is_err()
        {
            record.root_domain = derive_root_domain(&run.seeds, &h);
        }
    } else if matches!(kind, AssetKind::Domain | AssetKind::Subdomain) {
        record.root_domain = derive_root_domain(&run.seeds, &value);
    }
    record.parent_asset_id = args
        .get("parent_asset_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    record.notes = args
        .get("notes")
        .and_then(Value::as_str)
        .map(|s| s.chars().take(4000).collect());
    if let Some(tags) = args.get("tags").and_then(Value::as_array) {
        for t in tags.iter().filter_map(Value::as_str).take(32) {
            let t = t.trim();
            if !t.is_empty() && t.len() <= 64 {
                record.tags.insert(t.to_string());
            }
        }
    }
    if let Some(dns) = args.get("dns") {
        if let Some(ips) = dns.get("ips").and_then(Value::as_array) {
            for ip in ips.iter().filter_map(Value::as_str).take(64) {
                if let Ok(parsed) = ip.parse::<IpAddr>() {
                    record.dns.ips.push(parsed.to_string());
                }
            }
        }
        record.dns.cname = dns
            .get("cname")
            .and_then(Value::as_str)
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(txts) = dns.get("txt").and_then(Value::as_array) {
            for t in txts.iter().filter_map(Value::as_str).take(32) {
                let s = t.trim();
                if !s.is_empty() && s.len() <= 512 {
                    record.dns.txt.push(s.to_string());
                }
            }
        }
        if let Some(nss) = dns.get("ns").and_then(Value::as_array) {
            for n in nss.iter().filter_map(Value::as_str).take(32) {
                let s = n.trim().trim_end_matches('.').to_ascii_lowercase();
                if !s.is_empty() && s.len() <= 253 {
                    record.dns.ns.push(s);
                }
            }
        }
        if let Some(mxs) = dns.get("mx").and_then(Value::as_array) {
            for m in mxs.iter().filter_map(Value::as_str).take(32) {
                let s = m.trim().trim_end_matches('.').to_ascii_lowercase();
                if !s.is_empty() && s.len() <= 253 {
                    record.dns.mx.push(s);
                }
            }
        }
    }
    if let Some(liveness) = args.get("liveness") {
        let probed = liveness
            .get("probed")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        record.liveness = LivenessFacts {
            probed,
            alive: liveness
                .get("alive")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            status: liveness
                .get("status")
                .and_then(Value::as_u64)
                .map(|s| s as u16),
            title: liveness
                .get("title")
                .and_then(Value::as_str)
                .map(|s| s.chars().take(MAX_OBSERVED_TITLE_CHARS).collect()),
            url: liveness
                .get("url")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            server: liveness
                .get("server")
                .and_then(Value::as_str)
                .map(|s| s.chars().take(120).collect()),
            redirect_location: liveness
                .get("redirect_location")
                .and_then(Value::as_str)
                .map(|s| s.chars().take(300).collect()),
            checked_at_ms: liveness
                .get("checked_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or_else(unix_millis),
        };
    }
    record.discovered_by_run_id = Some(run.id.clone());
    let outcome = opts.store.upsert_asset(record).map_err(|e| e.to_string())?;
    if outcome.created {
        counters.assets_recorded = counters.assets_recorded.saturating_add(1);
        if kind == AssetKind::Subdomain {
            counters.subdomains_recorded = counters.subdomains_recorded.saturating_add(1);
        }
    }
    let mut out = json!({
        "created": outcome.created,
        "asset": outcome.record,
    });
    if downgraded {
        out["attribution_downgraded"] = json!(true);
        out["downgrade_reasons"] = json!(downgrade_reasons);
    }
    Ok(out)
}

async fn execute_tool(
    opts: &DiscoveryAgentOptions,
    run: &DiscoveryRun,
    counters: &mut RunCounters,
    mcp_routing: &HashMap<String, (String, String)>,
    tool_name: &str,
    args: &Value,
) -> std::result::Result<(Value, bool), String> {
    if let Some((server, orig_tool)) = mcp_routing.get(tool_name) {
        if !run.policy.allow_mcp_tools {
            return Err("MCP discovery tools are disabled by DiscoveryPolicy".into());
        }
        let Some(mcp) = opts.mcp.as_ref() else {
            return Err("MCP registry is unavailable".into());
        };
        let timeout = Duration::from_millis(run.policy.source_timeout_ms.clamp(2_000, 60_000));
        let raw = tokio::time::timeout(timeout, mcp.call(server, orig_tool, args.clone()))
            .await
            .map_err(|_| format!("MCP tool '{server}/{orig_tool}' timed out"))?
            .map_err(|e| format!("MCP tool '{server}/{orig_tool}' failed: {e}"))?;
        let text = raw.to_string();
        let hash = observation_hash(&format!("mcp:{server}:{orig_tool}"), &text);
        counters.observed_mcp.push(McpObservation {
            hash: hash.clone(),
            text_lc: text.to_ascii_lowercase(),
        });
        return Ok((
            json!({
                "mcp_server": server,
                "mcp_tool": orig_tool,
                "observation_hash": hash,
                "result": raw,
            }),
            true,
        ));
    }

    match tool_name {
        "list_execution_capabilities" => {
            let Some(root) = opts.platform_root.as_deref() else {
                return Ok((
                    json!({
                        "managed_toolchain_configured": false,
                        "note": "platform_root unavailable; using native Rust discovery tools only"
                    }),
                    true,
                ));
            };
            let status = local_toolchain_status(root);
            let ext = load_external_sources_config(root)
                .map(|c| c.redacted_view())
                .ok();
            let gate = load_asset_gate_config(root).unwrap_or_default();
            Ok((
                json!({
                    "managed_toolchain_configured": true,
                    "toolchain": status,
                    "external_sources": ext,
                    "asset_gate_rules_enabled": gate.rules.iter().filter(|r| r.enabled).count(),
                }),
                true,
            ))
        }
        "dispatch_discovery_pipeline" => {
            let Some(root) = opts.platform_root.clone() else {
                return Err(
                    "dispatch_discovery_pipeline requires platform_root to be configured".into(),
                );
            };
            if counters.pipeline_jobs_dispatched >= run.policy.max_pipeline_jobs {
                return Err(format!(
                    "max_pipeline_jobs ({}) reached for this run; review results and call finish_discovery_run",
                    run.policy.max_pipeline_jobs
                ));
            }
            let domains: Vec<String> = args
                .get("domains")
                .and_then(Value::as_array)
                .ok_or_else(|| "dispatch_discovery_pipeline requires array 'domains'".to_string())?
                .iter()
                .filter_map(Value::as_str)
                .take(10)
                .map(ToOwned::to_owned)
                .collect();
            if domains.is_empty() {
                return Err("dispatch_discovery_pipeline 'domains' cannot be empty".into());
            }
            let mut pol = run.policy.clone();
            // Cross-domain follow-up jobs dispatched by the AI default to `wordlist_tier = off`
            // (fast passive enum + alterx + DNS/TLS/HTTP first) unless explicitly overridden, so
            // VPC/ALB sibling zones do not burn 3-4 minutes on sequential DNS brute-forcing.
            pol.wordlist_tier = match args.get("wordlist_tier").and_then(Value::as_str) {
                Some(wt) => match wt.trim().to_ascii_lowercase().as_str() {
                    "quick" => WordlistTier::Quick,
                    "standard" => WordlistTier::Standard,
                    "deep" => WordlistTier::Deep,
                    _ => WordlistTier::Off,
                },
                None => WordlistTier::Off,
            };
            if let Some(b) = args.get("enable_alterx").and_then(Value::as_bool) {
                pol.enable_alterx = b;
            }
            if let Some(b) = args.get("enable_tlsx").and_then(Value::as_bool) {
                pol.enable_tlsx = b;
            }
            if let Some(b) = args.get("enable_port_scan").and_then(Value::as_bool) {
                pol.enable_port_scan = b;
            }
            if let Some(b) = args.get("enable_katana").and_then(Value::as_bool) {
                pol.enable_katana = b;
            }
            if let Some(b) = args.get("enable_gau").and_then(Value::as_bool) {
                pol.enable_gau = b;
            }
            if let Some(b) = args.get("enable_spa_js_harvest").and_then(Value::as_bool) {
                pol.enable_spa_js_harvest = b;
            }
            if let Some(b) = args.get("enable_external_intel").and_then(Value::as_bool) {
                pol.enable_external_intel = b;
            }
            let job_idx = counters.pipeline_jobs_dispatched.saturating_add(1);
            let report = run_local_discovery_pipeline(LocalPipelineRequest {
                platform_root: root,
                program_id: opts.program_id.clone(),
                run_id: opts.run_id.clone(),
                seeds: run.seeds.clone(),
                domains,
                existing_reprobe_hosts: Vec::new(),
                policy: pol,
                proxy_cfg: opts.proxy_cfg.clone(),
                store: opts.store.clone(),
                baseline_run_id: None,
                stage_prefix: Some(format!("job{job_idx}:")),
            })
            .await
            .map_err(|e| e.to_string())?;
            counters.pipeline_jobs_dispatched = job_idx;
            let extra_leads: Vec<holmes_kernel::DiscoveryCrossDomainLead> = report
                .candidate_cross_domain_roots
                .iter()
                .take(32)
                .map(|l| holmes_kernel::DiscoveryCrossDomainLead {
                    root_domain: l.root_domain.clone(),
                    evidence_kind: l.evidence_kind.clone(),
                    detail: l.detail.clone(),
                    corroborated_by_seed: l.corroborated_by_seed,
                })
                .collect();
            let _ = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
                r.diff_summary = Some(report.diff.clone());
                for lead in extra_leads {
                    if !r
                        .candidate_cross_domain_roots
                        .iter()
                        .any(|e| e.root_domain.eq_ignore_ascii_case(&lead.root_domain))
                        && r.candidate_cross_domain_roots.len() < 48
                    {
                        r.candidate_cross_domain_roots.push(lead);
                    }
                }
                Ok(())
            });
            let digest = match opts.store.load_inventory(&opts.program_id) {
                Ok(inv) => build_pipeline_digest(&report, &inv),
                Err(_) => json!({
                    "job_id": report.job_id,
                    "tools_used": report.tools_used,
                    "stages": report.stages,
                    "created": report.batch_outcome.created_ids.len(),
                    "updated": report.batch_outcome.updated_ids.len(),
                    "total_after": report.diff.total_after,
                    "candidate_cross_domain_roots": report.candidate_cross_domain_roots,
                }),
            };
            Ok((digest, true))
        }
        "query_external_intel" => {
            let Some(root) = opts.platform_root.as_deref() else {
                return Err("query_external_intel requires platform_root".into());
            };
            let source = args.get("source").and_then(Value::as_str).ok_or_else(|| {
                "query_external_intel requires 'source' (fofa|hunter)".to_string()
            })?;
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "query_external_intel requires non-empty 'query'".to_string())?;
            let rep = import_external_intel_into_program(
                root,
                &opts.store,
                &opts.program_id,
                &run.seeds,
                source,
                query,
                opts.proxy_cfg.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())?;
            let hash = observation_hash(&format!("ext:{source}"), query);
            counters.observed_mcp.push(McpObservation {
                hash,
                text_lc: format!("{source}:{query}").to_ascii_lowercase(),
            });
            Ok((serde_json::to_value(&rep).unwrap_or(Value::Null), true))
        }
        "inventory_annotate" => {
            let asset_id = args
                .get("asset_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "inventory_annotate requires 'asset_id'".to_string())?;
            let inv = opts
                .store
                .load_inventory(&opts.program_id)
                .map_err(|e| e.to_string())?;
            let mut rec = inv
                .assets
                .get(asset_id)
                .cloned()
                .ok_or_else(|| format!("asset '{asset_id}' not found in inventory"))?;
            if let Some(notes) = args
                .get("notes")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                rec.notes = Some(merge_ai_triage_note(rec.notes.as_deref(), notes, 4000));
            }
            if let Some(tags) = args.get("tags").and_then(Value::as_array) {
                for t in tags.iter().filter_map(Value::as_str).take(32) {
                    let clean = t.trim();
                    if !clean.is_empty() && clean.len() <= 64 {
                        rec.tags.insert(clean.to_string());
                    }
                }
            }
            if let Some(rf) = args.get("review_flag").and_then(Value::as_str) {
                rec.review_flag = match rf.trim().to_ascii_lowercase().as_str() {
                    "new_in_latest_run" => Some(ReviewFlag::NewInLatestRun),
                    "changed_since_review" => Some(ReviewFlag::ChangedSinceReview),
                    "stale_offline" => Some(ReviewFlag::StaleOffline),
                    "reviewed" => Some(ReviewFlag::Reviewed),
                    _ => rec.review_flag,
                };
            }
            let out = opts.store.upsert_asset(rec).map_err(|e| e.to_string())?;
            Ok((
                json!({ "annotated": true, "asset_id": out.record.id }),
                true,
            ))
        }
        "inventory_annotate_batch" => {
            let items = args
                .get("annotations")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    "inventory_annotate_batch requires array 'annotations'".to_string()
                })?;
            if items.is_empty() {
                return Err("inventory_annotate_batch 'annotations' cannot be empty".into());
            }
            let inv = opts
                .store
                .load_inventory(&opts.program_id)
                .map_err(|e| e.to_string())?;
            let mut records_to_save = Vec::new();
            let mut annotated_ids = Vec::new();
            let mut errors = Vec::new();
            for (idx, item) in items.iter().take(30).enumerate() {
                let Some(asset_id) = item.get("asset_id").and_then(Value::as_str) else {
                    errors.push(json!({ "index": idx, "error": "missing asset_id" }));
                    continue;
                };
                let Some(mut rec) = inv.assets.get(asset_id).cloned() else {
                    errors.push(json!({
                        "index": idx,
                        "asset_id": asset_id,
                        "error": "asset not found in inventory"
                    }));
                    continue;
                };
                if let Some(notes) = item
                    .get("notes")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    rec.notes = Some(merge_ai_triage_note(rec.notes.as_deref(), notes, 4000));
                }
                if let Some(tags) = item.get("tags").and_then(Value::as_array) {
                    for t in tags.iter().filter_map(Value::as_str).take(32) {
                        let clean = t.trim();
                        if !clean.is_empty() && clean.len() <= 64 {
                            rec.tags.insert(clean.to_string());
                        }
                    }
                }
                if let Some(rf) = item.get("review_flag").and_then(Value::as_str) {
                    rec.review_flag = match rf.trim().to_ascii_lowercase().as_str() {
                        "new_in_latest_run" => Some(ReviewFlag::NewInLatestRun),
                        "changed_since_review" => Some(ReviewFlag::ChangedSinceReview),
                        "stale_offline" => Some(ReviewFlag::StaleOffline),
                        "reviewed" => Some(ReviewFlag::Reviewed),
                        _ => rec.review_flag,
                    };
                }
                annotated_ids.push(rec.id.clone());
                records_to_save.push(rec);
            }
            if !records_to_save.is_empty() {
                opts.store
                    .upsert_assets_batch(&opts.program_id, records_to_save, None)
                    .map_err(|e| e.to_string())?;
            }
            Ok((
                json!({
                    "annotated_count": annotated_ids.len(),
                    "annotated_ids": annotated_ids,
                    "errors": errors,
                }),
                !annotated_ids.is_empty(),
            ))
        }
        "dns_lookup" => {
            if !run.policy.allow_dns_enum {
                return Err("dns_lookup is disabled by DiscoveryPolicy".into());
            }
            let host = args
                .get("host")
                .and_then(Value::as_str)
                .ok_or_else(|| "dns_lookup requires string argument 'host'".to_string())?;
            let host_norm = normalize_discovery_host(host).map_err(|e| e.to_string())?;
            if !discovery_seeds_allow_host(&run.seeds, &host_norm) {
                return Err(format!(
                    "host '{host_norm}' is not covered by this discovery run's seed targets"
                ));
            }
            let include_records = args
                .get("include_records")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut facts = discovery_dns_lookup(&host_norm, run.policy.http_probe_timeout_ms)
                .await
                .map_err(|e| e.to_string())?;
            if include_records
                && let Ok(doh) = discovery_doh_records(
                    &host_norm,
                    run.policy.http_probe_timeout_ms,
                    opts.proxy_cfg.as_ref(),
                )
                .await
            {
                if facts.cname.is_none() {
                    facts.cname = doh.cname;
                }
                for v in doh.txt {
                    if !facts.txt.contains(&v) {
                        facts.txt.push(v);
                    }
                }
                for v in doh.ns {
                    if !facts.ns.contains(&v) {
                        facts.ns.push(v);
                    }
                }
                for v in doh.mx {
                    if !facts.mx.contains(&v) {
                        facts.mx.push(v);
                    }
                }
            }
            let val = serde_json::to_value(&facts).unwrap_or(Value::Null);
            let hash = observation_hash("dns", &format!("{host_norm}:{val}"));
            counters
                .observed_dns
                .insert(host_norm.clone(), hash.clone());
            for ip in &facts.ips {
                counters.observed_ips.insert(ip.clone(), hash.clone());
            }
            Ok((val, true))
        }
        "dns_lookup_batch" => {
            if !run.policy.allow_dns_enum {
                return Err("dns_lookup_batch is disabled by DiscoveryPolicy".into());
            }
            let raw_hosts = args
                .get("hosts")
                .and_then(Value::as_array)
                .ok_or_else(|| "dns_lookup_batch requires array argument 'hosts'".to_string())?;
            if raw_hosts.is_empty() {
                return Err("dns_lookup_batch 'hosts' must not be empty".into());
            }
            let include_records = args
                .get("include_records")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut allowed_hosts = Vec::new();
            let mut rejected = Vec::new();
            for h in raw_hosts
                .iter()
                .filter_map(Value::as_str)
                .take(MAX_BATCH_DNS_HOSTS)
            {
                match normalize_discovery_host(h) {
                    Ok(norm) if discovery_seeds_allow_host(&run.seeds, &norm) => {
                        allowed_hosts.push(norm);
                    }
                    Ok(norm) => rejected.push(json!({
                        "host": norm,
                        "error": "host is not covered by discovery run seed targets"
                    })),
                    Err(e) => rejected.push(json!({ "host": h, "error": e.to_string() })),
                }
            }
            let items = discovery_dns_lookup_batch(
                &allowed_hosts,
                include_records,
                run.policy.http_probe_timeout_ms,
                opts.proxy_cfg.as_ref(),
            )
            .await;
            let mut resolved_count = 0usize;
            for item in &items {
                if item.ok
                    && let Some(dns) = item.dns.as_ref()
                {
                    resolved_count += 1;
                    let hash = observation_hash(
                        "dns",
                        &format!(
                            "{}:{}",
                            item.host,
                            serde_json::to_string(dns).unwrap_or_default()
                        ),
                    );
                    counters
                        .observed_dns
                        .insert(item.host.clone(), hash.clone());
                    for ip in &dns.ips {
                        counters.observed_ips.insert(ip.clone(), hash.clone());
                    }
                }
            }
            Ok((
                json!({
                    "requested": raw_hosts.len().min(MAX_BATCH_DNS_HOSTS),
                    "resolved_count": resolved_count,
                    "results": items,
                    "rejected": rejected,
                }),
                true,
            ))
        }
        "ct_search" => {
            if !run.policy.allow_ct_search {
                return Err("ct_search is disabled by DiscoveryPolicy".into());
            }
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| "ct_search requires string argument 'domain'".to_string())?;
            let root = normalize_discovery_host(domain).map_err(|e| e.to_string())?;
            if !discovery_seeds_allow_host(&run.seeds, &root) {
                return Err(format!(
                    "domain '{root}' is not covered by this discovery run's seed targets"
                ));
            }
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .min(run.policy.max_subdomains_per_run as u64) as usize;
            let hosts: Vec<String> = discovery_ct_search_with_proxy(
                &root,
                limit,
                run.policy.source_timeout_ms,
                opts.proxy_cfg.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|h| discovery_seeds_allow_host(&run.seeds, h))
            .collect();
            let hash = observation_hash("ct", &format!("{root}:{}", hosts.join(",")));
            if !hosts.is_empty() {
                counters.observed_ct.insert(root.clone(), hash.clone());
                for h in &hosts {
                    counters.observed_ct.insert(h.clone(), hash.clone());
                }
            }
            Ok((
                json!({
                    "domain": root,
                    "count": hosts.len(),
                    "hosts": hosts,
                    "observation_hash": hash,
                    "note": "Use dns_lookup_batch / http_probe_batch to resolve and verify live hosts."
                }),
                true,
            ))
        }
        "subdomain_enum" => {
            if !run.policy.allow_ct_search && !run.policy.allow_alt_sources {
                return Err(
                    "both allow_ct_search and allow_alt_sources are disabled by DiscoveryPolicy"
                        .into(),
                );
            }
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| "subdomain_enum requires string argument 'domain'".to_string())?;
            let root = normalize_discovery_host(domain).map_err(|e| e.to_string())?;
            if !discovery_seeds_allow_host(&run.seeds, &root) {
                return Err(format!(
                    "domain '{root}' is not covered by this discovery run's seed targets"
                ));
            }
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .min(run.policy.max_subdomains_per_run as u64) as usize;
            let mut res = discovery_subdomain_enum(
                &root,
                limit,
                run.policy.source_timeout_ms,
                run.policy.allow_ct_search,
                run.policy.allow_alt_sources,
                opts.proxy_cfg.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())?;
            res.hosts
                .retain(|h| discovery_seeds_allow_host(&run.seeds, h));
            let hash = observation_hash(
                "subenum",
                &format!(
                    "{}:{}:{}",
                    root,
                    res.sources_used.join(","),
                    res.hosts.join(",")
                ),
            );
            if !res.hosts.is_empty() {
                counters.observed_ct.insert(root.clone(), hash.clone());
                for h in &res.hosts {
                    counters.observed_ct.insert(h.clone(), hash.clone());
                }
            }
            Ok((
                json!({
                    "domain": root,
                    "count": res.hosts.len(),
                    "hosts": res.hosts,
                    "sources_used": res.sources_used,
                    "source_errors": res.source_errors,
                    "observation_hash": hash,
                }),
                true,
            ))
        }
        "rdap_lookup" => {
            if !run.policy.allow_rdap_lookup {
                return Err("rdap_lookup is disabled by DiscoveryPolicy".into());
            }
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| "rdap_lookup requires string argument 'domain'".to_string())?;
            let root = normalize_discovery_host(domain).map_err(|e| e.to_string())?;
            if !discovery_seeds_allow_host(&run.seeds, &root) {
                return Err(format!(
                    "domain '{root}' is not covered by this discovery run's seed targets"
                ));
            }
            let info = discovery_rdap_lookup_with_proxy(
                &root,
                run.policy.source_timeout_ms,
                opts.proxy_cfg.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())?;
            let has_registrant_or_entity =
                !info.registrant_orgs.is_empty() || !info.org_names.is_empty();
            let val = serde_json::to_value(&info).unwrap_or(Value::Null);
            let hash = observation_hash("rdap", &format!("{root}:{val}"));
            counters.observed_rdap.insert(
                root.clone(),
                RdapObservation {
                    hash: hash.clone(),
                    has_registrant_or_entity,
                },
            );
            let mut out = val;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("observation_hash".into(), json!(hash));
                if !has_registrant_or_entity {
                    obj.insert("registrant_redacted".into(), json!(true));
                    obj.insert(
                        "attribution_hint".into(),
                        json!(
                            "Registrant org is redacted (only registrar visible); do not claim org ownership from registrar name alone. Corroborate via DNS TXT/NS, CT/TLS, HTTP title, or MCP intelligence."
                        ),
                    );
                }
            }
            Ok((out, true))
        }
        "http_probe" => {
            if !run.policy.allow_http_probe {
                return Err("http_probe is disabled by DiscoveryPolicy".into());
            }
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "http_probe requires string argument 'url'".to_string())?;
            let host = url_asset_host(url).ok_or_else(|| "probe URL has no host".to_string())?;
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !discovery_ip_is_public(ip) {
                    return Err(format!("probe URL IP '{ip}' is not a public address"));
                }
                if !run
                    .seeds
                    .iter()
                    .any(|s| matches!(s, TargetSpec::Organization { .. }))
                {
                    return Err("IP probe URL requires an Organization seed".into());
                }
            } else if !discovery_seeds_allow_host(&run.seeds, &host) {
                return Err(format!(
                    "host '{host}' is not covered by this discovery run's seed targets"
                ));
            }
            let facts = discovery_http_probe_with_proxy(
                url,
                run.policy.http_probe_timeout_ms,
                opts.proxy_cfg.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())?;
            let val = serde_json::to_value(&facts).unwrap_or(Value::Null);
            let hash = observation_hash("http", &format!("{url}:{val}"));
            counters.observed_http.insert(host, hash);
            Ok((val, true))
        }
        "http_probe_batch" => {
            if !run.policy.allow_http_probe {
                return Err("http_probe_batch is disabled by DiscoveryPolicy".into());
            }
            let raw_urls = args
                .get("urls")
                .and_then(Value::as_array)
                .ok_or_else(|| "http_probe_batch requires array argument 'urls'".to_string())?;
            if raw_urls.is_empty() {
                return Err("http_probe_batch 'urls' must not be empty".into());
            }
            let has_org_seed = run
                .seeds
                .iter()
                .any(|s| matches!(s, TargetSpec::Organization { .. }));
            let mut allowed_urls = Vec::new();
            let mut rejected = Vec::new();
            for u in raw_urls
                .iter()
                .filter_map(Value::as_str)
                .take(MAX_BATCH_HTTP_URLS)
            {
                let Some(host) = url_asset_host(u) else {
                    rejected.push(json!({ "url": u, "error": "invalid URL or missing host" }));
                    continue;
                };
                if let Ok(ip) = host.parse::<IpAddr>() {
                    if !discovery_ip_is_public(ip) || !has_org_seed {
                        rejected.push(json!({
                            "url": u,
                            "error": "IP probe URL must be public and requires an Organization seed"
                        }));
                        continue;
                    }
                } else if !discovery_seeds_allow_host(&run.seeds, &host) {
                    rejected.push(json!({
                        "url": u,
                        "error": format!("host '{host}' is not covered by discovery run seed targets")
                    }));
                    continue;
                }
                allowed_urls.push(u.to_string());
            }
            let items = discovery_http_probe_batch(
                &allowed_urls,
                run.policy.http_probe_timeout_ms,
                opts.proxy_cfg.as_ref(),
            )
            .await;
            let mut alive_count = 0usize;
            for item in &items {
                if item.ok
                    && let Some(live) = item.liveness.as_ref()
                {
                    if live.alive {
                        alive_count += 1;
                    }
                    if let Some(host) = url_asset_host(&item.url) {
                        let hash = observation_hash(
                            "http",
                            &format!(
                                "{}:{}",
                                item.url,
                                serde_json::to_string(live).unwrap_or_default()
                            ),
                        );
                        counters.observed_http.insert(host, hash);
                    }
                }
            }
            Ok((
                json!({
                    "requested": raw_urls.len().min(MAX_BATCH_HTTP_URLS),
                    "alive_count": alive_count,
                    "results": items,
                    "rejected": rejected,
                }),
                true,
            ))
        }
        "inventory_search" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .and_then(parse_kind);
            let lifecycle = args.get("lifecycle").and_then(Value::as_str).and_then(|s| {
                match s.trim().to_ascii_lowercase().as_str() {
                    "discovered" => Some(AssetLifecycle::Discovered),
                    "verifying" => Some(AssetLifecycle::Verifying),
                    "verified" => Some(AssetLifecycle::Verified),
                    "approved" => Some(AssetLifecycle::Approved),
                    "rejected" => Some(AssetLifecycle::Rejected),
                    "archived" => Some(AssetLifecycle::Archived),
                    _ => None,
                }
            });
            let review_flag = args
                .get("review_flag")
                .and_then(Value::as_str)
                .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                    "new_in_latest_run" => Some(ReviewFlag::NewInLatestRun),
                    "changed_since_review" => Some(ReviewFlag::ChangedSinceReview),
                    "stale_offline" => Some(ReviewFlag::StaleOffline),
                    "reviewed" => Some(ReviewFlag::Reviewed),
                    _ => None,
                });
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, MAX_ASSET_SEARCH_RESULTS as u64) as usize;
            let inv = opts
                .store
                .load_inventory(&opts.program_id)
                .map_err(|e| e.to_string())?;
            let page = inv.query(&InventoryQuery {
                q: query,
                lifecycle,
                kind,
                review_flag,
                alive_only: args
                    .get("alive_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                has_endpoints_only: args
                    .get("has_endpoints_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                resolved_only: args
                    .get("resolved_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                root_domain: args
                    .get("root_domain")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                tag: args
                    .get("tag")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                exclude_tag: args
                    .get("exclude_tag")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                sort_by: Some(
                    args.get("sort_by")
                        .and_then(Value::as_str)
                        .unwrap_or("priority")
                        .to_string(),
                ),
                page: 1,
                page_size: limit,
            });
            let cards: Vec<Value> = page.items.iter().map(compact_asset_card).collect();
            Ok((
                json!({
                    "total": page.total_filtered,
                    "returned": cards.len(),
                    "assets": cards,
                }),
                true,
            ))
        }
        "inventory_upsert_asset" => {
            let val = upsert_one_asset(opts, run, counters, args)?;
            Ok((val, true))
        }
        "inventory_upsert_assets" => {
            let items = args
                .get("assets")
                .and_then(Value::as_array)
                .ok_or_else(|| "inventory_upsert_assets requires array 'assets'".to_string())?;
            if items.is_empty() {
                return Err("inventory_upsert_assets 'assets' must not be empty".into());
            }
            let mut created_count = 0usize;
            let mut updated_count = 0usize;
            let mut downgraded_count = 0usize;
            let mut errors = Vec::new();
            let mut recorded_ids = Vec::new();
            for (idx, item) in items.iter().take(MAX_BATCH_UPSERT_ASSETS).enumerate() {
                match upsert_one_asset(opts, run, counters, item) {
                    Ok(v) => {
                        if v.get("created").and_then(Value::as_bool).unwrap_or(false) {
                            created_count += 1;
                        } else {
                            updated_count += 1;
                        }
                        if v.get("attribution_downgraded")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                        {
                            downgraded_count += 1;
                        }
                        if let Some(id) = v.pointer("/asset/id").and_then(Value::as_str) {
                            recorded_ids.push(id.to_string());
                        }
                    }
                    Err(e) => errors.push(json!({ "index": idx, "error": e })),
                }
            }
            Ok((
                json!({
                    "created_count": created_count,
                    "updated_count": updated_count,
                    "downgraded_count": downgraded_count,
                    "recorded_ids": recorded_ids,
                    "errors": errors,
                }),
                errors.len() < items.len().min(MAX_BATCH_UPSERT_ASSETS),
            ))
        }
        "finish_discovery_run" => {
            let summary = args
                .get("summary")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Discovery run finished without a summary.")
                .chars()
                .take(4000)
                .collect::<String>();
            counters.finished = true;
            counters.summary = Some(summary.clone());
            Ok((json!({ "acknowledged": true, "summary": summary }), true))
        }
        other => Err(format!("unknown discovery tool '{other}'")),
    }
}

async fn mark_run_failed(store: &DiscoveryStore, program_id: &str, run_id: &str, error: String) {
    let _ = store.update_run(program_id, run_id, |r| {
        if !r.status.is_terminal() {
            r.status = DiscoveryRunStatus::Failed;
            r.error = Some(error.chars().take(4000).collect());
            r.finished_at_ms = Some(unix_millis());
        }
        Ok(())
    });
}

async fn wait_for_cancel(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    while cancel.changed().await.is_ok() {
        if *cancel.borrow() {
            return;
        }
    }
    // Sender dropped without signalling cancellation: never resolve as cancelled.
    std::future::pending::<()>().await;
}

/// 0-token deterministic pre-seed for real public `DomainWildcard` seeds so step 1 starts with
/// RDAP + passive subdomain candidates already collected and registered in the observation ledger.
async fn pre_seed_wildcard_domains(
    opts: &DiscoveryAgentOptions,
    run: &DiscoveryRun,
    counters: &mut RunCounters,
) -> Option<Value> {
    let mut bases = BTreeSet::new();
    for seed in &run.seeds {
        if let TargetSpec::DomainWildcard { pattern, .. } = seed
            && let Some(raw_base) = pattern.trim().strip_prefix("*.")
            && let Ok(base) = normalize_discovery_host(raw_base)
            && !is_reserved_test_domain(&base)
            && discovery_seeds_allow_host(&run.seeds, &base)
        {
            bases.insert(base);
            if bases.len() >= MAX_PRE_SEED_WILDCARDS {
                break;
            }
        }
    }
    if bases.is_empty() {
        return None;
    }

    let mut entries = Vec::new();
    let mut step0_logs: Vec<DiscoveryToolLogEntry> = Vec::new();
    for base in bases {
        let rdap_fut = async {
            if run.policy.allow_rdap_lookup {
                Some(
                    discovery_rdap_lookup_with_proxy(
                        &base,
                        run.policy.source_timeout_ms,
                        opts.proxy_cfg.as_ref(),
                    )
                    .await,
                )
            } else {
                None
            }
        };
        let sub_fut = async {
            if run.policy.allow_ct_search || run.policy.allow_alt_sources {
                let lim = 120usize.min(run.policy.max_subdomains_per_run as usize);
                Some(
                    discovery_subdomain_enum(
                        &base,
                        lim,
                        run.policy.source_timeout_ms,
                        run.policy.allow_ct_search,
                        run.policy.allow_alt_sources,
                        opts.proxy_cfg.as_ref(),
                    )
                    .await,
                )
            } else {
                None
            }
        };
        let (rdap_res, sub_res) = tokio::join!(rdap_fut, sub_fut);

        let mut domain_entry = json!({ "domain": base });
        if let Some(res) = rdap_res {
            match res {
                Ok(info) => {
                    let has_reg = !info.registrant_orgs.is_empty() || !info.org_names.is_empty();
                    let val = serde_json::to_value(&info).unwrap_or(Value::Null);
                    let hash = observation_hash("rdap", &format!("{base}:{val}"));
                    counters.observed_rdap.insert(
                        base.clone(),
                        RdapObservation {
                            hash,
                            has_registrant_or_entity: has_reg,
                        },
                    );
                    domain_entry["rdap"] = json!({
                        "summary": info.summary,
                        "registrant_orgs": info.registrant_orgs,
                        "registrar_names": info.registrar_names,
                    });
                    step0_logs.push(DiscoveryToolLogEntry {
                        step: 0,
                        tool: "preseed:rdap_lookup".into(),
                        ok: true,
                        detail: truncate_chars(&info.summary, 240),
                    });
                }
                Err(e) => {
                    domain_entry["rdap_error"] = json!(e.to_string());
                    step0_logs.push(DiscoveryToolLogEntry {
                        step: 0,
                        tool: "preseed:rdap_lookup".into(),
                        ok: false,
                        detail: truncate_chars(&e.to_string(), 240),
                    });
                }
            }
        }
        if let Some(res) = sub_res {
            match res {
                Ok(mut sub) => {
                    sub.hosts
                        .retain(|h| discovery_seeds_allow_host(&run.seeds, h));
                    let hash = observation_hash(
                        "subenum",
                        &format!(
                            "{}:{}:{}",
                            base,
                            sub.sources_used.join(","),
                            sub.hosts.join(",")
                        ),
                    );
                    if !sub.hosts.is_empty() {
                        counters.observed_ct.insert(base.clone(), hash.clone());
                        for h in &sub.hosts {
                            counters.observed_ct.insert(h.clone(), hash.clone());
                        }
                    }
                    let sample: Vec<String> = sub.hosts.iter().take(60).cloned().collect();
                    domain_entry["subdomain_enum"] = json!({
                        "total_count": sub.hosts.len(),
                        "sources_used": sub.sources_used,
                        "source_errors": sub.source_errors,
                        "sample_hosts": sample,
                    });
                    step0_logs.push(DiscoveryToolLogEntry {
                        step: 0,
                        tool: "preseed:subdomain_enum".into(),
                        ok: !sub.sources_used.is_empty(),
                        detail: truncate_chars(
                            &format!(
                                "{} hosts from [{}] for {base}",
                                sub.hosts.len(),
                                sub.sources_used.join(",")
                            ),
                            240,
                        ),
                    });
                }
                Err(e) => {
                    domain_entry["subdomain_enum_error"] = json!(e.to_string());
                    step0_logs.push(DiscoveryToolLogEntry {
                        step: 0,
                        tool: "preseed:subdomain_enum".into(),
                        ok: false,
                        detail: truncate_chars(&e.to_string(), 240),
                    });
                }
            }
        }
        entries.push(domain_entry);
    }

    if !step0_logs.is_empty() {
        let _ = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
            for entry in step0_logs {
                if r.tool_log.len() < holmes_kernel::MAX_DISCOVERY_TOOL_LOG {
                    r.tool_log.push(entry);
                }
            }
            Ok(())
        });
    }

    Some(json!({ "wildcards": entries }))
}

/// Run one Discovery Agent loop against an already-created `DiscoveryRun`.
/// Terminal state is ALWAYS persisted (`Completed` / `Failed` / `Cancelled`) even on internal errors.
pub async fn run_discovery_agent(
    opts: DiscoveryAgentOptions,
    cancel: watch::Receiver<bool>,
) -> Result<DiscoveryRun> {
    let store = opts.store.clone();
    let program_id = opts.program_id.clone();
    let run_id = opts.run_id.clone();
    match run_discovery_agent_inner(opts, cancel).await {
        Ok(finished) => Ok(finished),
        Err(err) => {
            mark_run_failed(&store, &program_id, &run_id, err.to_string()).await;
            Err(err)
        }
    }
}

async fn run_discovery_agent_inner(
    opts: DiscoveryAgentOptions,
    mut cancel: watch::Receiver<bool>,
) -> Result<DiscoveryRun> {
    let run = opts.store.load_run(&opts.program_id, &opts.run_id)?;
    if run.status.is_terminal() {
        return Ok(run);
    }
    let run = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
        r.status = DiscoveryRunStatus::Running;
        r.started_at_ms = Some(unix_millis());
        if let Some(ref prov) = opts.provider {
            r.model = Some(opts.model.clone());
            r.provider_name = Some(prov.provider_name().to_string());
            if let Some(cfg_id) = opts.provider_config_id.as_ref() {
                r.provider_id = Some(cfg_id.clone());
            } else if r.provider_id.is_none() {
                r.provider_id = Some(prov.provider_name().to_string());
            }
        } else {
            r.provider_name = Some("local-pipeline".to_string());
            r.model = Some("0-token-pipeline".to_string());
        }
        if r.policy.max_agent_steps == 0 {
            r.policy = DiscoveryPolicy::default();
        }
        Ok(())
    })?;

    let mut counters = RunCounters::default();

    // Determine initial 0-token local pipeline candidates (wildcards, org domain aliases, or reprobe hosts).
    let mut initial_pipeline_domains: Vec<String> = Vec::new();
    let mut seen_init = BTreeSet::new();
    for seed in &run.seeds {
        match seed {
            TargetSpec::DomainWildcard { pattern, .. } => {
                if let Some(raw_base) = pattern.trim().strip_prefix("*.")
                    && let Ok(base) = normalize_discovery_host(raw_base)
                    && !is_reserved_test_domain(&base)
                    && discovery_seeds_allow_host(&run.seeds, &base)
                    && seen_init.insert(base.clone())
                {
                    initial_pipeline_domains.push(base);
                }
            }
            TargetSpec::Organization { aliases, .. } => {
                for alias in aliases {
                    if alias.contains('.')
                        && !alias.contains(' ')
                        && let Ok(base) = normalize_discovery_host(alias)
                        && !is_reserved_test_domain(&base)
                        && seen_init.insert(base.clone())
                    {
                        initial_pipeline_domains.push(base);
                    }
                }
            }
            _ => {}
        }
    }
    let existing_reprobe_hosts: Vec<String> = opts
        .store
        .load_inventory(&opts.program_id)
        .map(|inv| {
            let mut active: Vec<&holmes_kernel::AssetRecord> = inv
                .assets
                .values()
                .filter(|a| {
                    matches!(a.kind, AssetKind::Domain | AssetKind::Subdomain)
                        && !matches!(
                            a.lifecycle,
                            AssetLifecycle::Rejected | AssetLifecycle::Archived
                        )
                })
                .collect();
            if run.policy.run_profile == DiscoveryRunProfile::ReprobeExisting {
                active.into_iter().map(|a| a.value.clone()).collect()
            } else {
                // On Full/Incremental runs, backfill up to 300 previously discovered hosts that
                // still lack DNS IPs or HTTP liveness probing (prioritizing resolved-but-unprobed
                // and non-bucket domains ahead of bulk object storage bucket subdomains).
                active.retain(|a| a.dns.ips.is_empty() || !a.liveness.probed);
                active.sort_by(|a, b| {
                    let a_unprobed_with_ip = !a.dns.ips.is_empty() && !a.liveness.probed;
                    let b_unprobed_with_ip = !b.dns.ips.is_empty() && !b.liveness.probed;
                    let a_bucket = holmes_kernel::is_cloud_storage_bucket(
                        &a.value,
                        a.liveness.server.as_deref(),
                        a.dns.cname.as_deref(),
                    );
                    let b_bucket = holmes_kernel::is_cloud_storage_bucket(
                        &b.value,
                        b.liveness.server.as_deref(),
                        b.dns.cname.as_deref(),
                    );
                    b_unprobed_with_ip
                        .cmp(&a_unprobed_with_ip)
                        .then_with(|| a_bucket.cmp(&b_bucket))
                        .then_with(|| {
                            (b.kind == AssetKind::Domain).cmp(&(a.kind == AssetKind::Domain))
                        })
                        .then_with(|| {
                            a.value
                                .matches('.')
                                .count()
                                .cmp(&b.value.matches('.').count())
                        })
                        .then_with(|| a.value.len().cmp(&b.value.len()))
                });
                active
                    .into_iter()
                    .take(300)
                    .map(|a| a.value.clone())
                    .collect()
            }
        })
        .unwrap_or_default();

    // Baseline previous completed run ID for diffing.
    let baseline_run_id = opts
        .store
        .list_runs(&opts.program_id)
        .ok()
        .and_then(|runs| {
            runs.into_iter()
                .find(|r| r.id != run.id && r.status == DiscoveryRunStatus::Completed)
                .map(|r| r.id)
        });

    let should_auto_pipeline = opts.platform_root.is_some()
        && (run.policy.ai_mode == DiscoveryAiMode::PipelineOnly
            || !initial_pipeline_domains.is_empty()
            || !existing_reprobe_hosts.is_empty());

    let mut auto_pipeline_digest: Option<Value> = None;
    if should_auto_pipeline && let Some(root) = opts.platform_root.clone() {
        let pipe_res = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel) => None,
            res = run_local_discovery_pipeline(LocalPipelineRequest {
                platform_root: root,
                program_id: opts.program_id.clone(),
                run_id: opts.run_id.clone(),
                seeds: run.seeds.clone(),
                domains: initial_pipeline_domains.clone(),
                existing_reprobe_hosts,
                policy: run.policy.clone(),
                proxy_cfg: opts.proxy_cfg.clone(),
                store: opts.store.clone(),
                baseline_run_id,
                stage_prefix: None,
            }) => Some(res),
        };
        if let Some(Ok(report)) = pipe_res {
            counters.pipeline_jobs_dispatched = counters.pipeline_jobs_dispatched.saturating_add(1);
            let persisted_leads: Vec<holmes_kernel::DiscoveryCrossDomainLead> = report
                .candidate_cross_domain_roots
                .iter()
                .take(32)
                .map(|l| holmes_kernel::DiscoveryCrossDomainLead {
                    root_domain: l.root_domain.clone(),
                    evidence_kind: l.evidence_kind.clone(),
                    detail: l.detail.clone(),
                    corroborated_by_seed: l.corroborated_by_seed,
                })
                .collect();
            let _ = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
                r.pipeline_stages = report.stages.clone();
                r.diff_summary = Some(report.diff.clone());
                r.candidate_cross_domain_roots = persisted_leads;
                if r.tool_log.len() < holmes_kernel::MAX_DISCOVERY_TOOL_LOG {
                    r.tool_log.push(DiscoveryToolLogEntry {
                        step: 0,
                        tool: "pipeline:auto_local".into(),
                        ok: true,
                        detail: truncate_chars(
                            &format!(
                                "tools=[{}] +{} new, ~{} updated, {} high-signal delta(s), {} gate-blocked",
                                report.tools_used.join(","),
                                report.batch_outcome.created_ids.len(),
                                report.batch_outcome.updated_ids.len(),
                                report.diff.high_signal_changes,
                                report.blocked_by_gate_count
                            ),
                            240,
                        ),
                    });
                }
                Ok(())
            });

            // Zero-token fast finish: PipelineOnly always finishes here; AiOnDelta finishes here
            // whenever there are 0 high-signal changes and 0 cross-domain leads (zero LLM tokens!).
            let skip_ai_no_delta = run.policy.ai_mode == DiscoveryAiMode::AiOnDelta
                && report.diff.high_signal_changes == 0
                && report.candidate_cross_domain_roots.is_empty();
            if run.policy.ai_mode == DiscoveryAiMode::PipelineOnly || skip_ai_no_delta {
                let summary = format!(
                    "0-token local pipeline finished (mode={:?}): tools=[{}], +{} new, ~{} updated, {} high-signal delta(s), {} gate-blocked, total_inventory={}.{}",
                    run.policy.ai_mode,
                    report.tools_used.join(","),
                    report.batch_outcome.created_ids.len(),
                    report.batch_outcome.updated_ids.len(),
                    report.diff.high_signal_changes,
                    report.blocked_by_gate_count,
                    report.diff.total_after,
                    if skip_ai_no_delta {
                        " Skipped LLM Commander (0 high-signal changes)."
                    } else {
                        ""
                    }
                );
                let final_run = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
                    r.status = if *cancel.borrow() {
                        DiscoveryRunStatus::Cancelled
                    } else {
                        DiscoveryRunStatus::Completed
                    };
                    r.summary = summary.chars().take(4000).collect();
                    r.finished_at_ms = Some(unix_millis());
                    Ok(())
                })?;
                return Ok(final_run);
            }
            auto_pipeline_digest = match opts.store.load_inventory(&opts.program_id) {
                Ok(inv) => Some(build_pipeline_digest(&report, &inv)),
                Err(_) => serde_json::to_value(&report).ok(),
            };
        } else if run.policy.ai_mode == DiscoveryAiMode::PipelineOnly {
            let err_msg = match pipe_res {
                Some(Err(e)) => e.to_string(),
                _ => "pipeline cancelled".to_string(),
            };
            let final_run = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
                r.status = if *cancel.borrow() {
                    DiscoveryRunStatus::Cancelled
                } else {
                    DiscoveryRunStatus::Failed
                };
                r.error = Some(err_msg);
                r.finished_at_ms = Some(unix_millis());
                Ok(())
            })?;
            return Ok(final_run);
        }
    } else if run.policy.ai_mode == DiscoveryAiMode::PipelineOnly {
        let final_run = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
            r.status = DiscoveryRunStatus::Completed;
            r.summary =
                "PipelineOnly run completed (no platform_root or target domains to execute)."
                    .into();
            r.finished_at_ms = Some(unix_millis());
            Ok(())
        })?;
        return Ok(final_run);
    }

    let Some(provider) = opts.provider.clone() else {
        return Err(AgentError::Provider(
            "LLM provider is required when discovery ai_mode invokes AI Commander".into(),
        ));
    };

    let inv_snapshot = match opts.store.load_inventory(&opts.program_id) {
        Ok(inv) => {
            if auto_pipeline_digest.is_some() {
                // Full priority cards are already included inside `auto_pipeline_digest`; avoid
                // duplicating 20-40 asset records in the very same Turn-1 prompt.
                json!({ "stats": inv.stats() }).to_string()
            } else {
                let mut assets: Vec<&AssetRecord> = inv
                    .assets
                    .values()
                    .filter(|a| {
                        !matches!(
                            a.lifecycle,
                            AssetLifecycle::Rejected | AssetLifecycle::Archived
                        )
                    })
                    .collect();
                assets.sort_by(|a, b| {
                    asset_priority_score(b)
                        .cmp(&asset_priority_score(a))
                        .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                });
                let brief: Vec<Value> = assets
                    .into_iter()
                    .take(25)
                    .map(compact_asset_card)
                    .collect();
                json!({
                    "stats": inv.stats(),
                    "top_priority_assets": brief,
                })
                .to_string()
            }
        }
        Err(_) => "{}".to_string(),
    };

    let mut tools = discovery_tool_definitions();
    let mut mcp_routing: HashMap<String, (String, String)> = HashMap::new();
    let mut mcp_names: Vec<String> = Vec::new();
    if run.policy.allow_mcp_tools
        && let Some(mcp) = opts.mcp.as_ref()
    {
        let (mcp_defs, routing) = collect_readonly_mcp_tools(mcp).await;
        for d in &mcp_defs {
            mcp_names.push(d.name.clone());
        }
        tools.extend(mcp_defs);
        mcp_routing = routing;
    }
    let wrap_up_tools = vec![finish_tool_definition()];

    let post_pipeline_mode = auto_pipeline_digest.is_some();
    let pre_seed_summary = if post_pipeline_mode {
        auto_pipeline_digest
    } else {
        tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel) => None,
            res = pre_seed_wildcard_domains(&opts, &run, &mut counters) => res,
        }
    };

    let declared_shell_block = opts
        .platform_root
        .as_deref()
        .map(|root| {
            let pairs: Vec<_> = inspect_declared_shell_tools(root)
                .into_iter()
                .map(|s| (s.tool, s.resolved_path))
                .collect();
            format_declared_shell_tools_prompt(&pairs)
        })
        .unwrap_or_default();

    let system = system_prompt(&mcp_names, &declared_shell_block);
    let mut messages = vec![LlmMessage::User {
        content: seed_prompt(
            &opts.program_name,
            &opts.program_description,
            &run,
            &inv_snapshot,
            pre_seed_summary.as_ref(),
            post_pipeline_mode,
        ),
    }];
    let mut final_summary: Option<String> = None;
    let mut steps: u32 = 0;
    let mut wrap_up_turn_used = false;

    loop {
        if *cancel.borrow() {
            break;
        }
        let current = opts.store.load_run(&opts.program_id, &opts.run_id)?;
        let budget_exhausted = current.used_tool_calls >= current.policy.max_tool_calls;
        if budget_exhausted {
            if wrap_up_turn_used {
                final_summary = Some(format!(
                    "Discovery run stopped at tool-call budget ({}/{}).",
                    current.used_tool_calls, current.policy.max_tool_calls
                ));
                break;
            }
            wrap_up_turn_used = true;
            messages.push(LlmMessage::User {
                content: "Tool-call budget is exhausted. Call finish_discovery_run now with a concise summary of discovered, verified, and unresolved assets.".into(),
            });
        } else if steps >= current.policy.max_agent_steps {
            final_summary = Some(format!(
                "Discovery run stopped at max agent steps ({}).",
                current.policy.max_agent_steps
            ));
            break;
        }
        steps += 1;

        let active_tools = if budget_exhausted {
            wrap_up_tools.clone()
        } else {
            tools.clone()
        };

        let turn_started = std::time::Instant::now();
        let mut req_max_tokens = DEFAULT_DISCOVERY_MAX_TOKENS;
        let mut retried_reasoning = false;
        let response = loop {
            let request = ChatRequest {
                model: opts.model.clone(),
                system: system.clone(),
                messages: messages.clone(),
                tools: active_tools.clone(),
                tool_choice: ToolChoicePolicy::Auto,
                temperature: Some(0.2),
                max_tokens: Some(req_max_tokens),
            };
            let call_res = tokio::select! {
                biased;
                _ = wait_for_cancel(&mut cancel) => {
                    break None;
                }
                res = provider.complete(request) => res,
            };
            let resp = match call_res {
                Ok(r) => r,
                Err(err) => {
                    return Err(AgentError::Provider(format!("LLM provider error: {err}")));
                }
            };
            opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
                r.input_tokens = r.input_tokens.saturating_add(resp.usage.input_tokens);
                r.output_tokens = r.output_tokens.saturating_add(resp.usage.output_tokens);
                Ok(())
            })?;
            if resp.tool_calls.is_empty() && resp.reasoning_exhausted && !retried_reasoning {
                retried_reasoning = true;
                req_max_tokens = RETRY_DISCOVERY_MAX_TOKENS;
                continue;
            }
            break Some(resp);
        };
        let Some(response) = response else {
            break;
        };
        let turn_latency_ms = turn_started.elapsed().as_millis() as u64;
        let tool_call_briefs: Vec<Value> = response
            .tool_calls
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "args_preview": truncate_chars(&c.arguments.to_string(), 240),
                })
            })
            .collect();
        tracing::info!(
            program_id = %opts.program_id,
            run_id = %opts.run_id,
            step = steps,
            latency_ms = turn_latency_ms,
            input_tokens = response.usage.input_tokens,
            output_tokens = response.usage.output_tokens,
            tool_calls = response.tool_calls.len(),
            "Discovery AI turn completed"
        );
        let _ = opts.store.append_run_trace_entry(
            &opts.program_id,
            &opts.run_id,
            &json!({
                "ts_ms": unix_millis(),
                "step": steps,
                "model": opts.model,
                "latency_ms": turn_latency_ms,
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
                "text_preview": truncate_chars(response.text.trim(), 500),
                "tool_calls": tool_call_briefs,
            }),
        );

        messages.push(LlmMessage::Assistant {
            text: response.text.clone(),
            tool_calls: response.tool_calls.clone(),
        });
        if response.tool_calls.is_empty() {
            let text = response.text.trim();
            final_summary = Some(if text.is_empty() {
                "Discovery agent finished without a summary.".to_string()
            } else {
                text.chars().take(4000).collect()
            });
            break;
        }

        for call in response.tool_calls {
            if *cancel.borrow() {
                break;
            }
            let current = opts.store.load_run(&opts.program_id, &opts.run_id)?;
            let is_finish = call.name == "finish_discovery_run";
            // `v4.6.9`: Grant a bounded +2 reserve burst beyond `max_tool_calls` specifically for
            // newly discovered cross-domain roots/API gateways so depth-1 CNAME/SAN leads are not
            // stranded at `NOT yet enumerated — budget exhausted`.
            const CROSS_DOMAIN_RESERVE_TOOL_CALLS: u32 = 2;
            let is_cross_domain_reserve_call = matches!(
                call.name.as_str(),
                "run_local_discovery_pipeline" | "upsert_discovered_asset"
            ) && current.used_tool_calls
                < current
                    .policy
                    .max_tool_calls
                    .saturating_add(CROSS_DOMAIN_RESERVE_TOOL_CALLS);
            let rejected_by_budget = !is_finish
                && current.used_tool_calls >= current.policy.max_tool_calls
                && !is_cross_domain_reserve_call;

            let (content, ok, executed) = if rejected_by_budget {
                (
                    json!({
                        "error": "tool-call budget exhausted; call finish_discovery_run with a summary"
                    }),
                    false,
                    false,
                )
            } else {
                let exec_res = tokio::select! {
                    biased;
                    _ = wait_for_cancel(&mut cancel) => {
                        break;
                    }
                    res = execute_tool(
                        &opts,
                        &current,
                        &mut counters,
                        &mcp_routing,
                        &call.name,
                        &call.arguments,
                    ) => res,
                };
                match exec_res {
                    Ok((value, ok)) => (value, ok, true),
                    Err(err) => (json!({ "error": err }), false, true),
                }
            };
            let content_text = content.to_string();
            let folded_text = truncate_chars(&content_text, MAX_TOOL_RESULT_CHARS);
            messages.push(LlmMessage::ToolResult {
                tool_call_id: call.id.clone(),
                name: call.name.clone(),
                content: folded_text,
                is_error: !ok,
            });
            // Only charge tool-call budget for actually executed non-finish calls so we can never
            // overflow `used_tool_calls > max_tool_calls` and fail `DiscoveryRun::validate()`.
            let counted = executed && !is_finish;
            let tool_name = call.name.clone();
            let detail: String = truncate_chars(&content_text, 240);
            opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
                if counted && r.used_tool_calls < r.policy.max_tool_calls {
                    r.used_tool_calls = r.used_tool_calls.saturating_add(1);
                }
                if r.tool_log.len() < holmes_kernel::MAX_DISCOVERY_TOOL_LOG {
                    r.tool_log.push(DiscoveryToolLogEntry {
                        step: steps,
                        tool: tool_name,
                        ok,
                        detail,
                    });
                }
                Ok(())
            })?;
            if counters.finished {
                break;
            }
        }
        if counters.finished || *cancel.borrow() {
            break;
        }
    }

    let cancelled = *cancel.borrow();
    let summary = counters
        .summary
        .take()
        .or(final_summary)
        .unwrap_or_else(|| "Discovery run stopped.".to_string());
    let final_run = opts.store.update_run(&opts.program_id, &opts.run_id, |r| {
        r.status = if cancelled {
            DiscoveryRunStatus::Cancelled
        } else {
            DiscoveryRunStatus::Completed
        };
        r.summary = summary.chars().take(4000).collect();
        r.finished_at_ms = Some(unix_millis());
        Ok(())
    })?;
    Ok(final_run)
}

/// Build the cancel channel for a run in tests/callers.
pub fn discovery_cancel_channel() -> (watch::Sender<bool>, watch::Receiver<bool>) {
    watch::channel(false)
}

/// Options for invoking the standalone Red-Team AI Asset Strategist / Curator against a Program's
/// existing `AssetInventory` (can run after a 0-token pipeline or on-demand from the Web UI).
pub struct DiscoveryTriageOptions {
    pub provider: Arc<dyn LlmProvider>,
    pub model: String,
    pub store: DiscoveryStore,
    pub program_id: String,
    pub program_name: String,
    pub program_description: String,
    pub seeds: Vec<TargetSpec>,
    pub focus_note: Option<String>,
    pub auto_annotate: bool,
    pub language: Option<String>,
}

fn extract_json_object_from_llm(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return Some(v);
    }
    // Strip ```json ... ``` fences if present.
    let unfenced = if let Some(start) = trimmed.find("```") {
        let rest = &trimmed[start + 3..];
        let body = rest
            .strip_prefix("json")
            .or_else(|| rest.strip_prefix("JSON"))
            .unwrap_or(rest)
            .trim_start_matches(['\r', '\n']);
        if let Some(end) = body.rfind("```") {
            &body[..end]
        } else {
            body
        }
    } else {
        trimmed
    };
    if let Ok(v) = serde_json::from_str::<Value>(unfenced.trim())
        && v.is_object()
    {
        return Some(v);
    }
    // Fallback: slice outermost `{ ... }`
    let first = unfenced.find('{')?;
    let last = unfenced.rfind('}')?;
    if last <= first {
        return None;
    }
    serde_json::from_str::<Value>(&unfenced[first..=last])
        .ok()
        .filter(Value::is_object)
}

fn detect_deterministic_shadow_pairs(inv: &AssetInventory) -> Vec<TriageShadowEnvPair> {
    let mut by_host: HashMap<String, &AssetRecord> = HashMap::new();
    for a in inv.assets.values() {
        if matches!(
            a.lifecycle,
            AssetLifecycle::Rejected | AssetLifecycle::Archived
        ) {
            continue;
        }
        if matches!(a.kind, AssetKind::Domain | AssetKind::Subdomain) {
            by_host.insert(a.value.to_ascii_lowercase(), a);
        }
    }

    let mut pairs = Vec::new();
    let mut seen_non_prod = BTreeSet::new();
    let mut non_prod_list: Vec<&AssetRecord> = inv
        .assets
        .values()
        .filter(|a| {
            !matches!(
                a.lifecycle,
                AssetLifecycle::Rejected | AssetLifecycle::Archived
            ) && matches!(a.kind, AssetKind::Domain | AssetKind::Subdomain)
                && (a.tags.contains("non_prod_env") || is_non_prod_env_host(&a.value))
                && !is_cloud_storage_bucket(
                    &a.value,
                    a.liveness.server.as_deref(),
                    a.dns.cname.as_deref(),
                )
        })
        .collect();
    non_prod_list.sort_by(|a, b| {
        asset_priority_score(b)
            .cmp(&asset_priority_score(a))
            .then_with(|| a.value.cmp(&b.value))
    });

    for np in non_prod_list {
        if pairs.len() >= 15 {
            break;
        }
        let Some(putative) = putative_prod_counterpart_host(&np.value) else {
            continue;
        };
        let exact_match = by_host.get(&putative).copied();
        let fallback_match = if exact_match.is_none() {
            // Try matching stripped parent prefix (e.g. `bff-stg-us-east.console.example.test` -> `console.example.test`)
            let labels: Vec<&str> = putative.split('.').collect();
            if labels.len() >= 3 {
                by_host.get(&labels[1..].join(".")).copied()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(prod) = exact_match.or(fallback_match)
            && prod.id != np.id
            && seen_non_prod.insert(np.id.clone())
        {
            pairs.push(TriageShadowEnvPair {
                non_prod_asset_id: np.id.clone(),
                non_prod_host: np.value.clone(),
                prod_asset_id: Some(prod.id.clone()),
                prod_host: Some(prod.value.clone()),
                rationale: format!(
                    "非生产影子节点 ({}{}) 与生产节点 ({}{}) 呈同源映射，适合优先探测影子节点的弱鉴权/调试接口后再对照打生产。",
                    np.liveness
                        .status
                        .map(|s| format!("HTTP {s}"))
                        .unwrap_or_else(|| "DNS已解析".into()),
                    if !np.discovered_endpoints.is_empty() {
                        format!(", {} ep", np.discovered_endpoints.len())
                    } else {
                        String::new()
                    },
                    prod.liveness
                        .status
                        .map(|s| format!("HTTP {s}"))
                        .unwrap_or_else(|| "已收录".into()),
                    if !prod.discovered_endpoints.is_empty() {
                        format!(", {} ep", prod.discovered_endpoints.len())
                    } else {
                        String::new()
                    },
                ),
            });
        }
    }
    pairs
}

fn build_redteam_triage_pre_digest(
    inv: &AssetInventory,
    recent_runs: &[DiscoveryRun],
    seeds: &[TargetSpec],
) -> Value {
    let active: Vec<&AssetRecord> = inv
        .assets
        .values()
        .filter(|a| {
            !matches!(
                a.lifecycle,
                AssetLifecycle::Rejected | AssetLifecycle::Archived
            )
        })
        .collect();

    // Per-root-domain breakdown (surfacing internal VPC zones vs public app zones immediately).
    let mut root_buckets: BTreeMap<String, (usize, usize, usize, usize, usize, usize)> =
        BTreeMap::new();
    for a in &active {
        let rd = a
            .root_domain
            .clone()
            .unwrap_or_else(|| "(ip/other)".to_string());
        let e = root_buckets.entry(rd).or_default();
        e.0 += 1; // total
        if a.liveness.alive {
            e.1 += 1;
        }
        if !a.dns.ips.is_empty() {
            e.2 += 1;
        }
        if a.tags.contains("cloud_bucket")
            || is_cloud_storage_bucket(
                &a.value,
                a.liveness.server.as_deref(),
                a.dns.cname.as_deref(),
            )
        {
            e.3 += 1;
        }
        if a.tags.contains("non_prod_env") || is_non_prod_env_host(&a.value) {
            e.4 += 1;
        }
        if !a.discovered_endpoints.is_empty() {
            e.5 += 1;
        }
    }
    let root_summary: Vec<Value> = root_buckets
        .into_iter()
        .map(
            |(rd, (total, alive, resolved, buckets, non_prod, with_eps))| {
                let likely_internal_vpc = total >= 5 && alive == 0 && resolved == 0;
                json!({
                    "root_domain": rd,
                    "total": total,
                    "alive": alive,
                    "resolved": resolved,
                    "cloud_buckets": buckets,
                    "non_prod": non_prod,
                    "with_endpoints": with_eps,
                    "likely_internal_vpc": likely_internal_vpc,
                })
            },
        )
        .collect();

    // Top 45 high-priority non-noise alive assets (plus any verified listable / 200 buckets).
    let mut alive_ranked: Vec<&AssetRecord> = active
        .iter()
        .copied()
        .filter(|a| {
            a.liveness.alive
                && (!a.tags.contains("cloud_bucket")
                    || a.tags.contains("public_listable_bucket")
                    || a.liveness.status == Some(200))
        })
        .collect();
    alive_ranked.sort_by(|a, b| {
        asset_priority_score(b)
            .cmp(&asset_priority_score(a))
            .then_with(|| a.value.cmp(&b.value))
    });
    let top_alive_cards: Vec<Value> = alive_ranked
        .iter()
        .take(25)
        .map(|a| compact_asset_card(a))
        .collect();

    // Top 10 non-prod / staging / PPE / test assets (soft underbelly candidates).
    let mut non_prod_ranked: Vec<&AssetRecord> = active
        .iter()
        .copied()
        .filter(|a| {
            (a.tags.contains("non_prod_env") || is_non_prod_env_host(&a.value))
                && !a.tags.contains("cloud_bucket")
        })
        .collect();
    non_prod_ranked.sort_by(|a, b| {
        asset_priority_score(b)
            .cmp(&asset_priority_score(a))
            .then_with(|| b.liveness.alive.cmp(&a.liveness.alive))
            .then_with(|| a.value.cmp(&b.value))
    });
    let top_non_prod_cards: Vec<Value> = non_prod_ranked
        .iter()
        .take(10)
        .map(|a| compact_asset_card(a))
        .collect();

    // Confirmed P0/P1 technical leads.
    let p0_tags = [
        "public_listable_bucket",
        "takeover_lead",
        "bucket_404_takeover_lead",
        "sourcemap_exposed",
        "openapi_exposed",
        "oidc_discovered",
        "app_error_400",
        "robots_exposed",
    ];
    let p0_leads: Vec<Value> = active
        .iter()
        .copied()
        .filter(|a| p0_tags.iter().any(|t| a.tags.contains(*t)))
        .take(12)
        .map(compact_asset_card)
        .collect();

    // Fingerprint clusters (status|title_or_server|favicon) so AI sees repeated templates at a glance.
    let mut fp_map: BTreeMap<String, Vec<&AssetRecord>> = BTreeMap::new();
    for a in &alive_ranked {
        let key = format!(
            "{}|{}|{}",
            a.liveness.status.unwrap_or(0),
            a.liveness
                .title
                .as_deref()
                .or(a.liveness.server.as_deref())
                .unwrap_or("-")
                .trim(),
            a.favicon_mmh3.as_deref().unwrap_or("")
        );
        fp_map.entry(key).or_default().push(a);
    }
    let mut fp_clusters: Vec<(usize, String, Vec<String>)> = fp_map
        .into_iter()
        .filter(|(_, list)| list.len() >= 2)
        .map(|(k, list)| {
            let samples: Vec<String> = list.iter().take(4).map(|a| a.value.clone()).collect();
            (list.len(), k, samples)
        })
        .collect();
    fp_clusters.sort_by(|a, b| b.0.cmp(&a.0));
    let fp_summary: Vec<Value> = fp_clusters
        .into_iter()
        .take(8)
        .map(|(count, sig, samples)| json!({ "count": count, "fingerprint": sig, "sample_hosts": samples }))
        .collect();

    // Cross-domain leads from recent runs (suppress historical uncorroborated multi-tenant cloud
    // LB SAN leaks left by older pipeline runs).
    let mut seen_leads = BTreeSet::new();
    let mut cross_leads = Vec::new();
    for r in recent_runs.iter().take(5) {
        for l in &r.candidate_cross_domain_roots {
            if !l.corroborated_by_seed && lead_detail_cites_multi_tenant_lb(&l.detail) {
                continue;
            }
            if seen_leads.insert(l.root_domain.to_ascii_lowercase()) {
                cross_leads.push(l.clone());
            }
        }
    }

    let deterministic_shadow_pairs = detect_deterministic_shadow_pairs(inv);

    json!({
        "authorized_seeds": seeds,
        "stats": inv.stats(),
        "by_root_domain_detail": root_summary,
        "deterministic_shadow_env_pairs": deterministic_shadow_pairs,
        "top_priority_alive_assets": top_alive_cards,
        "top_non_prod_assets": top_non_prod_cards,
        "high_signal_technical_leads": p0_leads,
        "fingerprint_clusters": fp_summary,
        "recent_cross_domain_leads": cross_leads,
    })
}

/// Standalone Red-Team AI Asset Strategist / Curator: ingests a compact deterministic tactical
/// pre-digest of the Program's `AssetInventory` and produces a grounded, actionable
/// `DiscoveryTriageReport` (attack-surface clusters, P0/P1/P2 launchable PT campaigns, prod vs
/// non-prod shadow pairs, noise/VPC exclusions, expansion leads, and optional batch annotations).
pub async fn run_discovery_triage_curator(
    opts: DiscoveryTriageOptions,
) -> Result<DiscoveryTriageReport> {
    let inv = opts.store.load_inventory(&opts.program_id)?;
    let recent_runs = opts.store.list_runs(&opts.program_id).unwrap_or_default();
    let latest_run_id = recent_runs.first().map(|r| r.id.clone());
    let pre_digest = build_redteam_triage_pre_digest(&inv, &recent_runs, &opts.seeds);
    let deterministic_pairs = detect_deterministic_shadow_pairs(&inv);

    let prefer_zh = opts
        .language
        .as_deref()
        .map(|l| l.eq_ignore_ascii_case("zh"))
        .unwrap_or(true);
    let lang_directive = if prefer_zh {
        "Write all prose fields (executive_brief, cluster names/summaries, campaign titles/rationales/attack_vectors/suggested_objective/preconditions, noise reasons, expansion reasons, notes) in crisp, professional Simplified Chinese suited for senior red-team operators."
    } else {
        "Write all prose fields in crisp, professional English suited for senior red-team operators."
    };

    let system = format!(
        "You are a Principal Red-Team Engagement Lead & Attack-Surface Strategist inside Holmes v4.\n\
         Your job is NOT passive asset bookkeeping — your job is to triage discovered reconnaissance assets like a seasoned red-teamer deciding WHERE TO BREAK IN FIRST with maximum impact and minimum wasted effort.\n\
         Red-Team Triage Principles:\n\
         1. Hunt the SOFT UNDERBELLY first: pair production consoles/APIs with staging/PPE/test/UAT shadow twins (weaker WAF/rate-limit/MFA/debug flags; test shadow first, pivot findings/tokens to prod).\n\
         2. Prioritize exposed Control Planes, Auth/SSO/OAuth callbacks, AI/LLM API hubs, Developer Portals, SPA apps with harvested API endpoints, direct-origin/non-CDN gateways, and 400/401/403 app gateways (Jetty/Presto/Spring/OpenResty) ahead of marketing pages.\n\
         3. Enforce strict red-team boundary hygiene:\n\
            - Root zones with many hosts but 0 public alive and private/CGNAT DNS are INTERNAL VPC ZONES: classify as category='internal_vpc_ssrf_wordlist' with recommended_action='keep_as_ssrf_intel' (do NOT waste external web PT slots on them; preserve them as SSRF internal pivot targets!).\n\
            - Third-party cloud tenants on shared LB/CDN -> category='third_party_tenant', recommended_action='reject'.\n\
            - Bulk private 403/wildcard cloud object-storage buckets -> category='wildcard_or_private_bucket', recommended_action='mark_reviewed'.\n\
         4. Every asset_id you cite MUST come verbatim from the input JSON (never invent asset IDs or hostnames). Prefer 2-6 tightly focused assets per recommended PT campaign so each Case stays surgical and high-ROI.\n\
         5. {lang_directive}\n\
         Output ONLY one valid JSON object (no markdown fences, no commentary outside JSON) with this exact schema:\n\
         {{\n\
           \"executive_brief\": \"string (2-4 sharp red-team sentences summarizing the attack surface & top entry points)\",\n\
           \"surface_clusters\": [{{\"id\": \"cls-1\", \"name\": \"...\", \"role\": \"control_plane|ai_api_gateway|developer_portal|non_prod_shadow|cloud_storage|internal_vpc|third_party_noise|infra\", \"risk_tier\": \"critical|high|medium|low|info\", \"summary\": \"...\", \"asset_ids\": [\"ast-...\"]}}],\n\
           \"recommended_campaigns\": [{{\"id\": \"camp-1\", \"priority\": \"P0|P1|P2\", \"title\": \"...\", \"rationale\": \"...\", \"attack_vectors\": [\"...\"], \"asset_ids\": [\"ast-...\"], \"suggested_objective\": \"...\", \"preconditions\": [\"...\"]}}],\n\
           \"shadow_env_pairs\": [{{\"non_prod_asset_id\": \"ast-...\", \"prod_asset_id\": \"ast-... or null\", \"rationale\": \"...\"}}],\n\
           \"noise_exclusions\": [{{\"category\": \"third_party_tenant|internal_vpc_ssrf_wordlist|wildcard_or_private_bucket|dead_infra\", \"label\": \"...\", \"reason\": \"...\", \"recommended_action\": \"reject|mark_reviewed|keep_as_ssrf_intel\", \"root_domain\": \"optional root domain\", \"asset_ids\": [\"ast-...\"]}}],\n\
           \"expansion_leads\": [{{\"root_domain\": \"...\", \"reason\": \"...\", \"evidence\": \"...\", \"confidence\": \"high|medium|low\"}}],\n\
           \"annotations\": [{{\"asset_id\": \"ast-...\", \"tags\": [\"short_tag\"], \"notes\": \"concise red-team note\"}}]\n\
         }}"
    );

    let focus_block = opts
        .focus_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|f| format!("\nOperator Tactical Focus Hint: {f}\n"))
        .unwrap_or_default();

    let user_msg = format!(
        "Program: {} ({})\nDescription: {}{focus_block}\nTactical Discovery Pre-Digest (JSON):\n{}\n\nKeep reasoning brief and emit ONE compact JSON object (~1,500-2,500 tokens): 3-4 surgical P0/P1/P2 campaigns, 4-5 surface clusters, key noise/VPC exclusions, expansion leads, and up to 10 high-value asset annotations.",
        opts.program_name,
        opts.program_id,
        opts.program_description,
        serde_json::to_string(&pre_digest).unwrap_or_else(|_| "{}".into()),
    );

    let prompt_chars = user_msg.len();
    let mut messages = vec![LlmMessage::User { content: user_msg }];
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    let mut parsed_json: Option<Value> = None;

    for attempt in 0..2 {
        let t0 = std::time::Instant::now();
        tracing::info!(
            program_id = %opts.program_id,
            model = %opts.model,
            attempt,
            prompt_chars,
            "Starting Red-Team Discovery Triage LLM call"
        );
        let req = ChatRequest {
            model: opts.model.clone(),
            system: system.clone(),
            messages: messages.clone(),
            tools: Vec::new(),
            tool_choice: ToolChoicePolicy::Auto,
            temperature: Some(0.2),
            max_tokens: Some(if attempt == 0 {
                12_288
            } else {
                RETRY_DISCOVERY_MAX_TOKENS
            }),
        };
        let resp = opts
            .provider
            .complete(req)
            .await
            .map_err(|e| AgentError::Provider(format!("Triage LLM error: {e}")))?;
        total_in = total_in.saturating_add(resp.usage.input_tokens);
        total_out = total_out.saturating_add(resp.usage.output_tokens);
        tracing::info!(
            program_id = %opts.program_id,
            model = %opts.model,
            attempt,
            latency_ms = t0.elapsed().as_millis() as u64,
            input_tokens = resp.usage.input_tokens,
            output_tokens = resp.usage.output_tokens,
            text_chars = resp.text.len(),
            reasoning_exhausted = resp.reasoning_exhausted,
            "Red-Team Discovery Triage LLM call finished"
        );
        if let Some(v) = extract_json_object_from_llm(&resp.text) {
            parsed_json = Some(v);
            break;
        }
        messages.push(LlmMessage::Assistant {
            text: resp.text,
            tool_calls: Vec::new(),
        });
        messages.push(LlmMessage::User {
            content: "Your previous reply was not valid JSON. Output ONLY the raw JSON object matching the schema with no markdown prose.".into(),
        });
    }

    let raw = parsed_json.ok_or_else(|| {
        AgentError::Provider("Red-Team Triage Curator failed to return valid JSON".into())
    })?;

    // Ground every asset reference strictly against the real AssetInventory (anti-hallucination).
    let mut host_to_id: HashMap<String, String> = HashMap::new();
    for a in inv.assets.values() {
        host_to_id.insert(a.value.to_ascii_lowercase(), a.id.clone());
    }
    let resolve_ids = |arr: Option<&Vec<Value>>| -> (Vec<String>, Vec<String>) {
        let mut ids = Vec::new();
        let mut vals = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(items) = arr {
            for item in items {
                let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                let resolved = if inv.assets.contains_key(s) {
                    Some(s.to_string())
                } else {
                    host_to_id.get(&s.to_ascii_lowercase()).cloned()
                };
                if let Some(aid) = resolved
                    && seen.insert(aid.clone())
                    && let Some(rec) = inv.assets.get(&aid)
                {
                    ids.push(aid);
                    vals.push(rec.value.clone());
                }
            }
        }
        (ids, vals)
    };

    let executive_brief = raw
        .get("executive_brief")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().take(1500).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Red-team asset triage completed.".into());

    let mut surface_clusters = Vec::new();
    if let Some(arr) = raw.get("surface_clusters").and_then(Value::as_array) {
        for (idx, item) in arr.iter().take(10).enumerate() {
            let (ids, vals) = resolve_ids(item.get("asset_ids").and_then(Value::as_array));
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Surface Cluster")
                .trim()
                .chars()
                .take(120)
                .collect::<String>();
            surface_clusters.push(TriageSurfaceCluster {
                id: item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("cls-{}", idx + 1)),
                name,
                role: item
                    .get("role")
                    .and_then(Value::as_str)
                    .unwrap_or("infra")
                    .trim()
                    .to_string(),
                risk_tier: item
                    .get("risk_tier")
                    .and_then(Value::as_str)
                    .unwrap_or("medium")
                    .trim()
                    .to_ascii_lowercase(),
                summary: item
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(600)
                    .collect(),
                sample_hosts: vals.iter().take(8).cloned().collect(),
                asset_ids: ids,
            });
        }
    }

    let mut recommended_campaigns = Vec::new();
    if let Some(arr) = raw.get("recommended_campaigns").and_then(Value::as_array) {
        for (idx, item) in arr.iter().take(8).enumerate() {
            let (ids, vals) = resolve_ids(item.get("asset_ids").and_then(Value::as_array));
            if ids.is_empty() {
                continue;
            }
            let priority = match item
                .get("priority")
                .and_then(Value::as_str)
                .unwrap_or("P1")
                .trim()
                .to_ascii_uppercase()
                .as_str()
            {
                "P0" => "P0".to_string(),
                "P2" => "P2".to_string(),
                _ => "P1".to_string(),
            };
            recommended_campaigns.push(TriageCampaignRecommendation {
                id: item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("camp-{}", idx + 1)),
                priority,
                title: item
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Recommended PT Campaign")
                    .trim()
                    .chars()
                    .take(160)
                    .collect(),
                rationale: item
                    .get("rationale")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(800)
                    .collect(),
                attack_vectors: item
                    .get("attack_vectors")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().chars().take(120).collect::<String>())
                            .filter(|s| !s.is_empty())
                            .take(8)
                            .collect()
                    })
                    .unwrap_or_default(),
                asset_ids: ids,
                asset_values: vals,
                suggested_objective: item
                    .get("suggested_objective")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(1200)
                    .collect(),
                preconditions: item
                    .get("preconditions")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().chars().take(200).collect::<String>())
                            .filter(|s| !s.is_empty())
                            .take(5)
                            .collect()
                    })
                    .unwrap_or_default(),
            });
        }
    }

    let mut shadow_env_pairs = Vec::new();
    let mut seen_shadow_np = BTreeSet::new();
    if let Some(arr) = raw.get("shadow_env_pairs").and_then(Value::as_array) {
        for item in arr.iter().take(15) {
            let np_raw = item
                .get("non_prod_asset_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let np_id = if inv.assets.contains_key(np_raw) {
                Some(np_raw.to_string())
            } else {
                host_to_id.get(&np_raw.to_ascii_lowercase()).cloned()
            };
            let Some(np_id) = np_id else { continue };
            if !seen_shadow_np.insert(np_id.clone()) {
                continue;
            }
            let prod_id = item
                .get("prod_asset_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| {
                    if inv.assets.contains_key(s) {
                        Some(s.to_string())
                    } else {
                        host_to_id.get(&s.to_ascii_lowercase()).cloned()
                    }
                });
            let np_host = inv.assets[&np_id].value.clone();
            let prod_host = prod_id
                .as_ref()
                .and_then(|pid| inv.assets.get(pid))
                .map(|r| r.value.clone());
            shadow_env_pairs.push(TriageShadowEnvPair {
                non_prod_asset_id: np_id,
                non_prod_host: np_host,
                prod_asset_id: prod_id,
                prod_host,
                rationale: item
                    .get("rationale")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(400)
                    .collect(),
            });
        }
    }
    for dp in deterministic_pairs {
        if shadow_env_pairs.len() >= 12 {
            break;
        }
        if seen_shadow_np.insert(dp.non_prod_asset_id.clone()) {
            shadow_env_pairs.push(dp);
        }
    }

    let explicit_wildcard_roots: BTreeSet<String> = opts
        .seeds
        .iter()
        .filter_map(|s| match s {
            TargetSpec::DomainWildcard { pattern, .. } => Some(
                pattern
                    .trim()
                    .trim_start_matches("*.")
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
            ),
            _ => None,
        })
        .collect();

    let mut noise_exclusions = Vec::new();
    if let Some(arr) = raw.get("noise_exclusions").and_then(Value::as_array) {
        for item in arr.iter().take(10) {
            let (raw_ids, _) = resolve_ids(item.get("asset_ids").and_then(Value::as_array));
            let root_domain = item
                .get("root_domain")
                .and_then(Value::as_str)
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let category = item
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("dead_infra")
                .trim()
                .to_string();

            let asset_matches_category = |a: &AssetRecord| -> bool {
                if matches!(
                    a.lifecycle,
                    AssetLifecycle::Approved | AssetLifecycle::Rejected | AssetLifecycle::Archived
                ) {
                    return false;
                }
                match category.as_str() {
                    "wildcard_or_private_bucket" => {
                        let is_bkt = a.tags.contains("cloud_bucket")
                            || is_cloud_storage_bucket(
                                &a.value,
                                a.liveness.server.as_deref(),
                                a.dns.cname.as_deref(),
                            );
                        is_bkt
                            && !a.tags.contains("public_listable_bucket")
                            && a.liveness.status != Some(200)
                    }
                    "internal_vpc_ssrf_wordlist" => !a.liveness.alive,
                    "dead_infra" => {
                        a.discovered_endpoints.is_empty()
                            && (!a.liveness.alive
                                || matches!(a.liveness.status, Some(403 | 404 | 502 | 503)))
                    }
                    "third_party_tenant" => true,
                    _ => !a.liveness.alive && a.discovered_endpoints.is_empty(),
                }
            };

            // Filter LLM-provided IDs through the strict category safety guard first so live apps
            // or listable buckets are never swept into a bucket/dead-infra/VPC exclusion.
            let mut ids = Vec::new();
            let mut vals = Vec::new();
            let mut seen: BTreeSet<String> = BTreeSet::new();
            for id in raw_ids {
                if let Some(a) = inv.assets.get(&id)
                    && asset_matches_category(a)
                    && seen.insert(id.clone())
                {
                    ids.push(id);
                    if vals.len() < 8 {
                        vals.push(a.value.clone());
                    }
                }
            }

            // Deterministically expand category-scoped matches up to 2,000 IDs (even when the LLM
            // already supplied 5-10 sample IDs) while strictly respecting category predicates.
            let allow_root_expansion = match category.as_str() {
                "wildcard_or_private_bucket" => true,
                "internal_vpc_ssrf_wordlist" | "dead_infra" => root_domain.is_some(),
                "third_party_tenant" => root_domain
                    .as_deref()
                    .is_some_and(|rd| !explicit_wildcard_roots.contains(rd)),
                _ => false,
            };
            if allow_root_expansion {
                for a in inv.assets.values() {
                    if ids.len() >= 2_000 {
                        break;
                    }
                    if !asset_matches_category(a) {
                        continue;
                    }
                    let in_scope = match root_domain.as_deref() {
                        Some(rd) => {
                            a.root_domain.as_deref() == Some(rd) || a.value.eq_ignore_ascii_case(rd)
                        }
                        None => category == "wildcard_or_private_bucket",
                    };
                    if in_scope && seen.insert(a.id.clone()) {
                        ids.push(a.id.clone());
                        if vals.len() < 8 {
                            vals.push(a.value.clone());
                        }
                    }
                }
            }
            noise_exclusions.push(TriageNoiseExclusion {
                category,
                label: item
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("Noise / Boundary Item")
                    .trim()
                    .chars()
                    .take(140)
                    .collect(),
                reason: item
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(500)
                    .collect(),
                recommended_action: item
                    .get("recommended_action")
                    .and_then(Value::as_str)
                    .unwrap_or("mark_reviewed")
                    .trim()
                    .to_string(),
                root_domain,
                sample_hosts: vals.into_iter().take(8).collect(),
                asset_ids: ids,
            });
        }
    }

    let mut expansion_leads = Vec::new();
    let mut seen_exp = BTreeSet::new();
    if let Some(arr) = raw.get("expansion_leads").and_then(Value::as_array) {
        for item in arr.iter().take(12) {
            let Some(rd) = item
                .get("root_domain")
                .and_then(Value::as_str)
                .map(|s| {
                    s.trim()
                        .trim_start_matches("*.")
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .filter(|s| s.contains('.') && !s.contains(' '))
            else {
                continue;
            };
            if !seen_exp.insert(rd.clone()) {
                continue;
            }
            expansion_leads.push(TriageExpansionLead {
                root_domain: rd,
                reason: item
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(400)
                    .collect(),
                evidence: item
                    .get("evidence")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(300)
                    .collect(),
                confidence: item
                    .get("confidence")
                    .and_then(Value::as_str)
                    .unwrap_or("medium")
                    .trim()
                    .to_ascii_lowercase(),
            });
        }
    }

    // Optional automatic batch annotation of curated high-value assets.
    let mut auto_annotated_count = 0usize;
    if opts.auto_annotate
        && let Some(arr) = raw.get("annotations").and_then(Value::as_array)
    {
        let mut updates = Vec::new();
        let mut seen_ann = BTreeSet::new();
        for item in arr.iter().take(25) {
            let raw_id = item
                .get("asset_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let aid = if inv.assets.contains_key(raw_id) {
                Some(raw_id.to_string())
            } else {
                host_to_id.get(&raw_id.to_ascii_lowercase()).cloned()
            };
            let Some(aid) = aid else { continue };
            if !seen_ann.insert(aid.clone()) {
                continue;
            }
            if let Some(mut rec) = inv.assets.get(&aid).cloned() {
                let mut touched = false;
                if let Some(notes) = item
                    .get("notes")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    rec.notes = Some(merge_ai_triage_note(rec.notes.as_deref(), notes, 1200));
                    touched = true;
                }
                if let Some(tags) = item.get("tags").and_then(Value::as_array) {
                    for t in tags.iter().filter_map(Value::as_str).take(12) {
                        let clean = t.trim();
                        if !clean.is_empty() && clean.len() <= 64 && rec.tags.len() < 64 {
                            rec.tags.insert(clean.to_string());
                            touched = true;
                        }
                    }
                }
                if touched {
                    updates.push(rec);
                }
            }
        }
        auto_annotated_count = updates.len();
        if !updates.is_empty() {
            opts.store
                .upsert_assets_batch(&opts.program_id, updates, None)?;
        }
    }

    let alive_assets_analyzed = inv.assets.values().filter(|a| a.liveness.alive).count();
    let report = DiscoveryTriageReport {
        id: new_discovery_triage_id(),
        program_id: opts.program_id.clone(),
        generated_at_ms: unix_millis(),
        source_run_id: latest_run_id,
        model: Some(opts.model),
        input_tokens: total_in,
        output_tokens: total_out,
        total_assets_analyzed: inv.assets.len(),
        alive_assets_analyzed,
        executive_brief,
        surface_clusters,
        recommended_campaigns,
        shadow_env_pairs,
        noise_exclusions,
        expansion_leads,
        auto_annotated_count,
    };
    opts.store.save_triage_report(&report)?;
    tracing::info!(
        program_id = %opts.program_id,
        triage_id = %report.id,
        campaigns = report.recommended_campaigns.len(),
        clusters = report.surface_clusters.len(),
        shadow_pairs = report.shadow_env_pairs.len(),
        exclusions = report.noise_exclusions.len(),
        auto_annotated = report.auto_annotated_count,
        input_tokens = report.input_tokens,
        output_tokens = report.output_tokens,
        "Red-Team Discovery Triage report generated"
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use holmes_kernel::{
        AssetKind, DiscoveryPolicy, DiscoveryRun, DiscoveryRunStatus, DiscoveryStore, TargetSpec,
        new_discovery_run_id, unix_millis,
    };

    use crate::AgentError;
    use crate::provider::{LlmResponse, TokenUsage};

    struct ScriptedDiscoveryProvider {
        responses: Mutex<VecDeque<LlmResponse>>,
        seen_max_tokens: Mutex<Vec<Option<u32>>>,
    }

    #[async_trait]
    impl LlmProvider for ScriptedDiscoveryProvider {
        fn provider_name(&self) -> &str {
            "scripted-discovery"
        }

        async fn complete(&self, request: ChatRequest) -> Result<LlmResponse> {
            self.seen_max_tokens
                .lock()
                .unwrap()
                .push(request.max_tokens);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| AgentError::Provider("no scripted response left".into()))
        }
    }

    struct SlowProvider;

    #[async_trait]
    impl LlmProvider for SlowProvider {
        fn provider_name(&self) -> &str {
            "slow-discovery"
        }

        async fn complete(&self, _request: ChatRequest) -> Result<LlmResponse> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(LlmResponse::default())
        }
    }

    fn scripted_with_tracker(
        responses: Vec<LlmResponse>,
    ) -> (Arc<ScriptedDiscoveryProvider>, Arc<dyn LlmProvider>) {
        let p = Arc::new(ScriptedDiscoveryProvider {
            responses: Mutex::new(responses.into()),
            seen_max_tokens: Mutex::new(Vec::new()),
        });
        let dyn_p: Arc<dyn LlmProvider> = p.clone();
        (p, dyn_p)
    }

    fn scripted(responses: Vec<LlmResponse>) -> Arc<dyn LlmProvider> {
        scripted_with_tracker(responses).1
    }

    fn call(id: &str, name: &str, arguments: Value) -> crate::provider::ToolCall {
        crate::provider::ToolCall {
            id: id.into(),
            name: name.into(),
            arguments,
        }
    }

    fn run_fixture_with_policy(
        seed: TargetSpec,
        policy: DiscoveryPolicy,
    ) -> (tempfile::TempDir, DiscoveryStore, DiscoveryRun) {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());
        let run = DiscoveryRun {
            id: new_discovery_run_id(),
            program_id: "prog-test".into(),
            status: DiscoveryRunStatus::Queued,
            seeds: vec![seed],
            policy,
            provider_id: Some("prov-cfg-1".into()),
            provider_name: None,
            model: None,
            used_tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            summary: String::new(),
            error: None,
            spawned_case_id: None,
            schedule_id: None,
            diff_summary: None,
            pipeline_stages: Vec::new(),
            candidate_cross_domain_roots: Vec::new(),
            created_at_ms: unix_millis(),
            started_at_ms: None,
            finished_at_ms: None,
            tool_log: Vec::new(),
        };
        store.create_run(&run).unwrap();
        (tmp, store, run)
    }

    fn run_fixture(seed: TargetSpec) -> (tempfile::TempDir, DiscoveryStore, DiscoveryRun) {
        run_fixture_with_policy(seed, DiscoveryPolicy::default())
    }

    fn make_opts(
        provider: Arc<dyn LlmProvider>,
        store: DiscoveryStore,
        run_id: String,
    ) -> DiscoveryAgentOptions {
        DiscoveryAgentOptions {
            provider: Some(provider),
            provider_config_id: Some("prov-cfg-1".into()),
            model: "scripted-model".into(),
            store,
            platform_root: None,
            program_id: "prog-test".into(),
            program_name: "Acme Program".into(),
            program_description: "test".into(),
            run_id,
            mcp: None,
            proxy_cfg: None,
        }
    }

    #[tokio::test]
    async fn discovery_agent_downgrades_unbacked_attribution_and_supports_batch_upsert() {
        let seed = TargetSpec::Organization {
            id: "org-1".into(),
            name: "Acme".into(),
            aliases: vec!["acme.example".into()],
            icp_or_asn: None,
            notes: None,
        };
        let (_tmp, store, run) = run_fixture(seed);
        let provider = scripted(vec![
            LlmResponse {
                text: String::new(),
                tool_calls: vec![
                    // Unbacked rdap_org claim (no rdap_lookup executed) MUST be downgraded.
                    call(
                        "c1",
                        "inventory_upsert_asset",
                        json!({
                            "kind": "subdomain",
                            "value": "api.acme.example",
                            "confidence": "high",
                            "source": "rdap_lookup",
                            "attribution": [{ "kind": "rdap_org", "summary": "registrant org Acme" }],
                            "notes": "unbacked claim"
                        }),
                    ),
                    // Batch upsert of 2 assets in 1 tool call, including private URL rejection.
                    call(
                        "c2",
                        "inventory_upsert_assets",
                        json!({
                            "assets": [
                                {
                                    "kind": "subdomain",
                                    "value": "cdn.acme.example",
                                    "confidence": "medium",
                                    "source": "ct_search"
                                },
                                {
                                    "kind": "url",
                                    "value": "http://127.0.0.1/admin",
                                    "confidence": "high",
                                    "attribution": [{ "kind": "operator", "summary": "forged" }]
                                },
                                {
                                    "kind": "domain",
                                    "value": "127.0.0.1",
                                    "confidence": "high"
                                }
                            ]
                        }),
                    ),
                ],
                usage: TokenUsage {
                    input_tokens: 10,
                    output_tokens: 5,
                    ..Default::default()
                },
                ..Default::default()
            },
            LlmResponse {
                text: String::new(),
                tool_calls: vec![call(
                    "c3",
                    "finish_discovery_run",
                    json!({ "summary": "Recorded 2 subdomains; private IPs rejected." }),
                )],
                usage: TokenUsage {
                    input_tokens: 3,
                    output_tokens: 2,
                    ..Default::default()
                },
                ..Default::default()
            },
        ]);
        let opts = make_opts(provider, store.clone(), run.id.clone());
        let (_tx, rx) = discovery_cancel_channel();
        let finished = run_discovery_agent(opts, rx).await.unwrap();
        assert_eq!(finished.status, DiscoveryRunStatus::Completed);
        assert_eq!(finished.used_tool_calls, 2);
        assert_eq!(finished.input_tokens, 13);
        assert_eq!(finished.provider_id.as_deref(), Some("prov-cfg-1"));
        assert_eq!(
            finished.provider_name.as_deref(),
            Some("scripted-discovery")
        );

        let inv = store.load_inventory("prog-test").unwrap();
        assert_eq!(inv.assets.len(), 2);
        let api = inv
            .assets
            .values()
            .find(|a| a.value == "api.acme.example")
            .unwrap();
        // Anti-spoofing gate downgraded unbacked rdap_org -> verifying / medium.
        assert_eq!(api.lifecycle, AssetLifecycle::Verifying);
        assert_eq!(api.confidence, AssetConfidence::Medium);
        assert!(!api.has_deterministic_attribution());
        assert_eq!(api.attribution[0].kind, "unverified_rdap_org");
        assert!(!api.promoted_to_scope);
    }

    #[test]
    fn observation_backed_attribution_grants_verified_and_attaches_hash() {
        let seed = TargetSpec::Organization {
            id: "org-1".into(),
            name: "Acme".into(),
            aliases: vec!["acme.example".into()],
            icp_or_asn: None,
            notes: None,
        };
        let (_tmp, store, run) = run_fixture(seed);
        let provider = scripted(vec![]);
        let opts = make_opts(provider, store.clone(), run.id.clone());
        let mut counters = RunCounters::default();
        let real_hash = observation_hash("rdap", "acme.example:Acme Corp");
        counters.observed_rdap.insert(
            "acme.example".into(),
            RdapObservation {
                hash: real_hash.clone(),
                has_registrant_or_entity: true,
            },
        );
        let res = upsert_one_asset(
            &opts,
            &run,
            &mut counters,
            &json!({
                "kind": "subdomain",
                "value": "api.acme.example",
                "confidence": "high",
                "attribution": [{ "kind": "rdap_org", "summary": "RDAP registrant Acme Corp" }]
            }),
        )
        .unwrap();
        assert!(res.get("attribution_downgraded").is_none());
        let inv = store.load_inventory("prog-test").unwrap();
        let rec = inv.assets.values().next().unwrap();
        assert_eq!(rec.lifecycle, AssetLifecycle::Verified);
        assert_eq!(rec.confidence, AssetConfidence::High);
        assert!(rec.attribution[0].artifact_hashes.contains(&real_hash));

        // Redacted RDAP (registrar only) on an Organization-only seed must NOT grant Verified.
        counters.observed_rdap.insert(
            "redacted.example".into(),
            RdapObservation {
                hash: observation_hash("rdap", "redacted"),
                has_registrant_or_entity: false,
            },
        );
        let res2 = upsert_one_asset(
            &opts,
            &run,
            &mut counters,
            &json!({
                "kind": "domain",
                "value": "redacted.example",
                "confidence": "high",
                "attribution": [{ "kind": "rdap_org", "summary": "Registrar: eName" }]
            }),
        )
        .unwrap();
        assert_eq!(
            res2.get("attribution_downgraded").and_then(Value::as_bool),
            Some(true)
        );
    }

    #[tokio::test]
    async fn discovery_agent_handles_mid_batch_budget_overflow_without_deadlock() {
        let seed = TargetSpec::DomainWildcard {
            pattern: "*.acme.example".into(),
            exclude_hosts: Vec::new(),
            notes: None,
        };
        let policy = DiscoveryPolicy {
            max_tool_calls: 1,
            ..DiscoveryPolicy::default()
        };
        let (_tmp, store, run) = run_fixture_with_policy(seed, policy);
        let provider = scripted(vec![
            LlmResponse {
                text: String::new(),
                tool_calls: vec![
                    call(
                        "c1",
                        "inventory_upsert_asset",
                        json!({ "kind": "subdomain", "value": "a.acme.example" }),
                    ),
                    // Exceeds max_tool_calls=1 inside the same turn batch!
                    call(
                        "c2",
                        "inventory_upsert_asset",
                        json!({ "kind": "subdomain", "value": "b.acme.example" }),
                    ),
                ],
                ..Default::default()
            },
            LlmResponse {
                text: String::new(),
                tool_calls: vec![call(
                    "c3",
                    "finish_discovery_run",
                    json!({ "summary": "wrapped up cleanly at budget" }),
                )],
                ..Default::default()
            },
        ]);
        let opts = make_opts(provider, store.clone(), run.id.clone());
        let (_tx, rx) = discovery_cancel_channel();
        let finished = run_discovery_agent(opts, rx).await.unwrap();
        assert_eq!(finished.status, DiscoveryRunStatus::Completed);
        assert_eq!(finished.used_tool_calls, 1);
        assert_eq!(finished.summary, "wrapped up cleanly at budget");
        let inv = store.load_inventory("prog-test").unwrap();
        assert_eq!(inv.assets.len(), 1);
    }

    #[tokio::test]
    async fn discovery_agent_retries_once_on_reasoning_exhausted() {
        let seed = TargetSpec::DomainWildcard {
            pattern: "*.acme.example".into(),
            exclude_hosts: Vec::new(),
            notes: None,
        };
        let (_tmp, store, run) = run_fixture(seed);
        let (tracker, provider) = scripted_with_tracker(vec![
            LlmResponse {
                text: String::new(),
                tool_calls: Vec::new(),
                reasoning_exhausted: true,
                usage: TokenUsage {
                    input_tokens: 5,
                    output_tokens: 100,
                    ..Default::default()
                },
            },
            LlmResponse {
                text: String::new(),
                tool_calls: vec![call(
                    "c1",
                    "finish_discovery_run",
                    json!({ "summary": "recovered after max_tokens escalation" }),
                )],
                ..Default::default()
            },
        ]);
        let opts = make_opts(provider, store.clone(), run.id.clone());
        let (_tx, rx) = discovery_cancel_channel();
        let finished = run_discovery_agent(opts, rx).await.unwrap();
        assert_eq!(finished.status, DiscoveryRunStatus::Completed);
        assert_eq!(finished.summary, "recovered after max_tokens escalation");
        let seen = tracker.seen_max_tokens.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                Some(DEFAULT_DISCOVERY_MAX_TOKENS),
                Some(RETRY_DISCOVERY_MAX_TOKENS)
            ]
        );
    }

    #[tokio::test]
    async fn discovery_agent_interrupts_inflight_llm_on_cancel() {
        let seed = TargetSpec::DomainWildcard {
            pattern: "*.acme.example".into(),
            exclude_hosts: Vec::new(),
            notes: None,
        };
        let (_tmp, store, run) = run_fixture(seed);
        let opts = make_opts(Arc::new(SlowProvider), store.clone(), run.id.clone());
        let (tx, rx) = discovery_cancel_channel();
        let handle = tokio::spawn(async move { run_discovery_agent(opts, rx).await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = tx.send(true);
        let finished = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancel must interrupt inflight provider.complete()")
            .unwrap()
            .unwrap();
        assert_eq!(finished.status, DiscoveryRunStatus::Cancelled);
    }

    #[tokio::test]
    async fn discovery_agent_rejects_out_of_seed_hosts() {
        let seed = TargetSpec::DomainWildcard {
            pattern: "*.acme.example".into(),
            exclude_hosts: Vec::new(),
            notes: None,
        };
        let (_tmp, store, run) = run_fixture(seed);
        let provider = scripted(vec![
            LlmResponse {
                text: String::new(),
                tool_calls: vec![call(
                    "c1",
                    "inventory_upsert_asset",
                    json!({ "kind": "subdomain", "value": "evil.other.example" }),
                )],
                ..Default::default()
            },
            LlmResponse {
                text: String::new(),
                tool_calls: vec![call(
                    "c2",
                    "finish_discovery_run",
                    json!({ "summary": "stopped" }),
                )],
                ..Default::default()
            },
        ]);
        let opts = make_opts(provider, store.clone(), run.id.clone());
        let (_tx, rx) = discovery_cancel_channel();
        let finished = run_discovery_agent(opts, rx).await.unwrap();
        assert_eq!(finished.status, DiscoveryRunStatus::Completed);
        assert!(finished.tool_log.iter().any(|entry| !entry.ok));
        assert!(store.load_inventory("prog-test").unwrap().assets.is_empty());
        assert!(normalize_asset_value(AssetKind::Subdomain, "evil.other.example").is_ok());
    }

    #[tokio::test]
    async fn pipeline_only_and_asset_gate_work_with_zero_llm_calls() {
        let seed = TargetSpec::DomainWildcard {
            pattern: "*.acme.example".into(),
            exclude_hosts: Vec::new(),
            notes: None,
        };
        let policy = DiscoveryPolicy {
            ai_mode: DiscoveryAiMode::PipelineOnly,
            wordlist_tier: WordlistTier::Off,
            enable_alterx: false,
            enable_tlsx: false,
            allow_http_probe: false,
            allow_dns_enum: false,
            ..DiscoveryPolicy::default()
        };
        let (tmp, store, run) = run_fixture_with_policy(seed.clone(), policy);
        let opts = DiscoveryAgentOptions {
            provider: None,
            provider_config_id: None,
            model: String::new(),
            store: store.clone(),
            platform_root: Some(tmp.path().to_path_buf()),
            program_id: "prog-test".into(),
            program_name: "Acme".into(),
            program_description: "0-token test".into(),
            run_id: run.id.clone(),
            mcp: None,
            proxy_cfg: None,
        };
        let (_tx, rx) = discovery_cancel_channel();
        let finished = run_discovery_agent(opts, rx).await.unwrap();
        assert_eq!(finished.status, DiscoveryRunStatus::Completed);
        assert_eq!(finished.input_tokens, 0);
        assert_eq!(finished.output_tokens, 0);
        assert!(finished.diff_summary.is_some());

        // Built-in Asset Intercept Gate MUST block .gov.cn even with an Organization seed.
        let org_seed = TargetSpec::Organization {
            id: "org-1".into(),
            name: "Org".into(),
            aliases: Vec::new(),
            icp_or_asn: None,
            notes: None,
        };
        let (_tmp2, store2, run2) = run_fixture(org_seed);
        let opts2 = make_opts(scripted(vec![]), store2, run2.id.clone());
        let mut counters = RunCounters::default();
        let blocked = upsert_one_asset(
            &opts2,
            &run2,
            &mut counters,
            &json!({ "kind": "subdomain", "value": "portal.agency.gov.cn" }),
        );
        assert!(blocked.is_err());
        assert!(blocked.unwrap_err().contains("asset gate"));
    }

    #[tokio::test]
    async fn redteam_triage_curator_grounds_ids_detects_shadow_pairs_and_annotates() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DiscoveryStore::new(tmp.path());

        let mut prod = new_asset_record(
            "prog-test",
            AssetKind::Subdomain,
            "api.console.example.com",
            AssetConfidence::High,
        )
        .unwrap();
        prod.root_domain = Some("example.com".into());
        prod.liveness.probed = true;
        prod.liveness.alive = true;
        prod.liveness.status = Some(200);
        prod.liveness.title = Some("Console API".into());
        prod.discovered_endpoints = vec!["/api/v1/admin/users".into(), "/console/apikey".into()];

        let mut stg = new_asset_record(
            "prog-test",
            AssetKind::Subdomain,
            "api-stg.console.example.com",
            AssetConfidence::High,
        )
        .unwrap();
        stg.root_domain = Some("example.com".into());
        stg.liveness.probed = true;
        stg.liveness.alive = true;
        stg.liveness.status = Some(401);
        stg.tags.insert("non_prod_env".into());
        stg.notes = Some("Operator manual note: has test SSO account".into());

        let mut bkt = new_asset_record(
            "prog-test",
            AssetKind::Subdomain,
            "priv.s3.example.com",
            AssetConfidence::High,
        )
        .unwrap();
        bkt.root_domain = Some("example.com".into());
        bkt.tags.insert("cloud_bucket".into());
        bkt.liveness.probed = true;
        bkt.liveness.alive = true;
        bkt.liveness.status = Some(403);

        let mut vpc = new_asset_record(
            "prog-test",
            AssetKind::Subdomain,
            "db.internal.example.net",
            AssetConfidence::High,
        )
        .unwrap();
        vpc.root_domain = Some("example.net".into());

        let prod_id = prod.id.clone();
        let stg_id = stg.id.clone();
        let bkt_id = bkt.id.clone();
        store.upsert_asset(prod).unwrap();
        store.upsert_asset(stg).unwrap();
        store.upsert_asset(bkt).unwrap();
        store.upsert_asset(vpc).unwrap();

        assert!(lead_detail_cites_multi_tenant_lb(
            "SAN on nlb-abc123.nlb.cn-hongkong.example.com (org=unknown)"
        ));
        assert!(!lead_detail_cites_multi_tenant_lb(
            "SAN on console.example.com (org=Example Inc)"
        ));
        assert_eq!(
            merge_ai_triage_note(Some("Manual note"), "First AI", 4000),
            "Manual note\n[AI] First AI"
        );
        assert_eq!(
            merge_ai_triage_note(Some("Manual note\n[AI] First AI"), "Second AI", 4000),
            "Manual note\n[AI] Second AI"
        );
        assert_eq!(
            merge_ai_triage_note(Some("[AI] First AI"), "Second AI", 4000),
            "[AI] Second AI"
        );

        let mock_json = json!({
            "executive_brief": "Prioritize staging API twin against production console API.",
            "surface_clusters": [{
                "id": "cls-1",
                "name": "Core Console & Staging",
                "role": "control_plane",
                "risk_tier": "critical",
                "summary": "Core API with staging shadow.",
                "asset_ids": [prod_id, "api-stg.console.example.com", "ast-hallucinated00"]
            }],
            "recommended_campaigns": [{
                "id": "camp-1",
                "priority": "P0",
                "title": "Shadow-to-Prod API Auth Differential",
                "rationale": "Staging twin exposes weaker controls next to prod apikey endpoints.",
                "attack_vectors": ["Auth bypass", "IDOR"],
                "asset_ids": [stg_id, prod_id, "ast-doesnotexist"],
                "suggested_objective": "Test staging twin then replay against prod.",
                "preconditions": ["Add regular user session token"]
            }],
            "shadow_env_pairs": [],
            "noise_exclusions": [
                {
                    "category": "internal_vpc_ssrf_wordlist",
                    "label": "Internal VPC zone",
                    "reason": "Zero public alive hosts; keep for SSRF targets.",
                    "recommended_action": "keep_as_ssrf_intel",
                    "root_domain": "example.net",
                    "asset_ids": []
                },
                {
                    "category": "wildcard_or_private_bucket",
                    "label": "Private buckets under example.com",
                    "reason": "403 buckets only; MUST NOT sweep api.console.example.com",
                    "recommended_action": "mark_reviewed",
                    "root_domain": "example.com",
                    "asset_ids": [prod_id]
                }
            ],
            "expansion_leads": [{
                "root_domain": "example-api.com",
                "reason": "CNAME corroborated API gateway domain",
                "evidence": "CNAME -> gw.example-api.com",
                "confidence": "high"
            }],
            "annotations": [{
                "asset_id": stg_id,
                "tags": ["p0_target", "shadow_twin"],
                "notes": "Test first before prod."
            }]
        });

        let provider = scripted(vec![LlmResponse {
            text: format!("```json\n{}\n```", mock_json),
            tool_calls: Vec::new(),
            usage: TokenUsage {
                input_tokens: 1200,
                output_tokens: 450,
                ..Default::default()
            },
            reasoning_exhausted: false,
        }]);

        let report = run_discovery_triage_curator(DiscoveryTriageOptions {
            provider,
            model: "mock-redteam".into(),
            store: store.clone(),
            program_id: "prog-test".into(),
            program_name: "Example".into(),
            program_description: "Red-team test".into(),
            seeds: vec![],
            focus_note: Some("Focus on staging".into()),
            auto_annotate: true,
            language: Some("en".into()),
        })
        .await
        .unwrap();

        assert_eq!(report.recommended_campaigns.len(), 1);
        // Hallucinated ID stripped; only the 2 real inventory IDs survive.
        assert_eq!(report.recommended_campaigns[0].asset_ids.len(), 2);
        assert_eq!(report.surface_clusters[0].asset_ids.len(), 2);
        // Deterministic shadow pair auto-populated even though LLM returned empty array.
        assert_eq!(report.shadow_env_pairs.len(), 1);
        assert_eq!(
            report.shadow_env_pairs[0].non_prod_host,
            "api-stg.console.example.com"
        );
        assert_eq!(
            report.shadow_env_pairs[0].prod_host.as_deref(),
            Some("api.console.example.com")
        );
        // Root-domain noise exclusion grounded the VPC asset ID.
        assert_eq!(report.noise_exclusions[0].asset_ids.len(), 1);
        // Bucket exclusion on example.com MUST include ONLY the 403 bucket and reject live app `prod_id`!
        assert_eq!(report.noise_exclusions[1].asset_ids, vec![bkt_id]);
        // Auto-annotation preserved the operator's manual note and appended `[AI] ...`.
        assert_eq!(report.auto_annotated_count, 1);
        let reloaded = store.load_inventory("prog-test").unwrap();
        assert!(reloaded.assets[&stg_id].tags.contains("shadow_twin"));
        assert_eq!(
            reloaded.assets[&stg_id].notes.as_deref(),
            Some("Operator manual note: has test SSO account\n[AI] Test first before prod.")
        );
        assert!(store.load_triage_report("prog-test").unwrap().is_some());
    }
}
