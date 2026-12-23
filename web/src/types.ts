export type SandboxMode =
  | { mode: "local_workspace" }
  | { mode: "docker"; image: string; network_enabled: boolean };

export type RiskTier = "auto" | "approve" | "deny";

export type MissionMode = "autonomous" | "directed" | "solo";

export interface ActiveMissionProfile {
  provider_id: string;
  provider_name: string;
  model: string;
  mode: MissionMode;
  worker_count: number;
  sandbox_proxy_enabled: boolean;
}

export interface DenyRule {
  id: string;
  label: string;
  /** Exact host; absent = every host. */
  host?: string | null;
  /** `/a/b` also covers `/a/b/...`; `/admin*` bans a whole prefix; `/*` bans a host. */
  path_pattern: string;
  reason: string;
  /** `chat` (derived from an operator message) or `api` (explicit ban). */
  source: string;
  created_at_ms: number;
  /** `false` = lifted by the operator (kept as history). */
  active: boolean;
}

export type UpstreamProxyAuthMode = "none" | "basic" | "custom_header";

export interface UpstreamProxyConfig {
  enabled: boolean;
  scheme: "http" | "https" | "socks5" | "socks5h" | string;
  host: string;
  port: number;
  auth_mode: UpstreamProxyAuthMode;
  username?: string | null;
  password?: string | null;
  custom_auth_header?: string | null;
  bypass_hosts?: string[];
  tls_insecure: boolean;
  trust_proxy_dns: boolean;
}

export interface GlobalProxySettingsResponse {
  config: UpstreamProxyConfig | null;
  masked_url?: string | null;
  has_saved_secret: boolean;
  env_fallback_masked?: string | null;
}

export interface ProxyTestResponse {
  ok: boolean;
  status?: number | null;
  latency_ms: number;
  via_proxy: string;
  target_url: string;
  error_kind?: string | null;
  message: string;
}

export interface BoundaryPolicy {
  sandbox: SandboxMode;
  risk_rules: Record<string, RiskTier>;
  approved_patterns: string[];
  rate_limit_ms?: number | null;
  max_concurrent_workers: number;
  max_executions?: number | null;
  auto_promote_high_confidence_assets?: boolean;
  osint_allowed_hosts?: string[];
  /** `#90` external web vulnerability-intel retrieval (Operator-only; closed by default). */
  web_intel?: WebIntelPolicy;
  /** Auto-pass all Risk Gate #1 tiers except `out_of_scope_egress` and explicit `deny_rules`. */
  ignore_risk_approvals?: boolean;
  upstream_proxy?: string | null;
  upstream_proxy_config?: UpstreamProxyConfig | null;
  /** Operator hard bans: the runtime refuses every request to these paths. */
  deny_rules?: DenyRule[];
  mission_mode?: MissionMode;
  enable_sandbox_proxy?: boolean;
  preferred_provider_id?: string | null;
  /** `v4.4 A6`: single-point Case Scope / Vault / Cognition hard isolation. */
  isolate_case_scope?: boolean;
  /** `WP8`: Operator-declared cross-Origin session sharing peers. */
  origin_session_peers?: Record<string, string[]>;
  /** `WP9`: Permit client-coordinated HTTP race experiments. */
  allow_http_race?: boolean;
  /** `WP9`: Allow stage completion when async OOB verifications remain pending/expired. */
  accept_pending_async_oob_risk?: boolean;
  /** `v4.6.7`: Opt-in auto-pause when all active work drains while pending operator actions exist (default false). */
  auto_pause_when_operator_blocked?: boolean;
}

/** `#90`: policy of `web_search` / `web_fetch`. Closed by default; the two risk-acceptance
 *  switches only matter once external intel has been ingested on the Case. */
export interface WebIntelPolicy {
  enabled: boolean;
  /** Also mount xAI `x_search` (billed per fetched post, no domain filtering). */
  enable_x_search: boolean;
  /** Risk acceptance: keep non-Operator command execution available in a host-side sandbox. */
  allow_local_exec_after_intel: boolean;
  /** Risk acceptance: keep `NetworkWrite` / `CredentialUse` on `auto` after ingestion. */
  allow_auto_write_after_intel: boolean;
  search_model?: string | null;
  /** Authoritative allowlist for search results (a domain covers its subdomains). */
  allowed_domains: string[];
  excluded_domains: string[];
  /** Hosts `web_fetch` may read without a prior citation (exact host or `*.domain`). */
  fetch_allowed_hosts: string[];
  max_searches_per_case: number;
  max_fetches_per_case: number;
}

/** Mirrors `WebIntelPolicy::default()` on the server. */
export const DEFAULT_WEB_INTEL_POLICY: WebIntelPolicy = {
  enabled: false,
  enable_x_search: false,
  allow_local_exec_after_intel: false,
  allow_auto_write_after_intel: false,
  search_model: null,
  allowed_domains: [],
  excluded_domains: [],
  fetch_allowed_hosts: [
    "github.com",
    "raw.githubusercontent.com",
    "osv.dev",
    "nvd.nist.gov",
    "cve.org",
    "cveawg.mitre.org",
    "services.nvd.nist.gov",
  ],
  max_searches_per_case: 32,
  max_fetches_per_case: 48,
};

export type TargetSpec =
  | {
      kind: "organization";
      id: string;
      name: string;
      aliases?: string[];
      icp_or_asn?: string;
      notes?: string;
    }
  | {
      kind: "domain_wildcard";
      pattern: string;
      exclude_hosts?: string[];
      notes?: string;
    }
  | { kind: "web_origin"; origin: string; notes?: string }
  | { kind: "host_port"; host: string; port?: number; protocol?: string }
  | { kind: "cidr"; cidr: string; notes?: string }
  | { kind: "repo_path"; id: string; path: string; commit?: string; bound_web_origin?: string }
  | { kind: "binary_file"; id: string; path: string; sha256?: string; format?: string }
  | { kind: "container_lab"; id: string; image: string; network?: string; notes?: string };

export type AssetConfidence = "high" | "medium" | "low";

export interface RepoZipUploadResult {
  revision?: number;
  repo_id: string;
  path: string;
  target: Extract<TargetSpec, { kind: "repo_path" }>;
  archive_bytes: number;
  extracted_files: number;
  extracted_dirs: number;
  extracted_bytes: number;
  skipped_symlinks: number;
  skipped_special_files: number;
  skipped_metadata_entries: number;
  unwrapped_root: string | null;
  warnings: string[];
}

export interface RepoZipUploadProgress {
  loaded: number;
  total: number;
  percent: number | null;
  phase: "uploading" | "extracting";
}
export type AssetPromotionStatus = "pending" | "promoted" | "rejected";

export interface DiscoveredAsset {
  id: string;
  source_target_key: string;
  target: TargetSpec;
  confidence: AssetConfidence;
  attribution_evidence: string;
  source: string;
  artifact_hashes: string[];
  status: AssetPromotionStatus;
  discovered_by: string;
  discovered_at_revision: number;
  decision_reason?: string;
}

export type GoalStatus = "open" | "in_progress" | "completed" | "abandoned";

export type GoalCreatorRole =
  | "operator"
  | "runtime"
  | "lead"
  | "worker"
  | "strategist"
  | "curator"
  | "verifier";

export interface Goal {
  id: string;
  parent_id?: string;
  title: string;
  target?: string;
  status: GoalStatus;
  assigned_to?: string;
  priority: number;
  created_by_role?: GoalCreatorRole | string;
  updated_at_revision: number;
}

export interface EventRecordView {
  revision: number;
  timestamp_ms: number;
  actor: string;
  actor_id: string;
  event_type: string;
  subject_id: string;
  target?: string;
  summary: string;
  artifact_hashes?: string[];
}

export type CaseExecutionPhase =
  | "active"
  | "blocked_on_prerequisites"
  | "stalled"
  | "waiting_async_oob"
  | "needs_operator_review"
  | "completed"
  | "paused"
  | "stopped";

export interface CaseCompletionAudit {
  phase: CaseExecutionPhase;
  settled_intents_count: number;
  active_or_claimed_intents: number;
  parked_intents_count: number;
  guard_parked_intents_count: number;
  unclosed_goals_count: number;
  unprobed_write_endpoints?: string[];
  unprobed_read_endpoints_count: number;
  single_role_auth_gaps?: string[];
  open_risk_follow_ups?: string[];
  opaque_surfaces?: string[];
  gate_blocked_intents?: string[];
  critic_inconclusive?: boolean;
  pending_verifications_count: number;
  is_coverage_satisfied: boolean;
  unprobed_operations_count?: number;
  outer_gated_operations_count?: number;
  schema_rejected_operations_count?: number;
  handler_evaluated_operations_count?: number;
  open_anomaly_leads_count?: number;
  explicit_blocked_edges?: string[];
  raw_static_candidates_count?: number;
  verified_static_candidates_count?: number;
  unexamined_static_candidates_count?: number;
  pending_async_oob_findings_count?: number;
  expired_async_oob_findings_count?: number;
}

export interface CaseOverview {
  case_id: string;
  program_id?: string;
  focus_targets?: string[];
  isolate_case_scope?: boolean;
  objective: string;
  revision: number;
  head_hash: string;
  operational_state: "active" | "paused" | "stopped";
  execution_phase?: CaseExecutionPhase;
  completion_audit?: CaseCompletionAudit;
  sandbox: SandboxMode;
  target_keys: string[];
  target_labels?: string[];
  executions_count: number;
  artifacts_count: number;
  crystallized_tools_count: number;
  product_models_count: number;
  invariants_count: number;
  hypotheses_count: number;
  goals_count?: number;
  open_intents_count: number;
  primitives_count: number;
  open_gaps_count: number;
  dead_ends_count: number;
  stale_references_count: number;
  pending_approvals_count: number;
  pending_operator_actions_count?: number;
  pending_assets_count?: number;
  findings_total: number;
  findings_verified: number;
  findings_signed: number;
  endpoints_tracked?: number;
  endpoints_unprobed?: number;
  latest_event?: EventRecordView;
}

export interface AssetProgramOverview {
  id: string;
  name: string;
  description: string;
  target_keys: string[];
  target_labels: string[];
  targets_count: number;
  discovered_assets_count: number;
  pending_assets_count: number;
  product_models_count: number;
  invariants_count: number;
  primitives_count: number;
  dead_ends_count: number;
  cases_count: number;
  active_missions_count: number;
  findings_total: number;
  findings_verified: number;
  ignore_risk_approvals?: boolean;
  updated_at_ms: number;
}

export interface AssetProgram {
  id: string;
  name: string;
  description: string;
  created_at_ms: number;
  updated_at_ms: number;
  targets: Record<string, TargetSpec>;
  auto_promote_high_confidence_assets: boolean;
  osint_allowed_hosts: string[];
  /** Default web-intel policy for Cases created under this program (`#90`). */
  web_intel?: WebIntelPolicy;
  /** Default risk-approval bypass inherited by new Cases under this program. */
  ignore_risk_approvals?: boolean;
  discovered_assets: Record<string, DiscoveredAsset>;
  product_models: Record<
    string,
    {
      id: string;
      target: string;
      current_version: number;
      versions: Record<
        string,
        {
          version: number;
          entries: Array<{ id: string; kind: string; statement: string; basis: string }>;
        }
      >;
    }
  >;
  invariants: Record<
    string,
    {
      id: string;
      target: string;
      current_version: number;
      versions: Record<string, { version: number; statement: string; conditions: string[] }>;
    }
  >;
  primitives: Record<
    string,
    { id: string; kind: string; target: string; summary: string; verified: boolean }
  >;
  dead_ends: Record<string, { fingerprint: string; target: string; reason: string }>;
  source_cases: string[];
}

export interface AssetProgramSnapshot {
  overview: AssetProgramOverview;
  program: AssetProgram;
  cases: CaseOverview[];
  findings: Array<{ case_id: string; finding: Finding }>;
  shared_recon?: string | null;
  shared_auth_profiles?: string | null;
}

export interface GlobalOverview {
  version: string;
  programs?: AssetProgramOverview[];
  cases: CaseOverview[];
  corrupt_cases?: Array<{ case_id: string; error: string }>;
  active_missions: string[];
  providers_configured: number;
  mcp_servers_connected: number;
  docker_available: boolean;
}

export interface ExecutionRecord {
  id: string;
  actor: string;
  actor_id: string;
  tool: string;
  target?: string;
  args_preview: string;
  status: string;
  exit_code?: number;
  artifact_hashes: string[];
  started_at_ms: number;
  finished_at_ms?: number;
  error?: string;
}

export interface ApprovalRequest {
  id: string;
  execution_id: string;
  actor: string;
  actor_id: string;
  action_class: string;
  target?: string;
  pattern_key?: string;
  summary: string;
  requested_at_ms: number;
  status: { state: "pending" } | { state: "resolved"; decision: Record<string, unknown> };
  operator_note?: string;
}

export interface ChatMessage {
  id: string;
  role: "operator" | "lead" | "system";
  content: string;
  steering?: boolean;
  timestamp_ms: number;
}

export interface FindingInstance {
  id: string;
  location: string;
  symptom: string;
  artifact_hashes: string[];
  verification?: Record<string, unknown>;
  status: "unverified" | "verified" | "falsified" | "needs_repair";
  severity_candidate?: "critical" | "high" | "medium" | "low" | "info";
  proposed_by: string;
  proposed_at_revision: number;
  proposed_at_ms?: number;
}

export interface DeferredDirection {
  id: string;
  workstream: string;
  kind: "deprioritized" | "deferred" | "stalled";
  reason: string;
  affected_scope: string;
  related_intent_ids?: string[];
  actor: string;
  created_at_ms: number;
  updated_at_ms: number;
  resolved: boolean;
}

export interface Finding {
  id: string;
  title: string;
  class: string;
  severity_candidate: "critical" | "high" | "medium" | "low" | "info";
  cwe?: string;
  target: string;
  summary: string;
  impact: string;
  remediation?: string;
  granularity?: "origin_config" | "namespace_policy" | "shared_asset" | "endpoint_logic";
  root_cause_key?: string;
  appends_to?: string;
  instances?: FindingInstance[];
  artifact_hashes: string[];
  verification: Record<string, unknown>;
  status: "candidate" | "verified" | "signed" | "rejected";
  proposed_by: string;
  proposed_at_revision: number;
  attempt_id?: string;
  claim?: string;
  verifications: Array<{
    id: string;
    verifier_id: string;
    verifier_model?: string;
    outcome:
      | "verified"
      | "falsified"
      | "inconclusive"
      | "needs_repair"
      | "tier1_replayed_pending_review"
      | "pending_async_oob";
    expired?: boolean;
    summary: string;
    repair_hint?: string;
    max_severity?: "critical" | "high" | "medium" | "low" | "info";
    assurance_level?: VerificationAssurance;
    artifact_hashes: string[];
    verified_at_ms: number;
  }>;
  signoff?: {
    approved: boolean;
    reason: string;
    signed_at_revision: number;
    merged_into?: string;
  };
}

export type VerificationAssurance =
  | "dynamic_reproduced"
  | "static_verified"
  | "static_conditional";

export interface CodeProofSpan {
  role: "source" | "propagator" | "guard_check" | "sink" | "config";
  repo_target_id?: string;
  file_path: string;
  start_line: number;
  end_line: number;
  note?: string;
}

export interface WhiteboxRepoCoverage {
  repo_id: string;
  indexed_files: number;
  inspected_files: number;
  entry_points_total: number;
  entry_points_inspected: number;
  controllers_total?: number;
  controllers_inspected?: number;
  high_risk_sinks_total: number;
  high_risk_sinks_inspected: number;
  sinks_by_class?: Record<string, [number, number]>;
  dependencies_total: number;
  dependencies_inspected: number;
  shared_core_files_read?: string[];
  uninspected_entrypoints_sample?: string[];
  uninspected_controllers_sample?: string[];
  uninspected_sinks_sample?: string[];
}

export interface WhiteboxSeverityRow {
  dynamic_reproduced: number;
  static_verified: number;
  static_conditional: number;
  candidate: number;
  needs_repair: number;
  falsified: number;
}

export interface WhiteboxCaseCoverage {
  case_id: string;
  revision: number;
  is_pure_whitebox: boolean;
  indexed_files: number;
  inspected_files: number;
  entry_points_total: number;
  entry_points_inspected: number;
  controllers_total?: number;
  controllers_inspected?: number;
  high_risk_sinks_total: number;
  high_risk_sinks_inspected: number;
  dependencies_total: number;
  dependencies_inspected: number;
  repos: WhiteboxRepoCoverage[];
  severity_by_assurance?: Record<string, WhiteboxSeverityRow>;
  total_verified_dynamic: number;
  total_verified_static: number;
  total_verified_conditional: number;
  total_candidate: number;
}

export interface TokenUsageSnapshot {
  input_tokens: number;
  output_tokens: number;
  cached_input_tokens?: number;
  cache_write_input_tokens?: number;
  llm_calls: number;
}

export interface TraceActorSummary {
  actor_id: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cached_input_tokens?: number;
  errors: number;
}

export interface TraceEntry {
  ts_ms?: number;
  kind: "llm_call" | "tool_exec" | string;
  actor?: string;
  actor_id?: string;
  intent_id?: string;
  model?: string;
  turn?: number;
  latency_ms?: number;
  input_tokens?: number;
  output_tokens?: number;
  cached_input_tokens?: number;
  cache_write_input_tokens?: number;
  prompt_chars?: number;
  tool_calls?: string[];
  text_preview?: string;
  compacted?: boolean;
  error?: string | null;
  tool_name?: string;
  args_preview?: string;
  duration_ms?: number;
  is_error?: boolean;
  output_chars?: number;
  folded?: boolean;
  artifact_hash?: string | null;
  error_preview?: string | null;
}

export interface CaseTraceReport {
  exists: boolean;
  llm_calls: number;
  llm_errors: number;
  read_only_turns?: number;
  read_only_turn_pct?: number;
  compactions: number;
  tool_calls: number;
  tool_errors: number;
  policy_denials?: number;
  folded_outputs: number;
  total_input_tokens: number;
  total_output_tokens: number;
  total_cached_input_tokens?: number;
  cache_hit_pct?: number;
  by_actor: TraceActorSummary[];
  recent: TraceEntry[];
  recon_state?: string | null;
  auth_profiles?: string | null;
}

export interface AuthProfileEntry {
  id: string;
  role: string;
  header_name: string;
  header_value: string;
  secret_fingerprint?: string;
  auth_kind?: string;
  verified?: boolean;
  notes?: string;
}

export interface CuratorJobStatus {
  running: boolean;
  phase: string;
  batches_done: number;
  batches_total: number;
  merged_count: number;
  updated_count: number;
  archived_count: number;
  active_findings_after: number;
  last_error?: string | null;
  updated_at_ms: number;
}

export interface CaseTelemetrySummary {
  total_tokens: number;
  input_tokens: number;
  cached_input_tokens: number;
  uncached_input_tokens: number;
  output_tokens: number;
  cache_hit_pct: number;
  llm_calls: number;
  read_only_turn_pct: number;
  budget_target_tokens: number;
  unprobed_ops: number;
  outer_gated_ops: number;
  schema_rejected_ops: number;
  handler_evaluated_ops: number;
  blocked_edges_count: number;
  wire_requests_total: number;
  wire_requests_duplicate: number;
  wire_duplicate_pct: number;
  anomaly_leads_total: number;
  anomaly_leads_resolved: number;
  verified_findings_count: number;
  total_findings_count: number;
  goals_total: number;
  goals_closed: number;
  goals_completed: number;
}

export interface CaseSnapshot {
  mission_running: boolean;
  active_mission?: ActiveMissionProfile | null;
  token_usage?: TokenUsageSnapshot;
  telemetry_summary?: CaseTelemetrySummary;
  curator_status?: CuratorJobStatus;
  risk_coverage_count?: number;
  overview: CaseOverview;
  program?: AssetProgram | null;
  effective_global_proxy_masked?: string | null;
  state: {
    case_id: string;
    program_id?: string;
    /** Display names the linked program has carried (#90 leak-guard data). */
    program_names?: string[];
    focus_targets?: string[];
    post_intel_approved_patterns?: string[];
    objective: string;
    revision: number;
    operational_state: string;
    targets: Record<string, TargetSpec>;
    discovered_assets?: Record<string, DiscoveredAsset>;
    policy: BoundaryPolicy;
    executions: Record<string, ExecutionRecord>;
    approvals: Record<string, ApprovalRequest>;
    operator_actions?: Record<string, OperatorActionItem>;
    crystallized_tools: Record<
      string,
      {
        id: string;
        name: string;
        description: string;
        entrypoint: string;
        content_hash?: string;
        usage: string;
        created_by: string;
      }
    >;
    chat_messages: ChatMessage[];
    product_models: Record<
      string,
      {
        id: string;
        target: string;
        current_version: number;
        versions: Record<
          string,
          {
            version: number;
            entries: Array<{ id: string; kind: string; statement: string; basis: string }>;
          }
        >;
      }
    >;
    invariants: Record<
      string,
      {
        id: string;
        target: string;
        current_version: number;
        versions: Record<string, { version: number; statement: string; conditions: string[] }>;
      }
    >;
    hypotheses: Record<
      string,
      {
        id: string;
        target: string;
        title: string;
        mechanism: string;
        status: string;
        competing_hypothesis_ids: string[];
        falsification_conditions: string[];
      }
    >;
    goals?: Record<string, Goal>;
    intents: Record<
      string,
      {
        id: string;
        title: string;
        description: string;
        kind: string;
        target?: string;
        priority: number;
        status: string;
        claimed_by?: string;
        depends_on_intent_ids?: string[];
        required_capabilities?: string[];
        source_primitive_ids: string[];
        fills_gap_ids: string[];
        outcome_summary?: string;
        evidence_artifact_hashes?: string[];
        attempt_count?: number;
        escalation_tier?: number;
        /** Intent this one continues; the next worker inherits its capsule. */
        parent_intent_id?: string | null;
        /** Capsule (content-addressed artifact) left by the last finished attempt. */
        lineage_capsule_hash?: string | null;
        /** Authoritative kernel flag set when StallGuard parked this intent (#44.2, #72). */
        parked_by_guard?: boolean;
      }
    >;
    primitives: Record<
      string,
      {
        id: string;
        kind: string;
        target: string;
        summary: string;
        verified: boolean;
        artifact_hashes?: string[];
      }
    >;
    gaps: Record<
      string,
      {
        id: string;
        target: string;
        description: string;
        required_capability: string;
        status: string;
        bridged_by_primitive_ids: string[];
      }
    >;
    dead_ends: Record<string, { fingerprint: string; target: string; reason: string }>;
    risk_coverage?: Record<string, RiskCoverageEntry>;
    findings: Record<string, Finding>;
  };
  stale_references: Array<{
    owner_kind: string;
    owner_id: string;
    referenced_kind: string;
    referenced_id: string;
    referenced_version: number;
    current_version: number;
  }>;
  graph: AttackGraphView;
}

export interface AttackGraphView {
  case_id: string;
  revision: number;
  nodes: Array<{ id: string; kind: string; label: string; status: string }>;
  edges: Array<{ from: string; to: string; relation: string }>;
}

export type WebIntelBackendKind = "xai_responses" | "openai_responses";

export interface ProviderConfig {
  id: string;
  name: string;
  kind: "open_ai_compatible" | "open_code" | "anthropic" | "gemini";
  base_url: string;
  api_key: string;
  default_model: string;
  fast_model?: string;
  web_intel?: WebIntelBackendKind | null;
  headers?: Record<string, string>;
}

export interface McpServerConfig {
  name: string;
  command: string;
  args: string[];
  enabled: boolean;
  disabled?: boolean;
}

export interface MindPalaceHit {
  id: string;
  kind: string;
  title: string;
  class: string;
  mechanism: string;
  invariant_pattern: string;
  tags: string[];
  source_case_id: string;
  expires_at_ms: number;
}

// --- Endpoint coverage ledger (P4-ENDPOINT-LEDGER) ---
export type EndpointSignal =
  | "allowed"
  | "auth_wall"
  | "not_found"
  | "client_error"
  | "server_error"
  | "soft_404"
  | "waf_block"
  | "denied"
  | "transport_error"
  | "discovered";

export interface EndpointRoleOutcome {
  status: number | null;
  signal: EndpointSignal;
  /** False while every request for this role was self-reported by a script. */
  on_wire: boolean;
  request_count: number;
  artifact_hash?: string | null;
  last_seen_revision: number;
  last_seen_at_ms: number;
}

export interface EndpointVectorCoverage {
  /** "" is the plain path; other keys are "param:<name>" or "op:<operation>". */
  roles: Record<string, EndpointRoleOutcome>;
}

export interface EndpointMethodCoverage {
  vectors: Record<string, EndpointVectorCoverage>;
  request_count: number;
  last_status: number | null;
  statuses: number[];
}

export interface EndpointCoverageNode {
  key: string;
  origin: string;
  origins?: string[];
  path_template: string;
  first_seen_revision: number;
  last_seen_revision: number;
  /** "*" marks a route known from a bundle or route list that was never requested. */
  methods: Record<string, EndpointMethodCoverage>;
  provenance: string[];
  intent_ids?: string[];
  denied_attempts: number;
}

export interface EndpointCoverageView {
  case_id: string;
  revision: number;
  total: number;
  matched_total?: number;
  dropped_nodes?: number;
  unprobed: number;
  unprobed_methods?: number;
  single_role: number;
  self_reported_only: number;
  denied_attempts: number;
  endpoints: EndpointCoverageNode[];
}

export type RiskCoverageOutcome =
  | "reported"
  | "no_issue_observed"
  | "ruled_out"
  | "not_applicable"
  | "needs_follow_up";

export interface RiskCoverageEntry {
  surface_key: string;
  risk_area: string;
  outcome: RiskCoverageOutcome;
  reason: string;
  artifact_hashes?: string[];
  finding_id?: string | null;
  recorded_by: string;
  updated_at_revision: number;
}

export interface RiskCoverageSummary {
  total_recorded: number;
  counts_by_outcome: {
    reported: number;
    needs_follow_up: number;
    no_issue_observed: number;
    ruled_out: number;
    not_applicable: number;
  };
  needs_follow_up: Array<{
    surface_key: string;
    risk_area: string;
    reason: string;
    artifact_hashes?: string[];
    recorded_by: string;
  }>;
  high_value_unexamined: Array<{
    surface_key: string;
    origin: string;
    path_template: string;
    methods: string[];
    unexamined_risk_areas: string[];
  }>;
}

export interface RiskCoverageResponse {
  case_id: string;
  revision: number;
  risk_coverage_count: number;
  entries: RiskCoverageEntry[];
  summary: RiskCoverageSummary;
}

export interface TrafficSearchParams {
  origin?: string;
  path_template?: string;
  method?: string;
  status?: number;
  role?: string;
  min_resp_len?: number;
  max_resp_len?: number;
  header_name?: string;
  param_name?: string;
  body_contains?: string;
  on_wire?: boolean;
  limit?: number;
  offset?: number;
}

export interface TrafficSearchHit {
  exchange_id: string;
  revision: number;
  actor: string;
  intent_id?: string | null;
  role: string;
  on_wire: boolean;
  provenance: string;
  origin: string;
  method: string;
  url: string;
  path: string;
  path_template: string;
  vector: string;
  status?: number | null;
  content_type?: string | null;
  req_len: number;
  resp_len: number;
  artifact_hash: string;
  artifact_ref: string;
  snippet: string;
}

export interface TrafficSearchResult {
  total_matches: number;
  indexed_revision: number;
  hits: TrafficSearchHit[];
}

export interface TrafficImportReport {
  imported_count: number;
  skipped_static_count: number;
  stripped_out_of_scope_count: number;
  stripped_denied_count: number;
  stripped_reasons: string[];
  artifact_hashes: string[];
  revision: number;
}

// --- #83 Operator-Curated Compounding Evolution Assets ---

export interface EvolutionManifest {
  active_generation: number;
  tuning_digest: string;
  playbooks_digest: string;
  operators_digest: string;
  updated_at_ms: number;
}

export interface TuningOverrides {
  max_tool_output_chars?: number;
  http_batch_preview_bytes?: number;
  max_mounted_playbooks?: number;
  enable_two_stage_settlement?: boolean;
}

export interface EvolutionTuning {
  max_tool_output_chars: number;
  http_batch_preview_bytes: number;
  max_mounted_playbooks: number;
  enable_two_stage_settlement: boolean;
  model_profiles?: Record<string, TuningOverrides>;
}

export interface TacticalPlaybookSpec {
  id: string;
  title: string;
  priority: number;
  enabled: boolean;
  triggers: string[];
  content: string;
}

export type GlobalOperatorLanguage = "python" | "bash";

export interface GlobalOperatorSpec {
  id: string;
  language: GlobalOperatorLanguage;
  description: string;
  blake3_hash: string;
  enforced_action_class: "local_analysis" | "network_read";
  enabled: boolean;
  created_at_ms: number;
  source_case_id?: string | null;
}

export interface GlobalOperatorNomination {
  id: string;
  proposed_operator_id: string;
  language: GlobalOperatorLanguage;
  proposed_action_class: "local_analysis" | "network_read";
  rationale: string;
  script: string;
  blake3_hash: string;
  case_id: string;
  actor_id: string;
  created_at_ms: number;
}

export interface EvolutionAuditEntry {
  seq: number;
  timestamp_ms: number;
  prev_hash: string;
  hash: string;
  actor: string;
  action: string;
  summary: string;
}

export interface EvolutionSummaryResponse {
  manifest: EvolutionManifest;
  tuning: EvolutionTuning;
  playbooks: TacticalPlaybookSpec[];
  operators: GlobalOperatorSpec[];
  operator_scripts: Record<string, string>;
  nominations: GlobalOperatorNomination[];
  nomination_diffs: Record<string, string>;
  audit: EvolutionAuditEntry[];
}

// --- #93 Native Cross-Platform Browser Engine & Live Takeover ---

export interface BrowserDoctorCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface BrowserRuntimeStatus {
  ready: boolean;
  platform: string;
  pinned_version: string;
  binary_path?: string | null;
  source: string;
  sha256_verified: boolean;
  archive_sha256?: string | null;
  browsers_dir: string;
  zero_keyring_flags: string[];
  doctor_ok?: boolean;
  checks?: BrowserDoctorCheck[];
  remediation?: string | null;
}

export interface CapturedJsDialog {
  dialog_type: string;
  message: string;
  default_prompt: string;
  url: string;
  timestamp_ms: number;
}

export interface BrowserSlotSummary {
  slot: string;
  url: string;
  title: string;
  viewport_width: number;
  viewport_height: number;
  dialogs_count: number;
  network_count: number;
  pinned_origins: string[];
  last_blocked_reason?: string | null;
}

export interface BrowserScreenshotPayload {
  ok?: boolean;
  slot: string;
  url: string;
  title: string;
  mime_type: string;
  data_base64: string;
  viewport_width: number;
  viewport_height: number;
  dialogs: CapturedJsDialog[];
  network_count: number;
  last_blocked_reason?: string | null;
}

export interface BrowserSlotsResponse {
  case_id: string;
  runtime: BrowserRuntimeStatus;
  slots: BrowserSlotSummary[];
}

export interface BrowserInteractResponse {
  ok: boolean;
  slot: string;
  action: string;
  closed?: boolean;
  synced_profile?: string | null;
  revision?: number;
  result?: Record<string, unknown>;
  screenshot?: BrowserScreenshotPayload | null;
}

// ---------------------------------------------------------------------------
// Asset Discovery subsystem (Program-level inventory + Discovery Agent runs)
// ---------------------------------------------------------------------------

export interface DiscoverySource {
  source: string;
  detail?: string;
  url?: string | null;
}

export interface DiscoveryAttributionEvidence {
  kind: string;
  summary: string;
  source_url?: string | null;
  artifact_hashes?: string[];
}

export interface DiscoveryDnsFacts {
  ips?: string[];
  cname?: string | null;
  txt?: string[];
  ns?: string[];
  mx?: string[];
}

export interface DiscoveryLivenessFacts {
  probed?: boolean;
  alive?: boolean;
  status?: number | null;
  title?: string | null;
  url?: string | null;
  server?: string | null;
  redirect_location?: string | null;
  checked_at_ms?: number;
}

export type AssetLifecycleState =
  | "discovered"
  | "verifying"
  | "verified"
  | "approved"
  | "rejected"
  | "archived";

export type WordlistTier = "off" | "quick" | "standard" | "deep";
export type DiscoveryRunProfile = "full" | "incremental" | "reprobe_existing";
export type DiscoveryAiMode = "ai_on_delta" | "always_ai" | "pipeline_only";
export type OverlapPolicy = "skip_if_running" | "queue_next" | "cancel_previous";
export type ReviewFlag =
  | "new_in_latest_run"
  | "changed_since_review"
  | "stale_offline"
  | "reviewed";

export interface AssetReviewEvent {
  timestamp_ms: number;
  actor: string;
  action: string;
  from_lifecycle: AssetLifecycleState;
  to_lifecycle: AssetLifecycleState;
  run_id?: string | null;
  reason?: string | null;
  evidence_count: number;
}

export interface PipelineStageStatus {
  stage: string;
  tool: string;
  status: string;
  count: number;
  detail?: string;
  updated_at_ms: number;
}

export interface DiscoveryRunDiff {
  run_id: string;
  baseline_run_id?: string | null;
  computed_at_ms: number;
  new_asset_ids?: string[];
  newly_alive_ids?: string[];
  changed_asset_ids?: string[];
  went_offline_ids?: string[];
  promoted_verified_ids?: string[];
  new_count?: number;
  newly_alive_count?: number;
  changed_count?: number;
  went_offline_count?: number;
  promoted_verified_count?: number;
  total_after: number;
  high_signal_changes: number;
}

export interface DiscoverySchedule {
  id: string;
  program_id: string;
  name: string;
  enabled: boolean;
  cron_expr: string;
  run_profile: DiscoveryRunProfile;
  wordlist_tier: WordlistTier;
  ai_mode: DiscoveryAiMode;
  enable_alterx: boolean;
  enable_tlsx: boolean;
  enable_port_scan: boolean;
  enable_katana: boolean;
  enable_gau: boolean;
  enable_spa_js_harvest: boolean;
  enable_external_intel: boolean;
  seed_target_keys?: string[];
  overlap_policy: OverlapPolicy;
  max_consecutive_failures: number;
  last_run_id?: string | null;
  last_triggered_ms?: number | null;
  next_run_ms?: number | null;
  consecutive_failures: number;
  last_error?: string | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface InventoryPage {
  total_filtered: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: AssetRecord[];
}

export interface AssetRecord {
  id: string;
  program_id: string;
  kind: "domain" | "subdomain" | "ip" | "url";
  value: string;
  root_domain?: string | null;
  parent_asset_id?: string | null;
  lifecycle: AssetLifecycleState;
  confidence: "low" | "medium" | "high";
  sources: DiscoverySource[];
  attribution: DiscoveryAttributionEvidence[];
  dns?: DiscoveryDnsFacts;
  liveness?: DiscoveryLivenessFacts;
  tech?: string[];
  waf_or_cdn?: string | null;
  tls_org?: string | null;
  tls_sans?: string[];
  open_ports?: number[];
  favicon_mmh3?: string | null;
  discovered_endpoints?: string[];
  consecutive_offline_runs?: number;
  review_flag?: ReviewFlag | null;
  review_history?: AssetReviewEvent[];
  last_changed_run_id?: string | null;
  tags?: string[];
  notes?: string | null;
  first_seen_ms: number;
  last_seen_ms: number;
  discovered_by_run_id?: string | null;
  linked_case_ids?: string[];
  promoted_to_scope?: boolean;
  decision_reason?: string | null;
}

export interface AssetInventory {
  program_id: string;
  updated_at_ms: number;
  assets: Record<string, AssetRecord>;
}

export interface DiscoveryPolicy {
  allow_dns_enum: boolean;
  allow_ct_search: boolean;
  allow_alt_sources?: boolean;
  allow_rdap_lookup: boolean;
  allow_http_probe: boolean;
  allow_mcp_tools?: boolean;
  run_profile?: DiscoveryRunProfile;
  wordlist_tier?: WordlistTier;
  ai_mode?: DiscoveryAiMode;
  enable_alterx?: boolean;
  enable_tlsx?: boolean;
  enable_port_scan?: boolean;
  enable_katana?: boolean;
  enable_gau?: boolean;
  enable_spa_js_harvest?: boolean;
  enable_external_intel?: boolean;
  max_review_passes?: number;
  max_pipeline_jobs?: number;
  local_rate_limit_qps?: number;
  auto_scan_verified_live?: boolean;
  auto_scan_max_assets?: number;
  max_tool_calls: number;
  max_agent_steps: number;
  max_subdomains_per_run: number;
  max_assets_per_run: number;
  http_probe_timeout_ms: number;
  source_timeout_ms: number;
}

export interface DiscoveryToolLogEntry {
  step: number;
  tool: string;
  ok: boolean;
  detail: string;
}

export interface DiscoveryCrossDomainLead {
  root_domain: string;
  evidence_kind: string;
  detail: string;
  corroborated_by_seed: boolean;
}

export interface DiscoveryRun {
  id: string;
  program_id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  seeds: TargetSpec[];
  policy: DiscoveryPolicy;
  provider_id?: string | null;
  provider_name?: string | null;
  model?: string | null;
  spawned_case_id?: string | null;
  schedule_id?: string | null;
  diff_summary?: DiscoveryRunDiff | null;
  pipeline_stages?: PipelineStageStatus[];
  candidate_cross_domain_roots?: DiscoveryCrossDomainLead[];
  used_tool_calls: number;
  input_tokens: number;
  output_tokens: number;
  summary?: string;
  error?: string | null;
  created_at_ms: number;
  started_at_ms?: number | null;
  finished_at_ms?: number | null;
  tool_log?: DiscoveryToolLogEntry[];
}

export interface DiscoveryCaseSummary {
  case_id: string;
  operational_state: string;
  execution_phase?: string;
  findings_total: number;
  findings_verified: number;
  findings_signed?: number;
  endpoints_tracked?: number;
  endpoints_unprobed?: number;
  goals_count?: number;
  objective?: string;
}

export interface TriageSurfaceCluster {
  id: string;
  name: string;
  role: string;
  risk_tier: "critical" | "high" | "medium" | "low" | "info" | string;
  summary: string;
  asset_ids?: string[];
  sample_hosts?: string[];
}

export interface TriageCampaignRecommendation {
  id: string;
  priority: "P0" | "P1" | "P2" | string;
  title: string;
  rationale: string;
  attack_vectors?: string[];
  asset_ids?: string[];
  asset_values?: string[];
  suggested_objective: string;
  preconditions?: string[];
}

export interface TriageShadowEnvPair {
  non_prod_asset_id: string;
  non_prod_host: string;
  prod_asset_id?: string | null;
  prod_host?: string | null;
  rationale: string;
}

export interface TriageNoiseExclusion {
  category:
    | "third_party_tenant"
    | "internal_vpc_ssrf_wordlist"
    | "wildcard_or_private_bucket"
    | "dead_infra"
    | string;
  label: string;
  reason: string;
  recommended_action: "reject" | "mark_reviewed" | "keep_as_ssrf_intel" | string;
  root_domain?: string | null;
  asset_ids?: string[];
  sample_hosts?: string[];
}

export interface TriageExpansionLead {
  root_domain: string;
  reason: string;
  evidence: string;
  confidence: "high" | "medium" | "low" | string;
}

export interface DiscoveryTriageReport {
  id: string;
  program_id: string;
  generated_at_ms: number;
  source_run_id?: string | null;
  model?: string | null;
  input_tokens: number;
  output_tokens: number;
  total_assets_analyzed: number;
  alive_assets_analyzed: number;
  executive_brief: string;
  surface_clusters?: TriageSurfaceCluster[];
  recommended_campaigns?: TriageCampaignRecommendation[];
  shadow_env_pairs?: TriageShadowEnvPair[];
  noise_exclusions?: TriageNoiseExclusion[];
  expansion_leads?: TriageExpansionLead[];
  auto_annotated_count?: number;
}

export interface DiscoveryTriageJobStatus {
  running: boolean;
  started_at_ms: number;
  finished_at_ms?: number | null;
  model?: string | null;
  last_report_id?: string | null;
  last_error?: string | null;
}

export interface ProgramDiscoverySnapshot {
  program_id: string;
  inventory: AssetInventory;
  page?: InventoryPage;
  stats: {
    total: number;
    alive_count?: number;
    resolved_count?: number;
    with_endpoints_count?: number;
    total_endpoints_count?: number;
    with_tech_count?: number;
    with_tls_count?: number;
    with_ports_count?: number;
    cloud_bucket_count?: number;
    public_bucket_count?: number;
    public_listable_bucket_count?: number;
    takeover_lead_count?: number;
    sourcemap_or_spec_count?: number;
    non_prod_count?: number;
    by_lifecycle: Record<string, number>;
    by_kind: Record<string, number>;
    by_review_flag?: Record<string, number>;
    by_root_domain?: Record<string, number>;
  };
  runs: DiscoveryRun[];
  schedules?: DiscoverySchedule[];
  running_run_id?: string | null;
  case_summaries?: Record<string, DiscoveryCaseSummary>;
  asset_case_links?: Record<string, string[]>;
  triage_report?: DiscoveryTriageReport | null;
  triage_status?: DiscoveryTriageJobStatus | null;
}

export interface DiscoveryDiffPreviewAsset {
  id: string;
  kind: string;
  value: string;
  lifecycle: AssetLifecycleState;
  review_flag?: ReviewFlag | null;
  alive: boolean;
  status?: number | null;
  title?: string | null;
  open_ports?: number[];
  discovered_endpoints_count?: number;
}

export interface DiscoveryDiffResponse {
  program_id: string;
  run_id?: string | null;
  diff: DiscoveryRunDiff | null;
  previews?: {
    new_assets: DiscoveryDiffPreviewAsset[];
    newly_alive: DiscoveryDiffPreviewAsset[];
    changed_assets: DiscoveryDiffPreviewAsset[];
    went_offline: DiscoveryDiffPreviewAsset[];
    promoted_verified: DiscoveryDiffPreviewAsset[];
  };
}

export interface StartDiscoveryResponse {
  started: boolean;
  reason?: string | null;
  detail?: string | null;
  run?: DiscoveryRun;
}

export type CreateProgramResponse = AssetProgram & {
  discovery_launch?: StartDiscoveryResponse;
};

export interface BatchInventoryDecisionResponse {
  decision: string;
  approved_ids?: string[];
  rejected_ids?: string[];
  restored_ids?: string[];
  revoked_ids?: string[];
  skipped: Array<{ asset_id: string; reason: string }>;
  program?: AssetProgram | null;
}

export interface LaunchDiscoveryScanResponse {
  case_id: string;
  program_id: string;
  approved_asset_ids: string[];
  focus_target_keys: string[];
  mission_started: boolean;
  mission_error?: string | null;
  handoff_summary?: {
    seeded: boolean;
    assets_count: number;
    endpoints_seeded: number;
    notes_seeded: number;
    goals_seeded: number;
    handoff_file?: string | null;
  };
}

// ---------------------------------------------------------------------------
// Local Managed Toolchain, Asset Intercept Gate & External Discovery Sources
// ---------------------------------------------------------------------------

export interface ManagedToolStatus {
  name: string;
  tier: "core" | "extended" | string;
  description?: string;
  pinned_version: string;
  state: "managed" | "system_path" | "path_conflict" | "binary_crashed" | "not_installed";
  ready: boolean;
  binary_path?: string | null;
  detected_version?: string | null;
  sha256_verified: boolean;
  archive_sha256?: string | null;
  conflict_detail?: string | null;
}

export interface ManagedWordlistStatus {
  tier: WordlistTier;
  filename: string;
  ready: boolean;
  line_count: number;
  path?: string | null;
  source_url?: string | null;
  sha256?: string | null;
  updated_at_ms?: number | null;
}

export interface DeclaredShellTool {
  key: string;
  binary: string;
  description: string;
  enabled: boolean;
}

export interface DeclaredShellToolStatus {
  tool: DeclaredShellTool;
  ready: boolean;
  resolved_path?: string | null;
}

export interface LocalToolchainStatus {
  platform: string;
  tools_dir: string;
  wordlists_dir: string;
  tools: ManagedToolStatus[];
  wordlists: ManagedWordlistStatus[];
  declared_shell_tools: DeclaredShellToolStatus[];
  resolvers_ready: boolean;
  resolvers_count: number;
  subfinder_config_present: boolean;
}

export interface ToolchainDoctorCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface ToolchainDoctorReport {
  ok: boolean;
  checks: ToolchainDoctorCheck[];
  status: LocalToolchainStatus;
}

export interface ToolInstallTaskItem {
  name: string;
  status: "pending" | "running" | "completed" | "failed" | string;
  detail?: string;
}

export interface ToolInstallTask {
  task_id: string;
  kind: "tools_install" | "wordlists_sync" | string;
  status: "running" | "completed" | "failed" | string;
  items: ToolInstallTaskItem[];
  created_at_ms: number;
  updated_at_ms: number;
  error?: string | null;
}

export type AssetGateRuleKind =
  | "exact_domain"
  | "fuzzy_domain"
  | "exact_ip"
  | "fuzzy_ip"
  | "exact_url"
  | "fuzzy_url"
  | "cidr";

export type AssetGateAction = "block" | "allow";

export interface AssetGateRule {
  id: string;
  enabled: boolean;
  action: AssetGateAction;
  kind: AssetGateRuleKind;
  pattern: string;
  note?: string;
  builtin?: boolean;
}

export interface AssetGateConfig {
  builtin_seeded: boolean;
  rules: AssetGateRule[];
  updated_at_ms: number;
}

export interface ExternalDiscoverySourcesView {
  scopesentry_enabled: boolean;
  scopesentry_url: string;
  scopesentry_has_api_key: boolean;
  scopesentry_insecure_tls: boolean;
  fofa_enabled: boolean;
  fofa_email: string;
  fofa_base_url: string;
  fofa_has_api_key: boolean;
  fofa_max_results: number;
  hunter_enabled: boolean;
  hunter_base_url: string;
  hunter_has_api_key: boolean;
  hunter_max_results: number;
  updated_at_ms: number;
}

export interface ScopeSentryStatusView {
  configured: boolean;
  enabled: boolean;
  reachable: boolean;
  url: string;
  tools: string[];
  error?: string | null;
}

export interface ScopeSentrySyncReport {
  fetched: number;
  blocked_by_gate: number;
  batch_outcome: {
    created_ids?: string[];
    updated_ids?: string[];
    newly_alive_ids?: string[];
    changed_ids?: string[];
    went_offline_ids?: string[];
    promoted_verified_ids?: string[];
    skipped_cap?: number;
    errors?: string[];
  };
  warnings?: string[];
  errors?: string[];
}

export interface ExternalIntelImportReport {
  source: string;
  query: string;
  fetched: number;
  blocked_by_gate: number;
  batch_outcome: {
    created_ids?: string[];
    updated_ids?: string[];
    newly_alive_ids?: string[];
    changed_ids?: string[];
    skipped_cap?: number;
    errors?: string[];
  };
}



// --- Operator Action Inbox (`v4.6.7`) ---

export type OperatorActionPriority = "critical" | "high" | "medium";

export type OperatorActionStatus =
  | "open"
  | "submitted"
  | "verifying"
  | "verified"
  | "needs_retry"
  | "expired"
  | "declined"
  | "obsolete";

export type OperatorActionKind =
  | {
      kind: "credential_delivery";
      role_name: string;
      target_origin: string;
      login_url?: string | null;
      required_privilege?: string;
      header_hint?: string | null;
      browser_slot_hint?: string | null;
    }
  | {
      kind: "data_or_env_prep";
      target_origin: string;
      expected_object_kind: string;
      fixture_keys?: string[];
      owner_role?: string | null;
    }
  | {
      kind: "explicit_grant";
      grant_key: string;
      capability_name: string;
      target_scope_hint: string;
      cost_or_risk_note: string;
      cleanup_plan?: string | null;
      max_uses?: number | null;
    }
  | {
      kind: "scope_expansion";
      proposed_targets: TargetSpec[];
      justification: string;
      allow_greybox_online_upgrade?: boolean;
    }
  | {
      kind: "manual_challenge";
      target_origin: string;
      challenge_url?: string | null;
      browser_slot_hint?: string | null;
    }
  | {
      kind: "context_or_file_delivery";
      target: string;
      question_or_file_spec: string;
      target_workspace_path?: string | null;
    };

export type OperatorActionVerifySpec =
  | {
      mode: "http_probe";
      method: string;
      url: string;
      auth_profile?: string | null;
      expected_status_in?: number[];
      must_contain?: string | null;
      must_not_contain?: string | null;
    }
  | {
      mode: "vault_role_active";
      role_name: string;
      target_origin: string;
      check_url?: string | null;
      expected_status_in?: number[];
      must_not_contain?: string | null;
    }
  | {
      mode: "browser_slot_sync_and_check";
      slot_name: string;
      role_name: string;
      target_origin: string;
      check_url?: string | null;
    }
  | { mode: "scope_contains_targets" }
  | { mode: "grant_immediate" }
  | { mode: "context_accepted_immediate" }
  | { mode: "agent_verify"; instructions: string; max_turns?: number };

export interface OperatorActionSubmission {
  submitted_at_ms: number;
  vault_profile_name?: string | null;
  slim_profile_name?: string | null;
  secret_fingerprint?: string | null;
  header_names?: string[];
  bound_origins?: string[];
  cookie_bytes?: number | null;
  fixture_values?: Record<string, string>;
  approved_target_keys?: string[];
  upgraded_to_greybox?: boolean;
  shared_with_program?: boolean;
  saved_workspace_path?: string | null;
  context_answer?: string | null;
  operator_note?: string | null;
}

export interface OperatorActionVerificationAttempt {
  verified_at_ms: number;
  passed: boolean;
  summary: string;
  artifact_hashes?: string[];
  produced_primitive_ids?: string[];
}

export interface OperatorActionItem {
  id: string;
  dedup_key: string;
  kind: OperatorActionKind;
  priority: OperatorActionPriority;
  title: string;
  why_blocked: string;
  expected_unlock_value: string;
  instructions: string[];
  blocked_intent_ids?: string[];
  blocked_goal_ids?: string[];
  blocked_gap_ids?: string[];
  evidence_artifact_hashes?: string[];
  verify_spec: OperatorActionVerifySpec;
  status: OperatorActionStatus;
  submission?: OperatorActionSubmission | null;
  verification_history?: OperatorActionVerificationAttempt[];
  granted_primitive_ids?: string[];
  unparked_intent_ids?: string[];
  close_or_expiry_reason?: string | null;
  created_by: string;
  created_at_revision: number;
  updated_at_revision: number;
}

export interface OperatorActionsListResponse {
  case_id: string;
  revision: number;
  pending_count: number;
  program_id?: string | null;
  can_share_with_program: boolean;
  is_pure_whitebox: boolean;
  has_repo_target: boolean;
  items: OperatorActionItem[];
}

export interface SubmitOperatorActionPayload {
  raw_cookie_or_header_or_curl?: string;
  header_name?: string;
  header_value?: string;
  role_name?: string;
  browser_slot?: string;
  auto_slim_cookie?: boolean;
  share_with_program?: boolean;
  fixture_values?: Record<string, string>;
  approved_targets?: TargetSpec[];
  upgrade_to_greybox?: boolean;
  confirm_grant?: boolean;
  context_answer?: string;
  upload_filename?: string;
  upload_content_utf8?: string;
  upload_content_base64?: string;
  operator_note?: string;
  await_verify?: boolean;
}
