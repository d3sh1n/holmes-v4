use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::endpoint::endpoint_path_template;
use super::execution::valid_oob_token;
use super::target::ActorRole;
use crate::{
    MAX_ARTIFACT_REFS, MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure, valid_hash, valid_id,
    valid_text,
};

/// Explicit claim semantics declared at proposal time (`v4.2.3` `P0.3` — zero title/verb guessing).
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingClaimKind {
    #[serde(alias = "read_or_disclosure", alias = "disclosure")]
    Read,
    #[serde(alias = "state_mutation", alias = "mutation", alias = "write")]
    Mutate,
    #[serde(alias = "config_or_crypto", alias = "configuration", alias = "crypto")]
    Config,
}

/// Structured `multipart/form-data` part specification (`v4.6.1` `VC5`).
///
/// Serialized verbatim by the Rust wire client without client-side filename path normalization
/// so server-side handling of encoded/relative filenames can be deterministically verified.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct MultipartPartSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub value: String,
    /// Optional Base64-encoded binary payload (e.g. valid PNG/JPEG/PDF bytes or `{{minimal_png_base64}}`).
    /// When set, decoded raw bytes are emitted verbatim on the wire instead of UTF-8 `value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_base64: Option<String>,
}

impl MultipartPartSpec {
    pub fn validate(&self, prefix: &str) -> Result<()> {
        let nt = self.name.trim();
        ensure(
            !nt.is_empty()
                && nt.len() <= 128
                && !self.name.chars().any(|c| matches!(c, '\r' | '\n' | '"')),
            format!("{prefix}: multipart part `name` must be 1..=128 bytes without CRLF or quotes"),
        )?;
        if let Some(ref fname) = self.filename {
            ensure(
                fname.len() <= 512 && !fname.chars().any(|c| matches!(c, '\r' | '\n' | '"')),
                format!(
                    "{prefix}: multipart part `filename` must be <= 512 bytes without CRLF or quotes"
                ),
            )?;
        }
        if let Some(ref ct) = self.content_type {
            ensure(
                !ct.trim().is_empty()
                    && ct.len() <= 128
                    && !ct.chars().any(|c| matches!(c, '\r' | '\n')),
                format!("{prefix}: multipart part `content_type` must be 1..=128 non-CRLF bytes"),
            )?;
        }
        ensure(
            self.value.len() <= 256 * 1024,
            format!("{prefix}: multipart part `value` exceeds 256 KiB cap"),
        )?;
        if let Some(ref b64) = self.value_base64 {
            ensure(
                b64.len() <= 384 * 1024,
                format!("{prefix}: multipart part `value_base64` exceeds 384 KiB cap"),
            )?;
        }
        Ok(())
    }
}

/// True iff `raw_url` places `{{random_ipv4}}` or `{{random_ipv4_2}}` inside the URL authority/host
/// segment, which is strictly forbidden so run-scoped IP macros can never alter target Scope (`VC5`).
pub fn url_authority_contains_random_ipv4_macro(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let after_scheme = match trimmed.find("://") {
        Some(pos) => &trimmed[pos + 3..],
        None => trimmed,
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme[..authority_end].to_ascii_lowercase();
    authority.contains("random_ipv4")
}

/// Prefix used on `HttpSequenceStep.step_id` when `VC2` prepends upstream `PrependWireSteps`
/// into a downstream finding's self-contained chained `HttpSequence`.
pub const CHAIN_PREREQ_STEP_ID_PREFIX: &str = "chain_prereq_";

/// Single HTTP step inside a stateful `VerificationSpec::HttpSequence` (`#88`, `v4.6.1` `VC2/VC5`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HttpSequenceStep {
    /// Optional symbolic step identifier (`"s0"`, `"login"`, `"chain_prereq_0"`, etc.) bridging `WirePlanSpec` and `HttpSequence` (`v4.5.1` `C1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_profile: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multipart_parts: Vec<MultipartPartSpec>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_status",
        alias = "status"
    )]
    pub expect_status: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_body_contains",
        alias = "body_contains"
    )]
    pub expect_body_contains: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_body_not_contains",
        alias = "body_not_contains"
    )]
    pub expect_body_not_contains: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "expected_header_contains",
        alias = "header_contains"
    )]
    pub expect_header_contains: Option<String>,
    /// Optional JSON pointers (`var_name -> "/id"`) extracted from this step's JSON response
    /// and interpolated via `{{var_name}}` or `{{step0.var_name}}` in later steps (`#88`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extract_json_pointers: BTreeMap<String, String>,
    /// Optional RFC 6901 JSON Pointer equality assertions (`"/activated" -> true`, `"/0/roleId" -> 2`).
    /// String values undergo run-scoped `{{var}}` / `{{random_slug}}` / `{{random_uuid}}` / `{{random_ipv4}}` interpolation (`v4.2.3` `P0.3`, `v4.6.1` `VC5`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expect_json_pointer_equals: BTreeMap<String, serde_json::Value>,
    /// Optional RFC 6901 JSON Pointer differential assertions (`"/activated" -> "before_act"`):
    /// asserts the pointer exists in this step's JSON response and its canonicalized JSON value
    /// differs from the variable extracted in an earlier baseline step (`v4.2.3` `P0.3`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expect_json_pointer_ne_var: BTreeMap<String, String>,
}

impl HttpSequenceStep {
    pub fn is_chained_prerequisite(&self) -> bool {
        self.step_id
            .as_deref()
            .is_some_and(|s| s.trim().starts_with(CHAIN_PREREQ_STEP_ID_PREFIX))
    }
}

/// Replace `{{var}}` placeholders in an `HttpSequence` step URL with a safe token for URL
/// syntax and origin/host validation (`#88`).
pub fn sanitize_sequence_template_url(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        if let Some(close) = after.find("}}") {
            out.push_str("placeholder");
            rest = &after[close + 2..];
        } else {
            out.push_str("{{");
            rest = after;
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Client-side packet coordination strategy for `VerificationSpec::HttpRace` (`WP9` `B2a`).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HttpRaceMode {
    #[default]
    H2SinglePacket,
    H1LastByte,
    ConcurrentBurst,
}

fn default_race_repeat() -> u32 {
    1
}

fn default_race_settle_ms() -> u64 {
    250
}

fn default_min_winning_responses() -> u32 {
    2
}

fn default_oob_min_hits() -> u32 {
    1
}

fn default_oob_sync_wait_secs() -> u64 {
    15
}

/// Role of an individual source span in a cross-file `StaticCodeProof` trace (`v4.6.4`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CodeSpanRole {
    Source,
    Propagator,
    GuardCheck,
    Sink,
    Config,
}

/// One bounded source-code slice in a multi-file `StaticCodeProof` dataflow chain (`v4.6.4`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
pub struct CodeProofSpan {
    pub role: CodeSpanRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_target_id: Option<String>,
    pub file_path: String,
    pub start_line: u32,
    pub end_line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Maximum number of supplementary `trace_spans` in a single `StaticCodeProof`.
pub const MAX_STATIC_CODE_PROOF_SPANS: usize = 8;
/// Maximum number of deployment/runtime `preconditions` declared on a `StaticCodeProof`.
pub const MAX_STATIC_CODE_PRECONDITIONS: usize = 8;

/// Verification evidence assurance tier recorded on a `VerificationReceipt` (`v4.6.4`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum VerificationAssurance {
    /// Confirmed via dynamic replay, offline harness execution, or crash/OOB witness.
    DynamicReproduced,
    /// Confirmed via source-code chain reading and adversarial static audit without a live runtime.
    StaticVerified,
    /// Source-code path is valid, subject to declared external deployment/runtime preconditions.
    StaticConditional,
}

/// Multi-domain, reproducible verification contract required for Truth Gate #2.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerificationSpec {
    /// HTTP/API request replay with positive assertion and optional negative control.
    HttpReplay {
        method: String,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_status",
            alias = "status"
        )]
        expect_status: Option<u16>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_body_contains",
            alias = "body_contains"
        )]
        expect_body_contains: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_header_contains",
            alias = "header_contains"
        )]
        expect_header_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_method: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        negative_control_headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_body: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_must_not_contain: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_must_not_contain_header: Option<String>,
        /// Optional declaration of where the target object identifier lives in `url` (`#87`),
        /// e.g. `"path:2"`, `"path:-1"`, or `"query:orgId"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        object_id_location: Option<String>,
        /// Optional non-existent sentinel object identifier of the same shape as the original ID (`#87`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sentinel_object_id: Option<String>,
    },
    /// Multi-step stateful HTTP sequence (`2..=4` steps, e.g. `Before -> Attack -> After`)
    /// for deterministic write/delete/single-use access-control and state-machine verification (`#88`).
    HttpSequence { steps: Vec<HttpSequenceStep> },
    /// Deterministic sandbox PoC script or command (binary, reverse, crypto, protocol, mobile, multi-step Web).
    #[serde(rename = "command_poc")]
    CommandPoC {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_exit_code"
        )]
        expect_exit_code: Option<i32>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_stdout_contains",
            alias = "stdout_contains"
        )]
        expect_stdout_contains: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "expected_stderr_contains",
            alias = "stderr_contains"
        )]
        expect_stderr_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        script_artifact_hash: Option<String>,
        #[serde(default = "default_poc_timeout")]
        timeout_secs: u64,
    },
    /// Interactive browser verification (DOM/cookie/XSS/CSRF/auth flow).
    BrowserCheck {
        #[serde(alias = "url")]
        start_url: String,
        #[serde(default)]
        steps: Vec<String>,
        #[serde(
            default,
            alias = "expected_dom_or_cookie",
            alias = "expect_dom_contains"
        )]
        expect_dom_or_cookie: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_cookie_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_dialog_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_profile: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence_artifact_hash: Option<String>,
    },
    /// White-box static source code / dataflow proof (with optional test harness command).
    StaticCodeProof {
        repo_target_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
        file_path: String,
        start_line: u32,
        end_line: u32,
        dataflow_summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        harness_command: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_harness_stdout_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        trace_spans: Vec<CodeProofSpan>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        preconditions: Vec<String>,
    },
    /// Crash / sanitizer / debugger trace with deterministic reproducer seed.
    CrashTrace {
        binary_target_id: String,
        input_artifact_hash: String,
        runner_command: String,
        expected_signal_or_sanitizer: String,
    },
    /// Client-coordinated concurrent HTTP race experiment (`WP9` `B2a`, `14.5`).
    HttpRace {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        setup_steps: Vec<HttpSequenceStep>,
        race_requests: Vec<HttpSequenceStep>,
        #[serde(default = "default_race_repeat")]
        repeat: u32,
        #[serde(default)]
        race_mode: HttpRaceMode,
        #[serde(default = "default_race_settle_ms")]
        settle_ms: u64,
        #[serde(default = "default_min_winning_responses")]
        min_winning_responses: u32,
        verify_steps: Vec<HttpSequenceStep>,
    },
    /// Persistent asynchronous out-of-band callback verification (`WP9` `B2b`, `14.4`).
    AsyncOob {
        token: String,
        trigger_spec: Box<VerificationSpec>,
        #[serde(default = "default_oob_min_hits")]
        min_hits: u32,
        #[serde(default = "default_oob_sync_wait_secs")]
        sync_wait_secs: u64,
    },
    /// Persistent asynchronous in-application state polling verification without external OOB
    /// callbacks (`WS2.2`): executes `trigger_steps` strictly once, then polls read-only
    /// `witness_steps` across bounded exponential backoff intervals while releasing the Worker.
    AsyncStatePoll {
        trigger_steps: Vec<HttpSequenceStep>,
        witness_steps: Vec<HttpSequenceStep>,
        #[serde(default = "default_async_poll_intervals_secs")]
        poll_intervals_secs: Vec<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative_control_step: Option<Box<HttpSequenceStep>>,
    },
}

fn default_async_poll_intervals_secs() -> Vec<u64> {
    vec![15, 45, 120, 300]
}

fn default_poc_timeout() -> u64 {
    60
}

fn validate_http_sequence_step(step: &HttpSequenceStep, prefix: &str, idx: usize) -> Result<()> {
    if let Some(ref sid) = step.step_id {
        let trimmed = sid.trim();
        ensure(
            !trimmed.is_empty()
                && trimmed.len() <= 64
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            format!("{prefix} step {idx} step_id '{sid}' must be 1..=64 ASCII [A-Za-z0-9_-] chars"),
        )?;
    }
    ensure(
        matches!(
            step.method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        ),
        format!("{prefix} step {idx} method is unsupported"),
    )?;
    ensure(
        !url_authority_contains_random_ipv4_macro(&step.url),
        format!(
            "{prefix} step {idx} url forbids `{{{{random_ipv4}}}}` in URL host/authority position"
        ),
    )?;
    let sanitized_url = sanitize_sequence_template_url(&step.url);
    let parsed = Url::parse(&sanitized_url)
        .map_err(|_| crate::Error::Denied(format!("{prefix} step {idx} url is invalid")))?;
    ensure(
        matches!(parsed.scheme(), "http" | "https"),
        format!("{prefix} step {idx} url must be http or https"),
    )?;
    ensure(
        step.multipart_parts.len() <= 32,
        format!("{prefix} step {idx} multipart_parts cannot exceed 32 parts"),
    )?;
    if !step.multipart_parts.is_empty() {
        ensure(
            step.body.as_deref().unwrap_or("").is_empty(),
            format!(
                "{prefix} step {idx} cannot set both raw `body` and structured `multipart_parts`"
            ),
        )?;
        for (pidx, part) in step.multipart_parts.iter().enumerate() {
            part.validate(&format!("{prefix} step {idx} multipart_parts[{pidx}]"))?;
        }
    }
    for (var_name, ptr) in &step.extract_json_pointers {
        ensure(
            !var_name.is_empty()
                && var_name.len() <= 64
                && var_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            format!(
                "{prefix} step {idx} extract_json_pointers variable '{var_name}' must be 1..=64 ASCII identifier chars"
            ),
        )?;
        ensure(
            !ptr.trim().is_empty() && ptr.len() <= 256,
            format!(
                "{prefix} step {idx} extract_json_pointers pointer for '{var_name}' must be 1..=256 bytes"
            ),
        )?;
    }
    ensure(
        step.expect_json_pointer_equals.len() <= 16,
        format!("{prefix} step {idx} expect_json_pointer_equals exceeds 16 pointers"),
    )?;
    for ptr in step.expect_json_pointer_equals.keys() {
        ensure(
            !ptr.trim().is_empty() && ptr.len() <= 256 && ptr.starts_with('/'),
            format!(
                "{prefix} step {idx} expect_json_pointer_equals pointer '{ptr}' must start with '/' and be <= 256 bytes"
            ),
        )?;
    }
    ensure(
        step.expect_json_pointer_ne_var.len() <= 16,
        format!("{prefix} step {idx} expect_json_pointer_ne_var exceeds 16 pointers"),
    )?;
    for (ptr, var_name) in &step.expect_json_pointer_ne_var {
        ensure(
            !ptr.trim().is_empty() && ptr.len() <= 256 && ptr.starts_with('/'),
            format!(
                "{prefix} step {idx} expect_json_pointer_ne_var pointer '{ptr}' must start with '/' and be <= 256 bytes"
            ),
        )?;
        ensure(
            !var_name.is_empty()
                && var_name.len() <= 64
                && var_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.'),
            format!(
                "{prefix} step {idx} expect_json_pointer_ne_var variable '{var_name}' must be 1..=64 ASCII identifier chars"
            ),
        )?;
    }
    Ok(())
}

fn validate_template_placeholders_in_str(
    raw: &str,
    prefix: &str,
    idx: usize,
    field: &str,
    bound: &BTreeSet<String>,
) -> Result<()> {
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            return Err(crate::Error::Denied(format!(
                "{prefix} step {idx} has unclosed '{{{{' template placeholder in {field}"
            )));
        };
        let key = after[..close].trim();
        ensure(
            !key.is_empty(),
            format!("{prefix} step {idx} has empty '{{{{}}}}' template placeholder in {field}"),
        )?;
        if key.starts_with("graph:") {
            return Err(crate::Error::Denied(format!(
                "{prefix} step {idx} contains unfrozen graph placeholder '{{{{{key}}}}}' in {field}; freeze concrete entity IDs or compile via `propose_finding(from_wire_plan_execution_id=...)`"
            )));
        }
        if !bound.contains(key) {
            let available: Vec<&str> = bound.iter().map(String::as_str).collect();
            return Err(crate::Error::Denied(format!(
                "{prefix} step {idx} references unbound template variable '{{{{{key}}}}}' in {field} (variables must be extracted in an earlier step 0..{idx}; bound variables: [{}])",
                available.join(", ")
            )));
        }
        rest = &after[close + 2..];
    }
    Ok(())
}

fn validate_step_lexical_inputs_and_assertions(
    step: &HttpSequenceStep,
    prefix: &str,
    idx: usize,
    bound: &BTreeSet<String>,
) -> Result<()> {
    validate_template_placeholders_in_str(&step.url, prefix, idx, "url", bound)?;
    for (hk, hv) in &step.headers {
        validate_template_placeholders_in_str(hv, prefix, idx, &format!("headers['{hk}']"), bound)?;
    }
    if let Some(ref b) = step.body {
        validate_template_placeholders_in_str(b, prefix, idx, "body", bound)?;
    }
    for (pidx, part) in step.multipart_parts.iter().enumerate() {
        if let Some(ref fname) = part.filename {
            validate_template_placeholders_in_str(
                fname,
                prefix,
                idx,
                &format!("multipart_parts[{pidx}].filename"),
                bound,
            )?;
        }
        validate_template_placeholders_in_str(
            &part.value,
            prefix,
            idx,
            &format!("multipart_parts[{pidx}].value"),
            bound,
        )?;
        if let Some(ref b64) = part.value_base64 {
            validate_template_placeholders_in_str(
                b64,
                prefix,
                idx,
                &format!("multipart_parts[{pidx}].value_base64"),
                bound,
            )?;
        }
    }
    if let Some(ref n) = step.expect_body_contains {
        validate_template_placeholders_in_str(n, prefix, idx, "expect_body_contains", bound)?;
    }
    if let Some(ref n) = step.expect_body_not_contains {
        validate_template_placeholders_in_str(n, prefix, idx, "expect_body_not_contains", bound)?;
    }
    if let Some(ref h) = step.expect_header_contains {
        validate_template_placeholders_in_str(h, prefix, idx, "expect_header_contains", bound)?;
    }
    for (ptr, val) in &step.expect_json_pointer_equals {
        if let Some(s) = val.as_str() {
            validate_template_placeholders_in_str(
                s,
                prefix,
                idx,
                &format!("expect_json_pointer_equals['{ptr}']"),
                bound,
            )?;
        }
    }
    for (ptr, var_ref) in &step.expect_json_pointer_ne_var {
        let key = var_ref.trim();
        if !bound.contains(key) {
            let available: Vec<&str> = bound.iter().map(String::as_str).collect();
            return Err(crate::Error::Denied(format!(
                "{prefix} step {idx} expect_json_pointer_ne_var['{ptr}'] references unbound baseline variable '{key}' (bound variables: [{}])",
                available.join(", ")
            )));
        }
    }
    Ok(())
}

fn register_step_bound_var_names(
    bound: &mut BTreeSet<String>,
    idx: usize,
    step: &HttpSequenceStep,
) {
    for var_name in step.extract_json_pointers.keys() {
        bound.insert(var_name.clone());
        bound.insert(format!("step{idx}.{var_name}"));
        bound.insert(format!("s{idx}.{var_name}"));
        if let Some(sid) = step
            .step_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            bound.insert(format!("{sid}.{var_name}"));
        }
    }
}

fn validate_sequence_lexical_bindings(
    steps: &[HttpSequenceStep],
    prefix: &str,
    initial_bound: &BTreeSet<String>,
    allow_race_builtins: bool,
) -> Result<BTreeSet<String>> {
    let mut bound = initial_bound.clone();
    bound.insert("random_uuid".to_string());
    bound.insert("random_slug".to_string());
    bound.insert("random_ipv4".to_string());
    bound.insert("random_ipv4_2".to_string());
    bound.insert("minimal_png_base64".to_string());
    if allow_race_builtins {
        bound.insert("race_idx".to_string());
        bound.insert("race_uuid".to_string());
    }
    for (idx, step) in steps.iter().enumerate() {
        validate_step_lexical_inputs_and_assertions(step, prefix, idx, &bound)?;
        register_step_bound_var_names(&mut bound, idx, step);
    }
    Ok(bound)
}

fn step_has_observable_assertion(step: &HttpSequenceStep) -> bool {
    step.expect_status.is_some()
        || step
            .expect_body_contains
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || step
            .expect_body_not_contains
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || step
            .expect_header_contains
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || !step.expect_json_pointer_equals.is_empty()
        || !step.expect_json_pointer_ne_var.is_empty()
}

impl VerificationSpec {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::HttpReplay {
                method,
                url,
                expect_status,
                expect_body_contains,
                expect_header_contains,
                negative_control_url,
                object_id_location,
                sentinel_object_id,
                ..
            } => {
                ensure(
                    matches!(
                        method.as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                    ),
                    "http_replay method is unsupported",
                )?;
                ensure(
                    !url_authority_contains_random_ipv4_macro(url)
                        && negative_control_url
                            .as_deref()
                            .is_none_or(|nu| !url_authority_contains_random_ipv4_macro(nu)),
                    "http_replay url forbids `{{random_ipv4}}` in URL host/authority position",
                )?;
                let sanitized_replay_url = sanitize_sequence_template_url(url);
                let parsed = Url::parse(&sanitized_replay_url)
                    .map_err(|_| crate::Error::Denied("http_replay url is invalid".into()))?;
                ensure(
                    matches!(parsed.scheme(), "http" | "https"),
                    "http_replay url must be http or https",
                )?;
                ensure(
                    expect_status.is_some()
                        || expect_body_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty())
                        || expect_header_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty()),
                    "http_replay must specify expect_status, expect_body_contains, or expect_header_contains",
                )?;
                if let Some(loc) = object_id_location {
                    let t = loc.trim();
                    ensure(
                        !t.is_empty() && t.len() <= 128,
                        "http_replay object_id_location must be 1..=128 bytes when set",
                    )?;
                }
                if let Some(sid) = sentinel_object_id {
                    let t = sid.trim();
                    ensure(
                        !t.is_empty() && t.len() <= 256 && !t.chars().any(char::is_whitespace),
                        "http_replay sentinel_object_id must be 1..=256 non-whitespace bytes when set",
                    )?;
                }
            }
            Self::HttpSequence { steps } => {
                let prereq_count = steps.iter().filter(|s| s.is_chained_prerequisite()).count();
                let core_count = steps.len().saturating_sub(prereq_count);
                if prereq_count > 0 {
                    ensure(
                        (2..=8).contains(&steps.len())
                            && prereq_count <= 4
                            && (1..=4).contains(&core_count),
                        "chained http_sequence requires 2..=8 total steps (1..=4 chained_prerequisite steps + 1..=4 core steps)",
                    )?;
                } else {
                    ensure(
                        (2..=4).contains(&steps.len()),
                        "http_sequence requires between 2 and 4 steps",
                    )?;
                }
                for (idx, step) in steps.iter().enumerate() {
                    validate_http_sequence_step(step, "http_sequence", idx)?;
                }
                validate_sequence_lexical_bindings(
                    steps,
                    "http_sequence",
                    &BTreeSet::new(),
                    false,
                )?;
                let last = steps.last().expect("2..=8 steps checked above");
                ensure(
                    step_has_observable_assertion(last),
                    "http_sequence final step must specify at least one observable assertion (expect_status, expect_body_contains, expect_body_not_contains, expect_header_contains, expect_json_pointer_equals, or expect_json_pointer_ne_var)",
                )?;
            }
            Self::CommandPoC {
                command,
                expect_exit_code,
                expect_stdout_contains,
                expect_stderr_contains,
                script_artifact_hash,
                timeout_secs,
                ..
            } => {
                ensure(valid_text(command, 512), "command_poc command is invalid")?;
                ensure(
                    (1..=600).contains(timeout_secs),
                    "command_poc timeout_secs must be in 1..=600",
                )?;
                ensure(
                    expect_exit_code.is_some()
                        || expect_stdout_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty())
                        || expect_stderr_contains
                            .as_deref()
                            .is_some_and(|s| !s.is_empty()),
                    "command_poc must specify at least one observable assertion (exit code, stdout, or stderr)",
                )?;
                if let Some(h) = script_artifact_hash {
                    ensure(
                        valid_hash(h),
                        "command_poc script_artifact_hash is malformed",
                    )?;
                }
            }
            Self::BrowserCheck {
                start_url,
                steps,
                expect_dom_or_cookie,
                expect_cookie_contains,
                expect_dialog_contains,
                evidence_artifact_hash,
                ..
            } => {
                let parsed = Url::parse(start_url).map_err(|_| {
                    crate::Error::Denied("browser_check start_url is invalid".into())
                })?;
                ensure(
                    matches!(parsed.scheme(), "http" | "https"),
                    "browser_check start_url must be http or https",
                )?;
                ensure(
                    !steps.is_empty() && steps.len() <= 32,
                    "browser_check needs 1..=32 steps",
                )?;
                let has_dom = valid_text(expect_dom_or_cookie, MAX_SUMMARY_BYTES);
                let has_cookie = expect_cookie_contains
                    .as_deref()
                    .is_some_and(|s| valid_text(s, MAX_SUMMARY_BYTES));
                let has_dialog = expect_dialog_contains
                    .as_deref()
                    .is_some_and(|s| valid_text(s, MAX_SUMMARY_BYTES));
                ensure(
                    has_dom || has_cookie || has_dialog,
                    "browser_check expectation is invalid",
                )?;
                if !expect_dom_or_cookie.is_empty() {
                    ensure(has_dom, "browser_check expect_dom_or_cookie is invalid")?;
                }
                if let Some(c) = expect_cookie_contains {
                    ensure(
                        valid_text(c, MAX_SUMMARY_BYTES),
                        "browser_check expect_cookie_contains is invalid",
                    )?;
                }
                if let Some(d) = expect_dialog_contains {
                    ensure(
                        valid_text(d, MAX_SUMMARY_BYTES),
                        "browser_check expect_dialog_contains is invalid",
                    )?;
                }
                if let Some(h) = evidence_artifact_hash {
                    ensure(
                        valid_hash(h),
                        "browser_check evidence_artifact_hash is malformed",
                    )?;
                }
            }
            Self::StaticCodeProof {
                repo_target_id,
                file_path,
                start_line,
                end_line,
                dataflow_summary,
                harness_command,
                expect_harness_stdout_contains,
                trace_spans,
                preconditions,
                ..
            } => {
                ensure(
                    valid_id(repo_target_id),
                    "static_code_proof repo_target_id is invalid",
                )?;
                ensure(
                    valid_text(file_path, 512) && !file_path.contains(".."),
                    "static_code_proof file_path is invalid",
                )?;
                ensure(
                    *start_line >= 1 && *end_line >= *start_line,
                    "static_code_proof line range is invalid",
                )?;
                ensure(
                    valid_text(dataflow_summary, MAX_TEXT_BYTES),
                    "static_code_proof dataflow_summary is invalid",
                )?;
                if let Some(cmd) = harness_command {
                    ensure(
                        valid_text(cmd, 1024),
                        "static_code_proof harness_command must be 1..=1024 bytes",
                    )?;
                }
                if let Some(needle) = expect_harness_stdout_contains {
                    ensure(
                        valid_text(needle, 512),
                        "static_code_proof expect_harness_stdout_contains must be 1..=512 bytes",
                    )?;
                }
                ensure(
                    trace_spans.len() <= MAX_STATIC_CODE_PROOF_SPANS,
                    "static_code_proof trace_spans exceeds maximum of 8 entries",
                )?;
                for span in trace_spans {
                    if let Some(ref rid) = span.repo_target_id {
                        ensure(
                            valid_id(rid),
                            "static_code_proof trace_span repo_target_id is invalid",
                        )?;
                    }
                    ensure(
                        valid_text(&span.file_path, 512)
                            && !span.file_path.contains("..")
                            && !span.file_path.contains('\\'),
                        "static_code_proof trace_span file_path is invalid",
                    )?;
                    ensure(
                        span.start_line >= 1
                            && span.end_line >= span.start_line
                            && span.end_line.saturating_sub(span.start_line) < 120,
                        "static_code_proof trace_span line range is invalid (max 120 lines per span)",
                    )?;
                    if let Some(ref note) = span.note {
                        ensure(
                            valid_text(note, 200),
                            "static_code_proof trace_span note must be 1..=200 bytes",
                        )?;
                    }
                }
                ensure(
                    preconditions.len() <= MAX_STATIC_CODE_PRECONDITIONS,
                    "static_code_proof preconditions exceeds maximum of 8 entries",
                )?;
                for pre in preconditions {
                    ensure(
                        valid_text(pre, 160),
                        "static_code_proof precondition must be 1..=160 bytes",
                    )?;
                }
            }
            Self::CrashTrace {
                binary_target_id,
                input_artifact_hash,
                runner_command,
                expected_signal_or_sanitizer,
            } => {
                ensure(
                    valid_id(binary_target_id),
                    "crash_trace binary_target_id is invalid",
                )?;
                ensure(
                    valid_hash(input_artifact_hash),
                    "crash_trace input_artifact_hash must be 64 hex chars",
                )?;
                ensure(
                    valid_text(runner_command, 512),
                    "crash_trace runner_command is invalid",
                )?;
                ensure(
                    valid_text(expected_signal_or_sanitizer, 256),
                    "crash_trace expected_signal_or_sanitizer is invalid",
                )?;
            }
            Self::HttpRace {
                setup_steps,
                race_requests,
                repeat,
                race_mode: _,
                settle_ms,
                min_winning_responses,
                verify_steps,
            } => {
                ensure(
                    setup_steps.len() <= 4,
                    "http_race setup_steps cannot exceed 4 steps",
                )?;
                for (idx, step) in setup_steps.iter().enumerate() {
                    validate_http_sequence_step(step, "http_race setup_steps", idx)?;
                }
                ensure(
                    (2..=32).contains(&race_requests.len()),
                    "http_race requires between 2 and 32 concurrent race_requests",
                )?;
                for (idx, step) in race_requests.iter().enumerate() {
                    validate_http_sequence_step(step, "http_race race_requests", idx)?;
                }
                ensure(
                    (1..=10).contains(repeat),
                    "http_race repeat must be in 1..=10",
                )?;
                ensure(*settle_ms <= 30_000, "http_race settle_ms must be <= 30000")?;
                ensure(
                    *min_winning_responses >= 2
                        && (*min_winning_responses as usize) <= race_requests.len(),
                    "http_race min_winning_responses must be in 2..=race_requests.len()",
                )?;
                ensure(
                    (1..=4).contains(&verify_steps.len()),
                    "http_race requires between 1 and 4 persistent-state verify_steps",
                )?;
                for (idx, step) in verify_steps.iter().enumerate() {
                    validate_http_sequence_step(step, "http_race verify_steps", idx)?;
                }
                let after_setup = validate_sequence_lexical_bindings(
                    setup_steps,
                    "http_race setup_steps",
                    &BTreeSet::new(),
                    false,
                )?;
                let mut race_bound = after_setup.clone();
                race_bound.insert("race_idx".to_string());
                race_bound.insert("race_uuid".to_string());
                for (idx, step) in race_requests.iter().enumerate() {
                    validate_step_lexical_inputs_and_assertions(
                        step,
                        "http_race race_requests",
                        idx,
                        &race_bound,
                    )?;
                }
                validate_sequence_lexical_bindings(
                    verify_steps,
                    "http_race verify_steps",
                    &after_setup,
                    false,
                )?;
                let last_verify = verify_steps
                    .last()
                    .expect("1..=4 verify_steps checked above");
                ensure(
                    step_has_observable_assertion(last_verify),
                    "http_race final verify_step must specify at least one observable readback assertion",
                )?;
            }
            Self::AsyncOob {
                token,
                trigger_spec,
                min_hits,
                sync_wait_secs,
            } => {
                ensure(
                    valid_oob_token(token),
                    "async_oob token must be 8..=128 ASCII [A-Za-z0-9_-] chars",
                )?;
                ensure(
                    !matches!(
                        trigger_spec.as_ref(),
                        Self::AsyncOob { .. } | Self::AsyncStatePoll { .. }
                    ),
                    "async_oob trigger_spec cannot nest another async spec",
                )?;
                trigger_spec.validate()?;
                ensure(
                    (1..=16).contains(min_hits),
                    "async_oob min_hits must be in 1..=16",
                )?;
                ensure(
                    *sync_wait_secs <= 300,
                    "async_oob sync_wait_secs must be <= 300",
                )?;
            }
            Self::AsyncStatePoll {
                trigger_steps,
                witness_steps,
                poll_intervals_secs,
                negative_control_step,
            } => {
                ensure(
                    (1..=3).contains(&trigger_steps.len()),
                    "async_state_poll requires between 1 and 3 trigger_steps",
                )?;
                for (idx, step) in trigger_steps.iter().enumerate() {
                    validate_http_sequence_step(step, "async_state_poll trigger_steps", idx)?;
                }
                ensure(
                    (1..=2).contains(&witness_steps.len()),
                    "async_state_poll requires between 1 and 2 read-only witness_steps",
                )?;
                for (idx, step) in witness_steps.iter().enumerate() {
                    validate_http_sequence_step(step, "async_state_poll witness_steps", idx)?;
                    ensure(
                        matches!(
                            step.method.trim().to_ascii_uppercase().as_str(),
                            "GET" | "HEAD"
                        ),
                        format!(
                            "async_state_poll witness_steps step {idx} must use read-only GET or HEAD (got '{}')",
                            step.method
                        ),
                    )?;
                }
                let has_witness_oracle = witness_steps.iter().any(step_has_observable_assertion);
                ensure(
                    has_witness_oracle,
                    "async_state_poll witness_steps must specify at least one observable body/header/JSON-pointer assertion",
                )?;
                ensure(
                    (1..=8).contains(&poll_intervals_secs.len()),
                    "async_state_poll poll_intervals_secs must contain 1..=8 intervals",
                )?;
                let mut total_ttl_secs = 0u64;
                for &iv in poll_intervals_secs {
                    ensure(
                        (1..=1_800).contains(&iv),
                        "async_state_poll each poll interval must be in 1..=1800 seconds",
                    )?;
                    total_ttl_secs = total_ttl_secs.saturating_add(iv);
                }
                ensure(
                    total_ttl_secs <= 3_600,
                    "async_state_poll total poll_intervals_secs TTL cannot exceed 3600 seconds",
                )?;
                if let Some(nc) = negative_control_step {
                    validate_http_sequence_step(nc, "async_state_poll negative_control_step", 0)?;
                    ensure(
                        matches!(
                            nc.method.trim().to_ascii_uppercase().as_str(),
                            "GET" | "HEAD" | "OPTIONS"
                        ),
                        "async_state_poll negative_control_step must use read-only GET, HEAD, or OPTIONS",
                    )?;
                }
                let after_trigger = validate_sequence_lexical_bindings(
                    trigger_steps,
                    "async_state_poll trigger_steps",
                    &BTreeSet::new(),
                    false,
                )?;
                let after_witness = validate_sequence_lexical_bindings(
                    witness_steps,
                    "async_state_poll witness_steps",
                    &after_trigger,
                    false,
                )?;
                if let Some(nc) = negative_control_step {
                    validate_step_lexical_inputs_and_assertions(
                        nc,
                        "async_state_poll negative_control_step",
                        0,
                        &after_witness,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Deterministic BLAKE3 digest of this verification specification so `FindingVerified`
    /// receipts are cryptographically bound to the exact contract that was replayed (`#47.1`).
    pub fn canonical_hash(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        blake3::hash(&bytes).to_hex().to_string()
    }

    /// Extract all sanitized HTTP(S) URLs referenced by this `VerificationSpec`.
    pub fn referenced_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self {
            Self::HttpReplay {
                url,
                negative_control_url,
                ..
            } => {
                out.push(url.clone());
                if let Some(nc) = negative_control_url {
                    out.push(nc.clone());
                }
            }
            Self::HttpSequence { steps } => {
                for st in steps {
                    out.push(sanitize_sequence_template_url(&st.url));
                }
            }
            Self::HttpRace {
                setup_steps,
                race_requests,
                verify_steps,
                ..
            } => {
                for st in setup_steps
                    .iter()
                    .chain(race_requests.iter())
                    .chain(verify_steps.iter())
                {
                    out.push(sanitize_sequence_template_url(&st.url));
                }
            }
            Self::AsyncOob { trigger_spec, .. } => {
                out.extend(trigger_spec.referenced_urls());
            }
            Self::AsyncStatePoll {
                trigger_steps,
                witness_steps,
                negative_control_step,
                ..
            } => {
                for st in trigger_steps.iter().chain(witness_steps.iter()) {
                    out.push(sanitize_sequence_template_url(&st.url));
                }
                if let Some(nc) = negative_control_step {
                    out.push(sanitize_sequence_template_url(&nc.url));
                }
            }
            Self::BrowserCheck { start_url, .. } => {
                out.push(start_url.clone());
            }
            Self::CommandPoC { .. } | Self::StaticCodeProof { .. } | Self::CrashTrace { .. } => {}
        }
        out
    }

    pub fn primary_http_url_sanitized(&self) -> Option<String> {
        match self {
            Self::HttpReplay { url, .. } => Some(url.clone()),
            Self::HttpSequence { steps } => steps
                .first()
                .map(|s| sanitize_sequence_template_url(&s.url)),
            Self::HttpRace {
                race_requests,
                setup_steps,
                ..
            } => race_requests
                .first()
                .or_else(|| setup_steps.first())
                .map(|s| sanitize_sequence_template_url(&s.url)),
            Self::AsyncOob { trigger_spec, .. } => trigger_spec.primary_http_url_sanitized(),
            Self::AsyncStatePoll {
                trigger_steps,
                witness_steps,
                ..
            } => trigger_steps
                .first()
                .or_else(|| witness_steps.first())
                .map(|s| sanitize_sequence_template_url(&s.url)),
            Self::BrowserCheck { start_url, .. } => Some(start_url.clone()),
            Self::CommandPoC { .. } | Self::StaticCodeProof { .. } | Self::CrashTrace { .. } => {
                None
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    Verified,
    Falsified,
    Inconclusive,
    /// Tier 2 blind judge found strong genuine vulnerability evidence in the original wire capture
    /// while Tier 1 static replay failed (e.g. single-use token `409`/`404` or full-table leak);
    /// preserves `Candidate` / `Unverified` status and routes `repair_hint` to `Curator`/Worker
    /// to rewrite into a self-contained spec (`#88`).
    NeedsRepair,
    /// Tier-1 deterministic physical replay succeeded on a 3rd+ sibling sharing the same physical
    /// verification signature $\sigma_{\text{phys}}$ after the 2-call `BlindJudge` cap was reached
    /// without a positive `Verified` representative (`v4.2` Stage 4); keeps `Candidate` status for
    /// Curator/Operator review without burning redundant `BlindJudge` tokens or blocking `E8`.
    Tier1ReplayedPendingReview,
    /// Trigger delivered and awaiting asynchronous out-of-band callback (`WP9` `B2b`, `14.4`).
    /// Never promotes to `Verified` or `Falsified`; keeps `Candidate` status and blocks unconditional E8 `Completed`.
    PendingAsyncOob,
}

/// Independent verification receipt produced by `ActorRole::Verifier` (or `Operator`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct VerificationReceipt {
    pub id: String,
    pub finding_id: String,
    pub verifier_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_model: Option<String>,
    /// Optional BLAKE3 digest of `VerificationSpec` replayed by `Verifier` (`serde(default)`
    /// for backward replay of historical ledgers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_hash: Option<String>,
    /// Optional BLAKE3 digest of the full claim tuple `(class, target, claim_kind, claim, verification_hash)` (`WP5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_hash: Option<String>,
    /// True when an `AsyncOob` callback window expired without receiving `min_hits` (`14.4`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expired: bool,
    pub outcome: VerificationOutcome,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_hint: Option<String>,
    /// Optional verifier-adjudicated maximum severity ceiling (`v4.2.3` `P0.4`; `None` = unbounded `Critical`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<SeverityCandidate>,
    /// Optional evidence assurance tier distinguishing dynamic reproduction from static verification (`v4.6.4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_level: Option<VerificationAssurance>,
    pub artifact_hashes: BTreeSet<String>,
    pub verified_at_ms: u64,
}

/// Comprehensive cross-domain security vulnerability taxonomy.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingClass {
    WebApi,
    BrokenAccessControl,
    AuthenticationBypass,
    Injection,
    ServerSideRequestForgery,
    CrossSiteScripting,
    RemoteCodeExecution,
    MemoryCorruption,
    CryptoProtocol,
    BusinessLogicFlaw,
    CodeSupplyChain,
    CloudInfraMisconfig,
    MobileFirmware,
    PrivilegeEscalation,
    SensitiveDataExposure,
    Custom,
}

impl FindingClass {
    /// Deterministic mapping from `FindingClass` to canonical `risk_coverage` areas (`v4.2.3` `P0.1`).
    /// Index `0` is the primary canonical area written by `auto_record_finding_risk_coverage`.
    pub fn mapped_risk_areas(self) -> &'static [&'static str] {
        match self {
            Self::BrokenAccessControl | Self::PrivilegeEscalation => {
                &["idor_bac", "broken_access_control", "mass_assignment"]
            }
            Self::AuthenticationBypass => {
                &["authn_session", "authentication_bypass", "crypto_protocol"]
            }
            Self::CryptoProtocol => &["crypto_protocol", "authn_session"],
            Self::Injection | Self::RemoteCodeExecution => &[
                "sqli",
                "cmdi",
                "path_traversal",
                "file_upload",
                "xss",
                "injection",
            ],
            Self::CrossSiteScripting => &["xss", "injection"],
            Self::ServerSideRequestForgery => &["ssrf"],
            Self::BusinessLogicFlaw => &["business_logic", "mass_assignment"],
            Self::SensitiveDataExposure | Self::CloudInfraMisconfig | Self::WebApi => {
                &["info_leak", "cors_misconfig", "sensitive_data_exposure"]
            }
            Self::CodeSupplyChain
            | Self::MobileFirmware
            | Self::MemoryCorruption
            | Self::Custom => &["custom"],
        }
    }

    pub fn matches_risk_area(self, risk_area: &str) -> bool {
        let raw_lc = risk_area.trim().to_ascii_lowercase().replace('-', "_");
        if raw_lc.is_empty() {
            return false;
        }
        let norm = super::execution::normalize_risk_area(risk_area).unwrap_or(raw_lc.as_str());
        if self
            .mapped_risk_areas()
            .iter()
            .any(|&a| a == norm || a == raw_lc)
        {
            return true;
        }
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(|s| s == raw_lc || s == norm))
            .unwrap_or(false)
    }

    /// True when relabeling a `Verified` finding from `from` to `to` during editorial curation
    /// remains within the same Tier-1 verification-gate equivalence family (`WS1.3` & `R2`).
    /// Cross-mechanism escalations into stricter unchecked gates (e.g. `SensitiveDataExposure` ->
    /// `CrossSiteScripting`, `RemoteCodeExecution`, `Injection`, `ServerSideRequestForgery`, or
    /// `BrokenAccessControl`) return `false` and require re-verification.
    pub fn editorial_relabel_preserves_verification(from: Self, to: Self) -> bool {
        if from == to {
            return true;
        }
        let info_or_config_family = |c: Self| {
            matches!(
                c,
                Self::WebApi | Self::SensitiveDataExposure | Self::CloudInfraMisconfig
            )
        };
        if (info_or_config_family(from) || from == Self::Custom) && info_or_config_family(to) {
            return true;
        }
        let authn_crypto_family =
            |c: Self| matches!(c, Self::AuthenticationBypass | Self::CryptoProtocol);
        if authn_crypto_family(from) && authn_crypto_family(to) {
            return true;
        }
        if matches!(from, Self::BrokenAccessControl | Self::PrivilegeEscalation)
            && matches!(
                to,
                Self::BrokenAccessControl | Self::PrivilegeEscalation | Self::BusinessLogicFlaw
            )
        {
            return true;
        }
        false
    }
}

#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum SeverityCandidate {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl SeverityCandidate {
    /// Monotonic severity rank (`Info = 1` .. `Critical = 5`) so escalation checks
    /// (`next.severity_rank() > current.severity_rank()`) never confuse enum variant order.
    pub fn severity_rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }

    pub fn from_rank(rank: u8) -> Self {
        match rank {
            0 | 1 => Self::Info,
            2 => Self::Low,
            3 => Self::Medium,
            4 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// Root-cause remediation granularity under the Single-Fix Principle (`#84`).
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingGranularity {
    OriginConfig,
    NamespacePolicy,
    SharedAsset,
    #[default]
    EndpointLogic,
}

/// Maximum number of child instances attached to a single root-cause `Finding` (`#84`).
pub const MAX_FINDING_INSTANCES: usize = MAX_ARTIFACT_REFS;
/// Maximum number of artifact hashes per `FindingInstance`.
pub const MAX_INSTANCE_ARTIFACTS: usize = 16;
/// Maximum UTF-8 byte length of `root_cause_key`.
pub const MAX_ROOT_CAUSE_KEY_BYTES: usize = 256;

/// Independent Truth Gate #2 verification state per child `FindingInstance` (`#84`).
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum InstanceVerificationStatus {
    #[default]
    Unverified,
    Verified,
    Falsified,
    NeedsRepair,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Affected symptom/route instance consolidated under a root-cause `Finding` (`#84`, `#98`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FindingInstance {
    pub id: String,
    pub location: String,
    pub symptom: String,
    pub artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationSpec>,
    #[serde(default)]
    pub status: InstanceVerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_candidate: Option<SeverityCandidate>,
    pub proposed_by: String,
    #[serde(default)]
    pub proposed_at_revision: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub proposed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifications: Vec<VerificationReceipt>,
}

/// Structured classification of a deprioritized, deferred, or stalled testing direction (`#99`).
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum DeferralKind {
    #[default]
    Deprioritized,
    Deferred,
    Stalled,
}

impl DeferralKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deprioritized => "deprioritized",
            Self::Deferred => "deferred",
            Self::Stalled => "stalled",
        }
    }

    pub fn zh_label(self) -> &'static str {
        match self {
            Self::Deprioritized => "优先级降级",
            Self::Deferred => "暂缓推迟",
            Self::Stalled => "长期停摆待确认",
        }
    }
}

/// Ledger-tracked record of a testing direction explicitly deprioritized/deferred by an agent
/// or flagged by the runtime stall watchdog (`#99`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DeferredDirection {
    pub id: String,
    pub workstream: String,
    #[serde(default)]
    pub kind: DeferralKind,
    pub reason: String,
    pub affected_scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_intent_ids: Vec<String>,
    pub actor: ActorRole,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub resolved: bool,
}

impl DeferredDirection {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "deferred direction id is invalid")?;
        ensure(
            valid_text(&self.workstream, 256),
            "deferred direction workstream must be non-empty and <= 256 bytes",
        )?;
        ensure(
            valid_text(&self.reason, MAX_SUMMARY_BYTES),
            "deferred direction reason must be non-empty and <= 512 bytes",
        )?;
        ensure(
            valid_text(&self.affected_scope, MAX_SUMMARY_BYTES),
            "deferred direction affected_scope must be non-empty and <= 512 bytes",
        )?;
        ensure(
            self.related_intent_ids.len() <= 128,
            "deferred direction related_intent_ids exceeds 128 limit",
        )?;
        for iid in &self.related_intent_ids {
            ensure(
                valid_id(iid),
                "deferred direction related intent id is invalid",
            )?;
        }
        Ok(())
    }
}

impl FindingInstance {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "finding instance id is invalid")?;
        ensure(
            valid_text(&self.location, 256),
            "finding instance location is invalid",
        )?;
        ensure(
            valid_text(&self.symptom, MAX_SUMMARY_BYTES),
            "finding instance symptom is invalid",
        )?;
        ensure(
            !self.artifact_hashes.is_empty()
                && self.artifact_hashes.len() <= MAX_INSTANCE_ARTIFACTS,
            "finding instance must cite between 1 and 16 captured artifact hashes",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "finding instance artifact hash is malformed")?;
        }
        if let Some(ref spec) = self.verification {
            spec.validate()?;
        }
        ensure(
            valid_text(&self.proposed_by, crate::MAX_ID_BYTES),
            "finding instance proposed_by is invalid",
        )?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Candidate,
    Verified,
    Signed,
    Rejected,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FindingSignoff {
    pub approved: bool,
    pub reason: String,
    pub signed_at_revision: u64,
    pub signed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
}

/// Editorial / deduplication / verification-repair patch emitted by `Curator`, `Lead`, or `Operator`
/// while strictly preserving Truth Gate #2 (`Curator`/`Lead` can never self-mark `Verified` or `Signed`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FindingCurationPatch {
    pub finding_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<FindingClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_candidate: Option<SeverityCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub add_artifact_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub add_primitive_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granularity: Option<FindingGranularity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appends_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_kind: Option<FindingClaimKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
}

/// Evidence-bound security finding passing through `Candidate -> Verified -> Signed`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub class: FindingClass,
    pub severity_candidate: SeverityCandidate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_kind: Option<FindingClaimKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    pub target: String,
    pub summary: String,
    pub impact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(default)]
    pub primitive_ids: BTreeSet<String>,
    pub artifact_hashes: BTreeSet<String>,
    pub verification: VerificationSpec,
    pub status: FindingStatus,
    pub proposed_by: String,
    pub proposed_at_revision: u64,
    #[serde(default)]
    pub verifications: Vec<VerificationReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signoff: Option<FindingSignoff>,
    #[serde(default)]
    pub granularity: FindingGranularity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appends_to: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<FindingInstance>,
    /// Pre-escalation parent `severity_candidate` so `FindingInstanceDetached` can accurately
    /// recompute severity when an escalating child instance is detached (`#84` Review #8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_severity_candidate: Option<SeverityCandidate>,
}

impl VerificationSpec {
    /// True iff this `VerificationSpec` is a chained `HttpSequence` containing a non-idempotent
    /// (`POST`/`PUT`/`PATCH`/`DELETE`) prepended prerequisite step (`v4.6.2` `CS2` Fail-Fast rule:
    /// forbids blind auto-retries on `Inconclusive` timeout/transport errors).
    pub fn has_non_idempotent_chained_prerequisite(&self) -> bool {
        match self {
            Self::HttpSequence { steps } => steps.iter().any(|s| {
                s.is_chained_prerequisite()
                    && matches!(
                        s.method.trim().to_ascii_uppercase().as_str(),
                        "POST" | "PUT" | "PATCH" | "DELETE"
                    )
            }),
            _ => false,
        }
    }

    pub fn max_inconclusive_attempts(&self) -> usize {
        if self.has_non_idempotent_chained_prerequisite() {
            1
        } else {
            2
        }
    }
}

impl Finding {
    pub fn validate_proposal(&self) -> Result<()> {
        ensure(valid_id(&self.id), "finding id is invalid")?;
        ensure(valid_text(&self.title, 256), "finding title is invalid")?;
        ensure(valid_text(&self.target, 256), "finding target is invalid")?;
        ensure(
            valid_text(&self.summary, MAX_TEXT_BYTES),
            "finding summary is invalid",
        )?;
        ensure(
            valid_text(&self.impact, MAX_TEXT_BYTES),
            "finding impact is invalid",
        )?;
        if let Some(ref aid) = self.attempt_id {
            ensure(valid_id(aid), "finding attempt_id is invalid")?;
        }
        if let Some(ref hid) = self.hypothesis_id {
            ensure(valid_id(hid), "finding hypothesis_id is invalid")?;
        }
        if let Some(ref cl) = self.claim {
            ensure(
                valid_text(cl, MAX_SUMMARY_BYTES),
                "finding claim must be non-empty and <= 512 bytes",
            )?;
        }
        let allow_empty_artifacts =
            matches!(self.verification, VerificationSpec::StaticCodeProof { .. });
        ensure(
            (allow_empty_artifacts || !self.artifact_hashes.is_empty())
                && self.artifact_hashes.len() <= MAX_ARTIFACT_REFS,
            "finding must cite between 1 and 64 captured artifact hashes",
        )?;
        for h in &self.artifact_hashes {
            ensure(valid_hash(h), "finding artifact hash is malformed")?;
        }
        self.verification.validate()?;
        if let Some(ref key) = self.root_cause_key {
            let is_repo_key = key.starts_with("repo://");
            let single_origin = extract_single_finding_origin(self);
            if !is_repo_key && self.granularity != FindingGranularity::EndpointLogic {
                ensure(
                    single_origin.is_some(),
                    "root_cause_key requires a single concrete Web Origin target",
                )?;
            }
            validate_root_cause_key(key, Some(self.granularity), single_origin.as_deref())?;
        }
        if let Some(ref parent_id) = self.appends_to {
            ensure(
                valid_id(parent_id) && parent_id != &self.id,
                "finding appends_to is invalid",
            )?;
        }
        ensure(
            self.instances.len() <= MAX_FINDING_INSTANCES,
            "finding instances exceed maximum limit of 64",
        )?;
        let mut seen_inst_ids = BTreeSet::new();
        for inst in &self.instances {
            inst.validate()?;
            ensure(
                seen_inst_ids.insert(inst.id.as_str()),
                "finding contains duplicate instance id",
            )?;
        }
        Ok(())
    }

    /// Deterministic BLAKE3 digest of falsifiable claim fields `(lowercased_target, claim_kind, claim, verification_hash)`,
    /// decoupled from editorial `FindingClass` taxonomy relabeling (`WP5`, `WS1.3` & `R2`).
    pub fn canonical_claim_hash(&self) -> String {
        let payload = serde_json::to_vec(&(
            self.target.trim().to_ascii_lowercase(),
            self.claim_kind,
            self.claim.as_deref().unwrap_or(""),
            self.verification.canonical_hash(),
        ))
        .unwrap_or_default();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4.6-finding-claim-hash\0");
        hasher.update(&payload);
        hasher.finalize().to_hex().to_string()
    }

    /// Legacy v4.0..v4.5.1 `claim_hash` formula including `self.class`, retained strictly so
    /// historical ledger receipts replay without invalidation (`WS1.3`).
    pub fn legacy_claim_hash_with_class(&self) -> String {
        let payload = serde_json::to_vec(&(
            self.class,
            self.target.trim().to_ascii_lowercase(),
            self.claim_kind,
            self.claim.as_deref().unwrap_or(""),
            self.verification.canonical_hash(),
        ))
        .unwrap_or_default();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-finding-claim-hash\0");
        hasher.update(&payload);
        hasher.finalize().to_hex().to_string()
    }

    /// True iff `receipt` matches this finding's current `verification_hash` AND (when `receipt.claim_hash`
    /// is `Some`) `canonical_claim_hash()` or historical `legacy_claim_hash_with_class()` (`WP5`, `WS1.3`).
    pub fn receipt_matches_current_contract(&self, receipt: &VerificationReceipt) -> bool {
        let spec_ok = receipt
            .verification_hash
            .as_deref()
            .is_none_or(|vh| vh == self.verification.canonical_hash());
        let cur_ch = self.canonical_claim_hash();
        let claim_ok = receipt
            .claim_hash
            .as_deref()
            .is_none_or(|ch| ch == cur_ch || ch == self.legacy_claim_hash_with_class());
        spec_ok && claim_ok
    }

    /// When `self.status == FindingStatus::Candidate`, returns `Some(spec_hash)` iff the latest
    /// verification receipt is absent, does not match `self.verification.canonical_hash()` (and
    /// `self.canonical_claim_hash()` when `receipt.claim_hash` is set), or is
    /// `VerificationOutcome::Inconclusive` with `< 2` `Inconclusive` attempts on the current contract (`#101`, `#4`, `WP5`).
    pub fn needs_verification_for_current_spec(&self) -> Option<String> {
        if self.status != FindingStatus::Candidate {
            return None;
        }
        let h = self.verification.canonical_hash();
        let max_inc = self.verification.max_inconclusive_attempts();
        match self.verifications.last() {
            None => Some(h),
            Some(last) if !self.receipt_matches_current_contract(last) => Some(h),
            Some(last) if last.outcome == VerificationOutcome::Inconclusive => {
                let count = self
                    .verifications
                    .iter()
                    .filter(|r| {
                        self.receipt_matches_current_contract(r)
                            && r.outcome == VerificationOutcome::Inconclusive
                    })
                    .count();
                (count < max_inc).then_some(h)
            }
            Some(_) => None,
        }
    }

    /// Returns `(instance_id, spec_hash)` for every non-`Verified` child instance carrying a
    /// `VerificationSpec` whose latest receipt is absent, does not match `spec.canonical_hash()`,
    /// or is `Inconclusive` with `< 2` `Inconclusive` attempts on the current spec, provided the
    /// parent finding is neither `Rejected` nor `Signed` (`#101`, `#4`).
    pub fn instances_needing_verification(&self) -> Vec<(String, String)> {
        if matches!(self.status, FindingStatus::Rejected | FindingStatus::Signed) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for inst in &self.instances {
            if inst.status != InstanceVerificationStatus::Verified
                && let Some(ref spec) = inst.verification
            {
                let h = spec.canonical_hash();
                let max_inc = spec.max_inconclusive_attempts();
                let needs = match inst.verifications.last() {
                    None => true,
                    Some(last) if last.verification_hash.as_deref() != Some(h.as_str()) => true,
                    Some(last) if last.outcome == VerificationOutcome::Inconclusive => {
                        let count = inst
                            .verifications
                            .iter()
                            .filter(|r| {
                                r.verification_hash.as_deref() == Some(h.as_str())
                                    && r.outcome == VerificationOutcome::Inconclusive
                            })
                            .count();
                        count < max_inc
                    }
                    Some(_) => false,
                };
                if needs {
                    out.push((inst.id.clone(), h));
                }
            }
        }
        out
    }

    /// True when a `Candidate` finding has `>= 2` `Inconclusive` verification receipts on its
    /// current `spec_hash` (with the latest receipt `Inconclusive`), OR any non-`Verified` child
    /// instance has `>= 2` `Inconclusive` receipts on its current `spec_hash` (with latest `Inconclusive`).
    pub fn has_exhausted_inconclusive_retries(&self) -> bool {
        if matches!(self.status, FindingStatus::Rejected | FindingStatus::Signed) {
            return false;
        }
        let max_inc = self.verification.max_inconclusive_attempts();
        if self.status == FindingStatus::Candidate
            && self.verifications.last().is_some_and(|last| {
                self.receipt_matches_current_contract(last)
                    && last.outcome == VerificationOutcome::Inconclusive
            })
            && self
                .verifications
                .iter()
                .filter(|r| {
                    self.receipt_matches_current_contract(r)
                        && r.outcome == VerificationOutcome::Inconclusive
                })
                .count()
                >= max_inc
        {
            return true;
        }
        self.instances.iter().any(|inst| {
            if inst.status == InstanceVerificationStatus::Verified {
                return false;
            }
            let Some(ref spec) = inst.verification else {
                return false;
            };
            let h = spec.canonical_hash();
            let inst_max_inc = spec.max_inconclusive_attempts();
            inst.verifications.last().is_some_and(|last| {
                last.verification_hash.as_deref() == Some(h.as_str())
                    && last.outcome == VerificationOutcome::Inconclusive
            }) && inst
                .verifications
                .iter()
                .filter(|r| {
                    r.verification_hash.as_deref() == Some(h.as_str())
                        && r.outcome == VerificationOutcome::Inconclusive
                })
                .count()
                >= inst_max_inc
        })
    }

    /// Maximum allowed severity ceiling derived monotonically across the parent finding's latest
    /// `Verified` receipt and all `Verified` child instances' latest `Verified` receipts (`v4.2.3` `P0.4`).
    /// `max_severity == None` on any `Verified` receipt denotes no cap (`Critical`).
    pub fn effective_verified_severity_ceiling(&self) -> SeverityCandidate {
        let mut best_rank: Option<u8> = None;
        if let Some(parent_ver) = self.verifications.iter().rev().find(|r| {
            r.outcome == VerificationOutcome::Verified && self.receipt_matches_current_contract(r)
        }) {
            let rank = parent_ver
                .max_severity
                .unwrap_or(SeverityCandidate::Critical)
                .severity_rank();
            best_rank = Some(best_rank.map_or(rank, |prev| prev.max(rank)));
        }
        for inst in &self.instances {
            if inst.status != InstanceVerificationStatus::Verified {
                continue;
            }
            if let Some(inst_ver) = inst
                .verifications
                .iter()
                .rev()
                .find(|r| r.outcome == VerificationOutcome::Verified)
            {
                let rank = inst_ver
                    .max_severity
                    .unwrap_or(SeverityCandidate::Critical)
                    .severity_rank();
                best_rank = Some(best_rank.map_or(rank, |prev| prev.max(rank)));
            }
        }
        best_rank
            .map(SeverityCandidate::from_rank)
            .unwrap_or(SeverityCandidate::Critical)
    }

    /// Extract concrete `"METHOD http://origin/path_template"` (or `"* http://origin/path_template"`)
    /// attack-step operation surfaces covered by this finding (`v4.2.3` `P0.1`).
    /// Never emits bare origins without an explicit path, and for `Mutate` sequences emits only
    /// mutating attack steps (excluding readback `GET` steps and setup/restore steps).
    pub fn covered_concrete_operation_surfaces(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let target_explicit = parse_explicit_method_and_url_path(&self.target);
        collect_spec_attack_surfaces(
            &self.verification,
            self.claim_kind,
            target_explicit.as_ref(),
            &mut out,
        );
        for inst in &self.instances {
            let inst_target = parse_explicit_method_and_url_path(&inst.location)
                .or_else(|| target_explicit.clone());
            if let Some(ref spec) = inst.verification {
                collect_spec_attack_surfaces(spec, self.claim_kind, inst_target.as_ref(), &mut out);
            } else if let Some((opt_m, orig, pt)) = inst_target {
                let m = opt_m.unwrap_or_else(|| "*".to_string());
                out.insert(format!("{m} {orig}{pt}"));
            }
        }
        out
    }
}

/// Parse `raw_url` (supporting `{{var}}` templates in path/query) and return
/// `Some((normalized_origin, endpoint_path_template))` iff `raw_url` explicitly includes `'/'` or `'?'`
/// after `scheme://authority` (so bare `"http://127.0.0.1:3333"` returns `None`, while
/// `"http://127.0.0.1:3333/"` returns `Some(("http://127.0.0.1:3333", "/"))`).
pub fn url_has_explicit_non_empty_path(raw_url: &str) -> Option<(String, String)> {
    let trimmed = raw_url.trim();
    let after_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let has_explicit_path_or_query = after_scheme.contains('/') || after_scheme.contains('?');
    if !has_explicit_path_or_query {
        return None;
    }
    let uuid_sanitized = sanitize_template_url_with_uuid(trimmed);
    let parsed = Url::parse(&uuid_sanitized).ok()?;
    let orig = normalize_web_origin_url(&uuid_sanitized)?;
    let pt = endpoint_path_template(parsed.path());
    let pt = if pt.is_empty() { "/".to_string() } else { pt };
    Some((orig, pt))
}

fn sanitize_template_url_with_uuid(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        if let Some(close) = after.find("}}") {
            out.push_str("00000000-0000-4000-8000-000000000000");
            rest = &after[close + 2..];
        } else {
            out.push_str("{{");
            rest = after;
            break;
        }
    }
    out.push_str(rest);
    out
}

fn parse_explicit_method_and_url_path(
    raw_target: &str,
) -> Option<(Option<String>, String, String)> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || is_non_concrete_origin_target(trimmed) {
        return None;
    }
    let without_op = if let Some(rest) = trimmed.strip_suffix(']')
        && let Some((head, _)) = rest.rsplit_once(" [")
    {
        head.trim()
    } else {
        trimmed
    };
    let (explicit_method, url_part) = if let Some((m, rest)) = without_op.split_once(' ')
        && matches!(
            m.trim().to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "*"
        ) {
        (Some(m.trim().to_ascii_uppercase()), rest.trim())
    } else {
        (None, without_op)
    };
    let (orig, pt) = url_has_explicit_non_empty_path(url_part)?;
    Some((explicit_method, orig, pt))
}

fn collect_spec_attack_surfaces(
    spec: &VerificationSpec,
    claim_kind: Option<FindingClaimKind>,
    target_explicit: Option<&(Option<String>, String, String)>,
    out: &mut BTreeSet<String>,
) {
    match spec {
        VerificationSpec::HttpReplay { method, url, .. } => {
            if let Some((orig, pt)) = url_has_explicit_non_empty_path(url) {
                out.insert(format!("{} {orig}{pt}", method.trim().to_ascii_uppercase()));
            }
        }
        VerificationSpec::HttpSequence { steps } => {
            let parsed_steps: Vec<(usize, String, String, String, Option<&str>)> = steps
                .iter()
                .enumerate()
                .filter_map(|(idx, st)| {
                    let (orig, pt) = url_has_explicit_non_empty_path(&st.url)?;
                    Some((
                        idx,
                        st.method.trim().to_ascii_uppercase(),
                        orig,
                        pt,
                        st.auth_profile.as_deref(),
                    ))
                })
                .collect();
            if parsed_steps.is_empty() {
                return;
            }
            if claim_kind == Some(FindingClaimKind::Mutate) {
                let write_steps: Vec<_> = parsed_steps
                    .iter()
                    .filter(|(_, m, _, _, _)| {
                        matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                    })
                    .collect();
                if !write_steps.is_empty() {
                    if let Some((_, t_orig, t_pt)) = target_explicit
                        && *t_pt != "/"
                        && write_steps
                            .iter()
                            .any(|(_, _, orig, pt, _)| orig == t_orig && pt == t_pt)
                    {
                        for (_, m, orig, pt, _) in &write_steps {
                            if orig == t_orig && pt == t_pt {
                                out.insert(format!("{m} {orig}{pt}"));
                            }
                        }
                        return;
                    }
                    let last_step_idx = steps.len().saturating_sub(1);
                    for &&(idx, ref m, ref orig, ref pt, role) in &write_steps {
                        // Exclude trailing owner-restore step if an earlier write step already hit
                        // the same `(origin, path_template)` under a different `auth_profile`.
                        let is_trailing_restore = idx == last_step_idx
                            && write_steps.len() > 1
                            && write_steps
                                .iter()
                                .any(|&&(e_idx, _, ref e_o, ref e_pt, e_role)| {
                                    e_idx < idx && e_o == orig && e_pt == pt && e_role != role
                                });
                        if !is_trailing_restore {
                            out.insert(format!("{m} {orig}{pt}"));
                        }
                    }
                } else if let Some((_, t_orig, t_pt)) = target_explicit
                    && parsed_steps
                        .iter()
                        .any(|(_, _, orig, pt, _)| orig == t_orig && pt == t_pt)
                {
                    for (_, m, orig, pt, _) in &parsed_steps {
                        if orig == t_orig && pt == t_pt {
                            out.insert(format!("{m} {orig}{pt}"));
                        }
                    }
                } else {
                    // All-GET state mutation without explicit target path: take non-final step(s).
                    let take_n = parsed_steps.len().saturating_sub(1).max(1);
                    for (_, m, orig, pt, _) in parsed_steps.iter().take(take_n) {
                        out.insert(format!("{m} {orig}{pt}"));
                    }
                }
            } else if let Some((_, t_orig, t_pt)) = target_explicit
                && *t_pt != "/"
                && parsed_steps
                    .iter()
                    .any(|(_, _, orig, pt, _)| orig == t_orig && pt == t_pt)
            {
                for (_, m, orig, pt, _) in &parsed_steps {
                    if orig == t_orig && pt == t_pt {
                        out.insert(format!("{m} {orig}{pt}"));
                    }
                }
            } else {
                for (_, m, orig, pt, _) in &parsed_steps {
                    out.insert(format!("{m} {orig}{pt}"));
                }
            }
        }
        VerificationSpec::BrowserCheck { start_url, .. } => {
            if let Some((orig, pt)) = url_has_explicit_non_empty_path(start_url) {
                out.insert(format!("GET {orig}{pt}"));
            }
        }
        VerificationSpec::HttpRace { race_requests, .. } => {
            for st in race_requests {
                if let Some((orig, pt)) = url_has_explicit_non_empty_path(&st.url) {
                    out.insert(format!(
                        "{} {orig}{pt}",
                        st.method.trim().to_ascii_uppercase()
                    ));
                }
            }
        }
        VerificationSpec::AsyncOob { trigger_spec, .. } => {
            collect_spec_attack_surfaces(trigger_spec, claim_kind, target_explicit, out);
        }
        VerificationSpec::AsyncStatePoll {
            trigger_steps,
            witness_steps,
            ..
        } => {
            for st in trigger_steps.iter().chain(witness_steps.iter()) {
                if let Some((orig, pt)) = url_has_explicit_non_empty_path(&st.url) {
                    out.insert(format!(
                        "{} {orig}{pt}",
                        st.method.trim().to_ascii_uppercase()
                    ));
                }
            }
        }
        VerificationSpec::CommandPoC { .. }
        | VerificationSpec::StaticCodeProof { .. }
        | VerificationSpec::CrashTrace { .. } => {
            if let Some((opt_m, orig, pt)) = target_explicit {
                let m = opt_m.as_deref().unwrap_or("*");
                out.insert(format!("{m} {orig}{pt}"));
            }
        }
    }
}

/// True when `raw_target` is a wildcard, bare path, or non-Web target prefix (`org:`, `cidr:`,
/// `repo:`, `binary:`, `lab:`, `container:`) that must NEVER participate in cross-path auto-merge.
pub fn is_non_concrete_origin_target(raw_target: &str) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed.starts_with("*.")
        || trimmed.starts_with('/')
        || trimmed.contains('*')
    {
        return true;
    }
    let lc = trimmed.to_ascii_lowercase();
    for prefix in [
        "org:",
        "cidr:",
        "repo:",
        "binary:",
        "lab:",
        "container:",
        "host:",
    ] {
        if lc.starts_with(prefix) {
            return true;
        }
    }
    false
}

/// Parse a single `http://` or `https://` URL and normalize its Web Origin as
/// `scheme://host[:non_default_port]` (lowercased scheme/ASCII host, punycode IDN,
/// bracketed IPv6, omitting default ports `http:80` and `https:443`).
pub fn normalize_web_origin_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed.contains(',')
        || trimmed.contains(';')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() || host.contains('*') {
        return None;
    }
    Some(match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    })
}

fn split_target_tokens(raw_target: &str) -> Vec<&str> {
    raw_target
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Extract all normalized `scheme://host[:non_default_port]` Web Origins referenced by a `Finding`.
/// Returns an empty set when `target` is `*`, a bare path, `org:`/`cidr:`/`repo:`/`binary:`, or an
/// ambiguous unschemed multi-target list such as `"a.com,b.com"`.
pub fn extract_finding_origins(f: &Finding) -> BTreeSet<String> {
    if is_non_concrete_origin_target(&f.target) {
        return BTreeSet::new();
    }
    let tokens = split_target_tokens(&f.target);
    if tokens.is_empty() {
        return BTreeSet::new();
    }
    if tokens.len() > 1 {
        let mut origins = BTreeSet::new();
        for tok in tokens {
            if is_non_concrete_origin_target(tok) {
                return BTreeSet::new();
            }
            let Some(orig) = normalize_web_origin_url(tok) else {
                // Multi-target without explicit `http(s)://` per token (e.g. `"a.com,b.com"`):
                // never fall back to `f.verification`'s single URL!
                return BTreeSet::new();
            };
            origins.insert(orig);
        }
        return origins;
    }

    let tok = tokens[0];
    if let Some(orig) = normalize_web_origin_url(tok) {
        return BTreeSet::from([orig]);
    }

    // Single bare `host` or `host:port` token: resolve scheme/origin from `f.verification` ONLY if
    // the verification URL's host and port match `tok` unambiguously.
    let ver_url_owned = f.verification.primary_http_url_sanitized();
    let Some(u_str) = ver_url_owned.as_deref() else {
        return BTreeSet::new();
    };
    let Some(ver_origin) = normalize_web_origin_url(u_str) else {
        return BTreeSet::new();
    };
    let Ok(parsed_ver) = Url::parse(u_str) else {
        return BTreeSet::new();
    };
    let Ok(probe_tok) = Url::parse(&format!("http://{tok}")) else {
        return BTreeSet::new();
    };
    if !probe_tok.path().trim_matches('/').is_empty()
        || probe_tok.query().is_some()
        || probe_tok.fragment().is_some()
    {
        return BTreeSet::new();
    }
    if probe_tok.host_str() != parsed_ver.host_str() {
        return BTreeSet::new();
    }
    // Check explicit `:port` in `tok` (account for `http://host:80` where `probe_tok.port()` is None).
    let tok_has_explicit_port = if tok.starts_with('[') {
        tok.contains("]:")
    } else {
        tok.contains(':')
    };
    if tok_has_explicit_port {
        let tok_port = probe_tok.port_or_known_default();
        if tok_port != parsed_ver.port_or_known_default() {
            return BTreeSet::new();
        }
    } else if parsed_ver.port().is_some() {
        // Bare hostname without port must not match a non-default port like `:3333` vs `:18080`.
        return BTreeSet::new();
    }
    BTreeSet::from([ver_origin])
}

/// Extract a single unambiguous normalized Web Origin (`scheme://host[:non_default_port]`) for `f`,
/// returning `None` on multi-origin targets (`"https://a.com,https://b.com"`, `"a.com,b.com"`) or
/// non-concrete targets (`*`, bare paths, `org:`, `cidr:`, `repo:`, `binary:`).
pub fn extract_single_finding_origin(f: &Finding) -> Option<String> {
    let origins = extract_finding_origins(f);
    (origins.len() == 1)
        .then(|| origins.into_iter().next())
        .flatten()
}

fn normalize_repo_rel_path_and_lines(raw: &str) -> Option<(String, Option<(u32, u32)>)> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return None;
    }
    let (path_only, line_range) = if let Some((left, right)) = trimmed.rsplit_once(':') {
        let parsed = if let Some((a, b)) = right.split_once('-') {
            a.parse::<u32>()
                .ok()
                .zip(b.parse::<u32>().ok())
                .filter(|(s, e)| *s >= 1 && *e >= *s)
        } else {
            right
                .parse::<u32>()
                .ok()
                .filter(|s| *s >= 1)
                .map(|s| (s, s))
        };
        if parsed.is_some() && !left.is_empty() {
            (left, parsed)
        } else {
            (trimmed.as_str(), None)
        }
    } else {
        (trimmed.as_str(), None)
    };
    let mut segs: Vec<&str> = Vec::new();
    for seg in path_only.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." {
            continue;
        }
        if s == ".." {
            return None;
        }
        segs.push(s);
    }
    if segs.is_empty() {
        return None;
    }
    Some((segs.join("/"), line_range))
}

fn extract_repo_target_token(raw_target: &str) -> Option<(String, Option<(String, Option<(u32, u32)>)>)> {
    let trimmed = raw_target.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("repo:") {
        return None;
    }
    let after_prefix = &trimmed["repo:".len()..];
    let first_tok = after_prefix
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';'))
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let (repo_raw, rest_opt) = match first_tok.split_once('/') {
        Some((id, rest)) => (id, Some(rest)),
        None => (first_tok, None),
    };
    let repo_id = repo_raw.trim_end_matches(':');
    if !valid_id(repo_id) {
        return None;
    }
    let rel = rest_opt.and_then(normalize_repo_rel_path_and_lines);
    Some((repo_id.to_string(), rel))
}

/// Extract the canonical repository target ID for a white-box / source-code finding.
pub fn extract_single_finding_repo_id(f: &Finding) -> Option<String> {
    if let VerificationSpec::StaticCodeProof { repo_target_id, .. } = &f.verification
        && valid_id(repo_target_id)
    {
        return Some(repo_target_id.clone());
    }
    if let Some(ref key) = f.root_cause_key
        && let Some(rest) = key.trim().strip_prefix("repo://")
        && let Some((repo_part, _)) = rest.split_once('#')
    {
        let repo_id = repo_part.split('/').next().unwrap_or("").trim();
        if valid_id(repo_id) {
            return Some(repo_id.to_string());
        }
    }
    extract_repo_target_token(&f.target).map(|(id, _)| id)
}

/// Extract `(repo_id, normalized_rel_path, optional_line_range)` for a source-code finding.
pub fn extract_finding_code_location(f: &Finding) -> Option<(String, String, Option<(u32, u32)>)> {
    if let VerificationSpec::StaticCodeProof {
        repo_target_id,
        file_path,
        start_line,
        end_line,
        ..
    } = &f.verification
        && valid_id(repo_target_id)
        && let Some((mut norm_path, _)) = normalize_repo_rel_path_and_lines(file_path)
    {
        let dup_prefix = format!("{repo_target_id}/");
        if let Some(stripped) = norm_path.strip_prefix(&dup_prefix)
            && !stripped.is_empty()
        {
            norm_path = stripped.to_string();
        }
        let range = (*start_line >= 1 && *end_line >= *start_line)
            .then_some((*start_line, *end_line));
        return Some((repo_target_id.clone(), norm_path, range));
    }
    if let Some(ref key) = f.root_cause_key
        && let Some(rest) = key.trim().strip_prefix("repo://")
        && let Some((repo_part, _)) = rest.split_once('#')
        && let Some((repo_id, rel_raw)) = repo_part.split_once('/')
        && valid_id(repo_id)
        && let Some((norm_path, line_range)) = normalize_repo_rel_path_and_lines(rel_raw)
    {
        return Some((repo_id.to_string(), norm_path, line_range));
    }
    if let Some((repo_id, Some((norm_path, line_range)))) = extract_repo_target_token(&f.target) {
        return Some((repo_id, norm_path, line_range));
    }
    // Also recover `<rel_path>` when `target` is `"repo:<id> app/Services/Foo.php (...)"`.
    if let Some((repo_id, None)) = extract_repo_target_token(&f.target) {
        for tok in f.target.split_whitespace().skip(1) {
            let cleaned = tok.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';' | '`' | '"'));
            if cleaned.contains('/')
                && !cleaned.contains("://")
                && !cleaned.starts_with('/')
                && let Some((norm_path, line_range)) = normalize_repo_rel_path_and_lines(cleaned)
            {
                return Some((repo_id, norm_path, line_range));
            }
        }
    }
    None
}

/// True for generic top-level or boilerplate framework entrypoints whose relative paths naturally
/// collide across unrelated repositories (excluded from *cross-repo* copied-file collision matching,
/// while still participating in *same-repo* deduplication).
pub fn is_generic_framework_code_path(rel_path: &str) -> bool {
    let lc = rel_path.trim().replace('\\', "/").to_ascii_lowercase();
    let trimmed = lc.trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    if !trimmed.contains('/') {
        // Root-level `.env`, `package.json`, `composer.json`, `index.html`, etc. are generic across
        // distinct repos; only distinctive nested paths or private keys/certs match cross-repo.
        return !(trimmed.ends_with(".pem") || trimmed.ends_with(".key") || trimmed.ends_with(".p12"));
    }
    matches!(
        trimmed,
        "routes/api.php"
            | "routes/web.php"
            | "routes/console.php"
            | "routes/channels.php"
            | "config/app.php"
            | "config/auth.php"
            | "config/cors.php"
            | "config/session.php"
            | "config/database.php"
            | "app/http/kernel.php"
            | "app/http/middleware/verifycsrftoken.php"
            | "src/main.ts"
            | "src/main.js"
            | "src/index.ts"
            | "src/index.js"
            | "src/app.tsx"
            | "src/app.jsx"
            | "src/app.vue"
            | "src/router/index.ts"
            | "src/router/index.js"
    )
}

/// Extract normalized Web Origins from an arbitrary target string (e.g. `Intent.target` or `TargetSpec` key).
pub fn extract_target_web_origins(raw_target: &str) -> BTreeSet<String> {
    if is_non_concrete_origin_target(raw_target) {
        return BTreeSet::new();
    }
    let mut out = BTreeSet::new();
    for tok in split_target_tokens(raw_target) {
        if let Some(orig) = normalize_web_origin_url(tok) {
            out.insert(orig);
        }
    }
    out
}

/// Validate canonical `root_cause_key` syntax:
/// `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>` (`<= 256B`).
pub fn validate_root_cause_key(
    key: &str,
    granularity: Option<FindingGranularity>,
    expected_origin: Option<&str>,
) -> Result<()> {
    ensure(
        !key.is_empty() && key.len() <= MAX_ROOT_CAUSE_KEY_BYTES,
        "root_cause_key must be 1..=256 bytes",
    )?;
    if let Some(rest) = key.strip_prefix("repo://") {
        let Some((repo_part, slug)) = rest.split_once('#') else {
            return Err(crate::Error::Denied(
                "repo:// root_cause_key must contain `#<slug>`".into(),
            ));
        };
        ensure(
            !slug.is_empty()
                && slug.len() <= 96
                && !slug.contains('#')
                && !slug.starts_with('-')
                && !slug.ends_with('-')
                && slug.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                }),
            "root_cause_key slug must be 1..=96 lowercase ASCII [a-z0-9_-] chars",
        )?;
        ensure(
            !repo_part.is_empty()
                && !repo_part.contains('?')
                && !repo_part.contains('#')
                && !repo_part.contains('*')
                && !repo_part.contains('\\')
                && !repo_part.contains("..")
                && !repo_part.contains("//")
                && !repo_part.chars().any(char::is_whitespace),
            "repo:// root_cause_key path contains forbidden characters",
        )?;
        let (repo_id, opt_rel) = match repo_part.split_once('/') {
            Some((id, rel)) => (id, Some(rel)),
            None => (repo_part, None),
        };
        ensure(
            valid_id(repo_id) && !repo_id.starts_with('.'),
            "repo:// root_cause_key repo_id is invalid",
        )?;
        if let Some(rel) = opt_rel {
            ensure(
                !rel.is_empty() && !rel.ends_with('/'),
                "repo:// root_cause_key relative path must be non-empty and without trailing slash",
            )?;
        }
        return Ok(());
    }
    let (expected_granularity, rest) = if let Some(r) = key.strip_prefix("origin://") {
        (FindingGranularity::OriginConfig, r)
    } else if let Some(r) = key.strip_prefix("ns://") {
        (FindingGranularity::NamespacePolicy, r)
    } else if let Some(r) = key.strip_prefix("asset://") {
        (FindingGranularity::SharedAsset, r)
    } else {
        return Err(crate::Error::Denied(
            "root_cause_key must start with origin://, ns://, asset://, or repo://".into(),
        ));
    };

    if let Some(g) = granularity
        && g != FindingGranularity::EndpointLogic
    {
        ensure(
            g == expected_granularity,
            "root_cause_key prefix does not match finding granularity",
        )?;
    }

    let Some((url_part, slug)) = rest.split_once('#') else {
        return Err(crate::Error::Denied(
            "root_cause_key must contain `#<slug>`".into(),
        ));
    };
    ensure(
        !slug.is_empty()
            && slug.len() <= 96
            && !slug.contains('#')
            && !slug.starts_with('-')
            && !slug.ends_with('-')
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')),
        "root_cause_key slug must be 1..=96 lowercase ASCII [a-z0-9_-] chars",
    )?;
    ensure(
        !url_part.contains('?')
            && !url_part.contains('#')
            && !url_part.contains('*')
            && !url_part.chars().any(char::is_whitespace),
        "root_cause_key origin/path contains forbidden characters",
    )?;
    let parsed = Url::parse(url_part).map_err(|_| {
        crate::Error::Denied("root_cause_key must embed a valid http(s) origin".into())
    })?;
    ensure(
        matches!(parsed.scheme(), "http" | "https")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "root_cause_key origin must be a clean http(s) URL",
    )?;
    let Some(norm_origin) = normalize_web_origin_url(url_part) else {
        return Err(crate::Error::Denied(
            "root_cause_key origin failed normalization".into(),
        ));
    };
    if let Some(exp) = expected_origin {
        ensure(
            norm_origin == exp,
            format!("root_cause_key origin '{norm_origin}' does not match target origin '{exp}'"),
        )?;
    }
    match expected_granularity {
        FindingGranularity::OriginConfig => {
            ensure(
                url_part == norm_origin,
                "origin:// root_cause_key must contain only the normalized origin without path or default port",
            )?;
        }
        FindingGranularity::NamespacePolicy | FindingGranularity::SharedAsset => {
            let decoded_path = parsed
                .path()
                .replace("%7B", "{")
                .replace("%7b", "{")
                .replace("%7D", "}")
                .replace("%7d", "}");
            ensure(
                decoded_path.starts_with('/')
                    && decoded_path.len() > 1
                    && !decoded_path.ends_with('/')
                    && !decoded_path.contains("..")
                    && !decoded_path.contains("//"),
                "ns:// and asset:// root_cause_key must include a normalized non-empty path prefix",
            )?;
            let expected_url_part = format!("{norm_origin}{decoded_path}");
            ensure(
                url_part == expected_url_part,
                "ns:// or asset:// root_cause_key URL part is not in canonical form",
            )?;
        }
        FindingGranularity::EndpointLogic => {}
    }
    Ok(())
}

/// Compatibility matrix preventing accidental consolidation across heterogeneous vulnerability
/// classes even if two workers choose the same `root_cause_key` (`#84`).
pub fn finding_classes_compatible_for_consolidation(a: FindingClass, b: FindingClass) -> bool {
    if a == b {
        return true;
    }
    let is_config_or_exposure = |c: FindingClass| {
        matches!(
            c,
            FindingClass::WebApi
                | FindingClass::CloudInfraMisconfig
                | FindingClass::SensitiveDataExposure
                | FindingClass::CryptoProtocol
                | FindingClass::Custom
        )
    };
    if is_config_or_exposure(a) && is_config_or_exposure(b) {
        return true;
    }
    let is_auth_boundary = |c: FindingClass| {
        matches!(
            c,
            FindingClass::BrokenAccessControl
                | FindingClass::AuthenticationBypass
                | FindingClass::PrivilegeEscalation
        )
    };
    is_auth_boundary(a) && is_auth_boundary(b)
}

/// True when `orig_a` and `orig_b` represent either the exact same Web Origin, `http` vs `https`
/// on the exact same hostname and default ports, or two in-scope host aliases sharing the same
/// registrable apex domain and explicit port (`#98`, preserving `#84` distinct-port isolation).
pub fn hosts_belong_to_same_app_family(
    state: Option<&crate::state::CaseState>,
    orig_a: &str,
    orig_b: &str,
) -> bool {
    let (Some(na), Some(nb)) = (
        normalize_web_origin_url(orig_a),
        normalize_web_origin_url(orig_b),
    ) else {
        return false;
    };
    if na == nb {
        return true;
    }
    let (Ok(pa), Ok(pb)) = (Url::parse(&na), Url::parse(&nb)) else {
        return false;
    };
    // Distinct explicit non-default ports (e.g. `:3333` vs `:18080`) NEVER belong to the same app family (#84).
    if pa.port() != pb.port() {
        return false;
    }
    let (Some(ha_raw), Some(hb_raw)) = (pa.host_str(), pb.host_str()) else {
        return false;
    };
    let ha = ha_raw
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let hb = hb_raw
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if ha == hb {
        return true;
    }
    if ha.parse::<IpAddr>().is_ok()
        || hb.parse::<IpAddr>().is_ok()
        || !ha.contains('.')
        || !hb.contains('.')
    {
        return false;
    }
    let apex_a = crate::program::extract_apex_domain(&ha);
    let apex_b = crate::program::extract_apex_domain(&hb);
    if apex_a.is_empty() || apex_a != apex_b {
        return false;
    }
    if let Some(st) = state
        && !st.targets.is_empty()
    {
        if st.is_host_excluded(&ha) || st.is_host_excluded(&hb) {
            return false;
        }
        let port_a = pa.port_or_known_default();
        let port_b = pb.port_or_known_default();
        if !st.is_network_in_scope(&ha, port_a) || !st.is_network_in_scope(&hb, port_b) {
            return false;
        }
    }
    true
}

fn parse_root_cause_key_parts(key: &str) -> Option<(&str, String, String, &str)> {
    if let Some(rest) = key.strip_prefix("repo://") {
        let (repo_part, slug) = rest.split_once('#')?;
        if slug.is_empty() {
            return None;
        }
        let (repo_id, rel_path) = match repo_part.split_once('/') {
            Some((id, rel)) => {
                let (norm, _) = normalize_repo_rel_path_and_lines(rel)?;
                (id, norm)
            }
            None => (repo_part, String::new()),
        };
        if !valid_id(repo_id) {
            return None;
        }
        return Some(("repo://", repo_id.to_string(), rel_path, slug));
    }
    let (scheme, rest) = if let Some(r) = key.strip_prefix("origin://") {
        ("origin://", r)
    } else if let Some(r) = key.strip_prefix("ns://") {
        ("ns://", r)
    } else if let Some(r) = key.strip_prefix("asset://") {
        ("asset://", r)
    } else {
        return None;
    };
    let (url_part, slug) = rest.split_once('#')?;
    if slug.is_empty() {
        return None;
    }
    let parsed = Url::parse(url_part).ok()?;
    let norm_origin = normalize_web_origin_url(url_part)?;
    let path_tpl = if scheme == "origin://" {
        String::new()
    } else {
        let decoded = parsed
            .path()
            .replace("%7B", "{")
            .replace("%7b", "{")
            .replace("%7D", "}")
            .replace("%7d", "}");
        endpoint_path_template(decoded.trim_end_matches('/'))
    };
    Some((scheme, norm_origin, path_tpl, slug))
}

/// State-aware root-cause equivalence across same origin, same-app-family host aliases (`#84`, `#98`),
/// or white-box `repo://` repositories (including identical non-generic copied relative paths).
pub fn matches_same_root_cause_in_state(
    state: Option<&crate::state::CaseState>,
    primary: &Finding,
    candidate: &Finding,
) -> bool {
    if primary.status == FindingStatus::Rejected || primary.appends_to.is_some() {
        return false;
    }
    if primary.granularity == FindingGranularity::EndpointLogic
        || candidate.granularity == FindingGranularity::EndpointLogic
        || primary.granularity != candidate.granularity
    {
        return false;
    }
    let (Some(k_prim), Some(k_cand)) = (&primary.root_cause_key, &candidate.root_cause_key) else {
        return false;
    };
    let (Some((sch_p, rck_orig_p, path_p, slug_p)), Some((sch_c, rck_orig_c, path_c, slug_c))) = (
        parse_root_cause_key_parts(k_prim),
        parse_root_cause_key_parts(k_cand),
    ) else {
        return false;
    };
    if sch_p != sch_c || path_p != path_c || slug_p != slug_c {
        return false;
    }
    if sch_p == "repo://" {
        let same_repo = rck_orig_p == rck_orig_c;
        let same_copied_file = !path_p.is_empty() && !is_generic_framework_code_path(&path_p);
        if !same_repo && !same_copied_file {
            return false;
        }
        if let Some(rp) = extract_single_finding_repo_id(primary)
            && rp != rck_orig_p
        {
            return false;
        }
        if let Some(rc) = extract_single_finding_repo_id(candidate)
            && rc != rck_orig_c
        {
            return false;
        }
        return finding_classes_compatible_for_consolidation(primary.class, candidate.class);
    }
    let (Some(orig_prim), Some(orig_cand)) = (
        extract_single_finding_origin(primary),
        extract_single_finding_origin(candidate),
    ) else {
        return false;
    };
    if !hosts_belong_to_same_app_family(state, &orig_prim, &orig_cand)
        || !hosts_belong_to_same_app_family(state, &rck_orig_p, &rck_orig_c)
    {
        return false;
    }
    finding_classes_compatible_for_consolidation(primary.class, candidate.class)
}

/// True iff `primary` and `candidate` share an identical, valid non-`EndpointLogic` root cause
/// on the same Web Origin or same-app-family host alias with compatible `FindingClass`es (`#84`, `#98`).
pub fn matches_same_root_cause(primary: &Finding, candidate: &Finding) -> bool {
    matches_same_root_cause_in_state(None, primary, candidate)
}

/// State-aware check for whether `candidate` may be automatically appended into `primary.instances` (`#84`, `#98`).
pub fn can_auto_append_to_primary_in_state(
    state: Option<&crate::state::CaseState>,
    primary: &Finding,
    candidate: &Finding,
) -> bool {
    matches!(
        primary.status,
        FindingStatus::Candidate | FindingStatus::Verified
    ) && primary.instances.len() < MAX_FINDING_INSTANCES
        && matches_same_root_cause_in_state(state, primary, candidate)
}

/// True iff `candidate` may be automatically appended into `primary.instances` without violating
/// `Signed` immutability, `EndpointLogic` isolation, or the 64-instance cap (`#84`).
pub fn can_auto_append_to_primary(primary: &Finding, candidate: &Finding) -> bool {
    can_auto_append_to_primary_in_state(None, primary, candidate)
}

/// Resolved object-identifier slot inside an `HttpReplay` URL (`#87` Truth Gate #2 Gate B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedObjectIdSlot {
    PathSegment(usize),
    QueryParam(String),
}

fn is_uuid_shape(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_crockford_base32_ulid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 26
        && matches!(b[0], b'0'..=b'7')
        && b.iter().all(|c| {
            let u = c.to_ascii_uppercase();
            u.is_ascii_digit()
                || (u.is_ascii_uppercase() && !matches!(u, b'I' | b'L' | b'O' | b'U'))
        })
}

fn split_id_prefix(s: &str) -> Option<(&str, char, &str)> {
    if is_uuid_shape(s) {
        return None;
    }
    for sep in ['_', '-'] {
        if let Some(pos) = s.find(sep) {
            let prefix = &s[..pos];
            let rest = &s[pos + 1..];
            if (1..=16).contains(&prefix.len())
                && prefix.bytes().all(|b| b.is_ascii_alphabetic())
                && rest.len() >= 3
            {
                return Some((prefix, sep, rest));
            }
        }
    }
    None
}

/// Resolve `object_id_location` (e.g. `"path:2"`, `"path:-1"`, `"query:orgId"`, `"orgId"`,
/// or template `"/v1/orgs/{id}"`) against `raw_url` and extract the concrete original ID (`#87`).
pub fn resolve_url_object_id_slot(
    raw_url: &str,
    location: &str,
) -> std::result::Result<(ResolvedObjectIdSlot, String), String> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| format!("invalid http_replay url '{raw_url}': {e}"))?;
    let segments: Vec<String> = parsed
        .path_segments()
        .map(|it| {
            it.filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let query_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let loc = location.trim();
    if loc.is_empty() {
        return Err("object_id_location cannot be empty".into());
    }

    let resolve_seg_index =
        |raw_idx: &str| -> std::result::Result<(ResolvedObjectIdSlot, String), String> {
            let idx_signed: isize = raw_idx.trim().parse().map_err(|_| {
            format!(
                "invalid path segment index '{raw_idx}' in object_id_location '{loc}' (url segments={segments:?})"
            )
        })?;
            let resolved = if idx_signed < 0 {
                let back = (-idx_signed) as usize;
                if back == 0 || back > segments.len() {
                    return Err(format!(
                        "negative path index {idx_signed} out of bounds for {} path segment(s) {segments:?}",
                        segments.len()
                    ));
                }
                segments.len() - back
            } else {
                let u = idx_signed as usize;
                if u >= segments.len() {
                    return Err(format!(
                        "path segment index {u} out of bounds for {} path segment(s) {segments:?} (0-based)",
                        segments.len()
                    ));
                }
                u
            };
            let val = segments[resolved].clone();
            if val.is_empty() {
                return Err(format!("path segment {resolved} is empty in '{raw_url}'"));
            }
            Ok((ResolvedObjectIdSlot::PathSegment(resolved), val))
        };

    let resolve_query_key =
        |key: &str| -> std::result::Result<(ResolvedObjectIdSlot, String), String> {
            let k = key.trim().trim_start_matches('?');
            if let Some((_, v)) = query_pairs.iter().find(|(qk, _)| qk == k) {
                if v.is_empty() {
                    return Err(format!("query parameter '{k}' is empty in '{raw_url}'"));
                }
                return Ok((ResolvedObjectIdSlot::QueryParam(k.to_string()), v.clone()));
            }
            let available: Vec<&str> = query_pairs.iter().map(|(qk, _)| qk.as_str()).collect();
            Err(format!(
                "query parameter '{k}' not found in '{raw_url}' (available query keys={available:?})"
            ))
        };

    let lower = loc.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("path:")
        .or_else(|| lower.strip_prefix("segment:"))
        .or_else(|| lower.strip_prefix("path_segment:"))
    {
        let raw_rest = &loc[loc.len() - rest.len()..];
        if raw_rest.starts_with('/') {
            let tpl_segs: Vec<&str> = raw_rest.split('/').filter(|s| !s.is_empty()).collect();
            if tpl_segs.len() == segments.len()
                && let Some(pos) = tpl_segs
                    .iter()
                    .position(|s| (s.starts_with('{') && s.ends_with('}')) || s.starts_with(':'))
            {
                return Ok((
                    ResolvedObjectIdSlot::PathSegment(pos),
                    segments[pos].clone(),
                ));
            }
        }
        return resolve_seg_index(raw_rest);
    }
    if let Some(inner) = lower
        .strip_prefix("path[")
        .and_then(|s| s.strip_suffix(']'))
    {
        return resolve_seg_index(inner);
    }
    if let Some(rest) = lower
        .strip_prefix("query:")
        .or_else(|| lower.strip_prefix("query."))
        .or_else(|| lower.strip_prefix("param:"))
    {
        let raw_key = &loc[loc.len() - rest.len()..];
        return resolve_query_key(raw_key);
    }
    if let Some(raw_key) = loc.strip_prefix('?') {
        return resolve_query_key(raw_key);
    }
    if loc.starts_with('/') {
        let tpl_segs: Vec<&str> = loc.split('/').filter(|s| !s.is_empty()).collect();
        if tpl_segs.len() == segments.len()
            && let Some(pos) = tpl_segs
                .iter()
                .position(|s| (s.starts_with('{') && s.ends_with('}')) || s.starts_with(':'))
        {
            return Ok((
                ResolvedObjectIdSlot::PathSegment(pos),
                segments[pos].clone(),
            ));
        }
    }
    if query_pairs.iter().any(|(qk, _)| qk == loc) {
        return resolve_query_key(loc);
    }
    if loc.parse::<isize>().is_ok() {
        return resolve_seg_index(loc);
    }

    let available_q: Vec<&str> = query_pairs.iter().map(|(qk, _)| qk.as_str()).collect();
    Err(format!(
        "unrecognized object_id_location '{loc}' for '{raw_url}'; use 'path:<0-based-index>' (segments={segments:?}) or 'query:<param>' (query_keys={available_q:?})"
    ))
}

/// True iff `candidate` is distinct from `original` and preserves its structural ID shape
/// so backend parameter type validators do not reject the sentinel before business logic (`#87`).
pub fn sentinel_matches_id_shape(original: &str, candidate: &str) -> bool {
    let orig = original.trim();
    let cand = candidate.trim();
    if orig.is_empty()
        || cand.is_empty()
        || orig == cand
        || cand.chars().any(char::is_whitespace)
        || cand.contains('/')
        || cand.contains('?')
        || cand.contains('#')
        || cand.contains('&')
    {
        return false;
    }
    if is_uuid_shape(orig) {
        return is_uuid_shape(cand) && !orig.eq_ignore_ascii_case(cand);
    }
    if orig.bytes().all(|b| b.is_ascii_digit()) {
        if !cand.bytes().all(|b| b.is_ascii_digit()) || cand.len() > 19 {
            return false;
        }
        if cand.len() > 1 && cand.starts_with('0') {
            return false;
        }
        if orig.parse::<i32>().is_ok() {
            return cand.parse::<i32>().is_ok_and(|v| v > 0);
        }
        return cand.len() == orig.len();
    }
    if is_crockford_base32_ulid(orig) {
        return is_crockford_base32_ulid(cand) && !orig.eq_ignore_ascii_case(cand);
    }
    if orig.len() >= 16 && orig.bytes().all(|b| b.is_ascii_hexdigit()) {
        return cand.len() == orig.len()
            && cand.bytes().all(|b| b.is_ascii_hexdigit())
            && !orig.eq_ignore_ascii_case(cand);
    }
    if let Some((prefix, sep, rest_orig)) = split_id_prefix(orig) {
        let head = format!("{prefix}{sep}");
        let Some(rest_cand) = cand.strip_prefix(&head) else {
            return false;
        };
        return sentinel_matches_id_shape(rest_orig, rest_cand);
    }
    cand.len() == orig.len()
        && cand
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Deterministically synthesize a shape-preserving non-existent sentinel ID from `original`
/// mixed with 16 random `entropy` bytes (`Uuid::new_v4().as_bytes()`) (`#87`).
pub fn synthesize_sentinel_for_id(original: &str, entropy: &[u8; 16]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    let orig = original.trim();
    if is_uuid_shape(orig) {
        let fmt_uuid = |x: &[u8; 16]| -> String {
            format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                x[0],
                x[1],
                x[2],
                x[3],
                x[4],
                x[5],
                x[6],
                x[7],
                x[8],
                x[9],
                x[10],
                x[11],
                x[12],
                x[13],
                x[14],
                x[15]
            )
        };
        let mut b = *entropy;
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let mut s = fmt_uuid(&b);
        if s.eq_ignore_ascii_case(orig) {
            b[15] ^= 0x01;
            s = fmt_uuid(&b);
        }
        return s;
    }
    if orig.bytes().all(|b| b.is_ascii_digit()) && !orig.is_empty() {
        let mut seed = u64::from_le_bytes([
            entropy[0], entropy[1], entropy[2], entropy[3], entropy[4], entropy[5], entropy[6],
            entropy[7],
        ]);
        if orig.parse::<i32>().is_ok() {
            // Stay safely inside positive SQL INT4 (`100_000_000..=999_999_999 <= i32::MAX`).
            let mut val = 100_000_000u64 + (seed % 900_000_000);
            if val.to_string() == orig {
                val = if val < 999_999_999 { val + 1 } else { val - 1 };
            }
            return val.to_string();
        }
        let mut out = String::with_capacity(orig.len());
        for (i, ch) in orig.bytes().enumerate() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add((entropy[i % 16] as u64) | 1);
            let mut d = if i == 0 {
                b'1' + ((seed % 8) as u8)
            } else {
                b'0' + ((seed % 10) as u8)
            };
            if i == orig.len() - 1
                && out.as_bytes() == &orig.as_bytes()[..orig.len() - 1]
                && d == ch
            {
                d = if d == b'9' { b'8' } else { d + 1 };
            }
            out.push(d as char);
        }
        return out;
    }
    if is_crockford_base32_ulid(orig) {
        let prefer_lower = orig.bytes().any(|b| b.is_ascii_lowercase());
        let mut out = String::with_capacity(26);
        out.push_str(&orig[..2]);
        for i in 0..24 {
            let idx = (entropy[i % 16].wrapping_add((i as u8).wrapping_mul(13)) & 31) as usize;
            let mut ch = CROCKFORD[idx] as char;
            if prefer_lower {
                ch = ch.to_ascii_lowercase();
            }
            out.push(ch);
        }
        if out.eq_ignore_ascii_case(orig) {
            out.pop();
            out.push(if orig.ends_with('Z') || orig.ends_with('z') {
                if prefer_lower { 'x' } else { 'X' }
            } else if prefer_lower {
                'z'
            } else {
                'Z'
            });
        }
        return out;
    }
    if orig.len() >= 16 && orig.bytes().all(|b| b.is_ascii_hexdigit()) {
        let alphabet = if orig.bytes().any(|b| b.is_ascii_uppercase())
            && !orig.bytes().any(|b| b.is_ascii_lowercase())
        {
            HEX_UPPER
        } else {
            HEX_LOWER
        };
        let mut out = String::with_capacity(orig.len());
        for i in 0..orig.len() {
            let byte = entropy[i % 16].wrapping_add((i as u8).wrapping_mul(17));
            let nib = if i % 2 == 0 { byte & 0x0f } else { byte >> 4 } as usize;
            out.push(alphabet[nib] as char);
        }
        if out.eq_ignore_ascii_case(orig) {
            let flip = if out.ends_with('0') { '1' } else { '0' };
            out.pop();
            out.push(flip);
        }
        return out;
    }
    if let Some((prefix, sep, rest)) = split_id_prefix(orig) {
        return format!("{prefix}{sep}{}", synthesize_sentinel_for_id(rest, entropy));
    }
    let mut out = String::with_capacity(orig.len());
    for (i, b) in orig.bytes().enumerate() {
        let r = entropy[i % 16].wrapping_add((i as u8).wrapping_mul(29));
        let next = if b.is_ascii_digit() {
            b'0' + (r % 10)
        } else if b.is_ascii_uppercase() {
            b'A' + (r % 26)
        } else if b.is_ascii_lowercase() {
            b'a' + (r % 26)
        } else {
            b
        };
        out.push(next as char);
    }
    if out == orig && !out.is_empty() {
        let last = orig.as_bytes()[orig.len() - 1];
        out.pop();
        let replacement = if last.is_ascii_digit() {
            if last == b'9' {
                '8'
            } else {
                (last + 1) as char
            }
        } else if last.is_ascii_uppercase() {
            if last == b'Z' {
                'Y'
            } else {
                (last + 1) as char
            }
        } else if last == b'z' {
            'y'
        } else {
            'z'
        };
        out.push(replacement);
    }
    out
}

/// Minimal RFC 3986 percent-encoding for a replaced query parameter value so unreserved
/// characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) remain literal (`#89`).
fn encode_query_param_value_minimal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// True if `raw` is a generic structural JSON key or literal (`"email"`, `email`, `"id"`, `{}` ...)
/// rather than a victim-specific record value (`#87`, `#89`).
pub fn is_weak_structural_bac_needle(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    if t.len() < 3 || matches!(t, "{}" | "[]" | "true" | "false" | "null") {
        return true;
    }
    let no_colon = t.trim_end_matches(':').trim();
    let candidate = no_colon
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(no_colon)
        .trim();
    if !candidate.is_empty()
        && candidate.len() <= 24
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && matches!(
            candidate.to_ascii_lowercase().as_str(),
            "id" | "email"
                | "name"
                | "data"
                | "user"
                | "users"
                | "org"
                | "orgid"
                | "org_id"
                | "project"
                | "projects"
                | "status"
                | "ok"
                | "success"
                | "items"
                | "result"
                | "error"
                | "message"
        )
    {
        return true;
    }
    false
}

/// Rewrite the resolved object-ID slot inside `raw_url` with `new_id` (`#87`, `#89`).
pub fn rewrite_url_object_id(
    raw_url: &str,
    slot: &ResolvedObjectIdSlot,
    new_id: &str,
) -> Option<String> {
    let trimmed = raw_url.trim();
    let mut parsed = Url::parse(trimmed).ok()?;
    match slot {
        ResolvedObjectIdSlot::PathSegment(idx) => {
            let trailing_slash = parsed.path().len() > 1 && parsed.path().ends_with('/');
            let mut segs: Vec<String> = parsed
                .path_segments()?
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if *idx >= segs.len() {
                return None;
            }
            segs[*idx] = new_id.to_string();
            let mut new_path = format!("/{}", segs.join("/"));
            if trailing_slash {
                new_path.push('/');
            }
            parsed.set_path(&new_path);
            let out = parsed.to_string();
            (out != trimmed).then_some(out)
        }
        ResolvedObjectIdSlot::QueryParam(key) => {
            // Splice ONLY the target parameter's raw value byte range so all sibling query
            // parameters retain their exact original byte encoding (`%20`, `~`, `%2F`, `&e=`) (`#89`).
            let q_pos = trimmed.find('?')?;
            let after_q = &trimmed[q_pos + 1..];
            let (raw_query, raw_frag) = match after_q.find('#') {
                Some(f) => (&after_q[..f], &after_q[f..]),
                None => (after_q, ""),
            };
            let encoded_val = encode_query_param_value_minimal(new_id);
            let mut cursor = 0usize;
            while cursor <= raw_query.len() {
                let seg_end = raw_query[cursor..]
                    .find('&')
                    .map(|rel| cursor + rel)
                    .unwrap_or(raw_query.len());
                let seg = &raw_query[cursor..seg_end];
                let (raw_k, val_range) = match seg.find('=') {
                    Some(eq_rel) => (&seg[..eq_rel], Some((cursor + eq_rel + 1)..seg_end)),
                    None => (seg, None),
                };
                let decoded_k = url::form_urlencoded::parse(raw_k.as_bytes())
                    .next()
                    .map(|(k, _)| k.into_owned())
                    .unwrap_or_default();
                if decoded_k == *key {
                    let mut out = String::with_capacity(trimmed.len() + encoded_val.len() + 2);
                    out.push_str(&trimmed[..=q_pos]);
                    match val_range {
                        Some(vr) => {
                            out.push_str(&raw_query[..vr.start]);
                            out.push_str(&encoded_val);
                            out.push_str(&raw_query[vr.end..]);
                        }
                        None => {
                            out.push_str(&raw_query[..seg_end]);
                            out.push('=');
                            out.push_str(&encoded_val);
                            out.push_str(&raw_query[seg_end..]);
                        }
                    }
                    out.push_str(raw_frag);
                    return (out != trimmed && Url::parse(&out).is_ok()).then_some(out);
                }
                if seg_end == raw_query.len() {
                    break;
                }
                cursor = seg_end + 1;
            }
            None
        }
    }
}

/// Fallback when `object_id_location` is omitted: replace the last UUID or pure-numeric
/// path segment in `raw_url` with a fresh random shape-matched sentinel (`#87`).
pub fn substitute_fallback_random_sentinel_url(
    raw_url: &str,
    entropy: &[u8; 16],
) -> Option<(String, String)> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    let segs: Vec<String> = parsed
        .path_segments()?
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    for (idx, seg) in segs.iter().enumerate().rev() {
        let is_uuid = is_uuid_shape(seg);
        let is_numeric = !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
        if is_uuid || is_numeric {
            let sentinel = synthesize_sentinel_for_id(seg, entropy);
            let url =
                rewrite_url_object_id(raw_url, &ResolvedObjectIdSlot::PathSegment(idx), &sentinel)?;
            return Some((url, sentinel));
        }
    }
    None
}

/// Two-tier deterministic error-oracle stratification (`v4.5.1` `C3` & `R4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorOracleTier {
    /// Active parser/syntax or payload-correlated conversion oracle indicating potential injection (`Band 3`, `Phase2CoreImpact`, strong model).
    ActiveSyntaxOracle,
    /// Passive schema/UUID/constraint/config/stack disclosure without injection payload correlation (`Band 4`, `Phase3PerimeterHygiene`, fast model, `(origin, family)` coalesced).
    PassiveVerboseLeak,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorOracleClassification {
    pub tier: ErrorOracleTier,
    pub family_key: &'static str,
    pub risk_area: &'static str,
}

fn has_injection_payload_cue(raw: &str) -> bool {
    let lc = raw.to_ascii_lowercase();
    [
        "'",
        "%27",
        "%22",
        "--",
        "/*",
        "*/",
        "union%20",
        "union+",
        "union select",
        "select%20",
        "cast(",
        "convert(",
        "extractvalue",
        "updatexml",
        "pg_sleep",
        "waitfor",
        "{{",
        "${",
        "#{",
        "<!entity",
        "$where",
        "$gt",
        "$ne",
    ]
    .iter()
    .any(|cue| lc.contains(cue))
}

/// Classify a backend error oracle signature / summary with optional request URL/payload context (`v4.5.1` `C3` & `R4`).
///
/// Safety bias (`R4`): whenever injection payload cues are present, integer/numeric cast conversion
/// errors occur (`CAST((SELECT ...) AS int)`), or the signature is ambiguous, biases strictly to
/// `ErrorOracleTier::ActiveSyntaxOracle` so genuine injection oracles are never downgraded to Band 4.
pub fn classify_error_oracle(
    signature_or_summary: &str,
    request_context: Option<&str>,
) -> ErrorOracleClassification {
    let sig_lc = signature_or_summary.trim().to_ascii_lowercase();
    let payload_cued = request_context.is_some_and(has_injection_payload_cue);

    // 1. Explicit template / expression / XML / deserialization syntax & parser errors -> ActiveSyntaxOracle.
    if [
        "templatesyntaxerror",
        "jinja2",
        "twig_error",
        "freemarker",
        "velocity",
        "spelparseexception",
        "ognl",
        "elparser",
    ]
    .iter()
    .any(|k| sig_lc.contains(k))
    {
        return ErrorOracleClassification {
            tier: ErrorOracleTier::ActiveSyntaxOracle,
            family_key: "template_expr_syntax_oracle",
            risk_area: "ssti",
        };
    }
    if ["saxparseexception", "xmlexception", "lxml", "xpath"]
        .iter()
        .any(|k| sig_lc.contains(k))
    {
        return ErrorOracleClassification {
            tier: ErrorOracleTier::ActiveSyntaxOracle,
            family_key: "xml_xpath_parser_oracle",
            risk_area: "xxe",
        };
    }

    // 2. Explicit SQL syntax / parser / cast-conversion injection oracles -> ActiveSyntaxOracle.
    if [
        "syntax error",
        "unterminated",
        "quoted string",
        "unclosed quotation mark",
        "you have an error in your sql",
        "sqlstate[42601]",
        "sqlstate[42000]",
        "ora-01756",
        "ora-00933",
        "ora-00904",
        "sqlite_error",
        "incorrect syntax near",
    ]
    .iter()
    .any(|k| sig_lc.contains(k))
    {
        let family_key = if sig_lc.contains("postgres")
            || sig_lc.contains("pg::")
            || sig_lc.contains("syntax error at or near")
            || sig_lc.contains("unterminated quoted string")
        {
            "pg_syntax_oracle"
        } else if sig_lc.contains("mysql") || sig_lc.contains("mariadb") {
            "mysql_syntax_oracle"
        } else if sig_lc.contains("ora-") {
            "oracle_syntax_oracle"
        } else if sig_lc.contains("sqlite") {
            "sqlite_syntax_oracle"
        } else {
            "sql_syntax_oracle"
        };
        return ErrorOracleClassification {
            tier: ErrorOracleTier::ActiveSyntaxOracle,
            family_key,
            risk_area: "sqli",
        };
    }

    // R4: Integer / numeric cast conversion errors (`CAST((SELECT ...) AS int)`) or ANY type-cast
    // error triggered by injection payload metacharacters MUST stay ActiveSyntaxOracle (Band 3).
    if [
        "invalid input syntax for type int",
        "invalid input syntax for type smallint",
        "invalid input syntax for type bigint",
        "invalid input syntax for type numeric",
        "conversion failed when converting",
        "ora-01722",
        "operator does not exist",
    ]
    .iter()
    .any(|k| sig_lc.contains(k))
        || (payload_cued && sig_lc.contains("invalid input syntax"))
    {
        return ErrorOracleClassification {
            tier: ErrorOracleTier::ActiveSyntaxOracle,
            family_key: "sql_cast_conversion_oracle",
            risk_area: "sqli",
        };
    }

    // 3. Clean passive verbose exception / schema validator / relational constraint / config leaks
    //    (ONLY when NOT correlated with injection payload cues).
    if !payload_cued {
        if [
            "violates foreign key constraint",
            "violates not-null constraint",
            "violates unique constraint",
            "violates check constraint",
            "duplicate key value",
            "null value in column",
            "foreign key constraint fails",
        ]
        .iter()
        .any(|k| sig_lc.contains(k))
        {
            return ErrorOracleClassification {
                tier: ErrorOracleTier::PassiveVerboseLeak,
                family_key: "db_constraint_leak",
                risk_area: "info_leak",
            };
        }
        if [
            "invalid input syntax for type uuid",
            "invalid input syntax for type json",
            "invalid input syntax for type timestamp",
            "invalid input syntax for type date",
            "invalid input syntax for type boolean",
            "malformed array literal",
        ]
        .iter()
        .any(|k| sig_lc.contains(k))
        {
            return ErrorOracleClassification {
                tier: ErrorOracleTier::PassiveVerboseLeak,
                family_key: "db_type_validator_leak",
                risk_area: "info_leak",
            };
        }
        if [
            "stripe",
            "apikey",
            "api_key",
            "missing required env",
            "econnrefused",
            "enotfound",
        ]
        .iter()
        .any(|k| sig_lc.contains(k))
        {
            return ErrorOracleClassification {
                tier: ErrorOracleTier::PassiveVerboseLeak,
                family_key: "sdk_config_error_leak",
                risk_area: "info_leak",
            };
        }
        if [
            "at object.",
            "node_modules/",
            "traceback (most recent call last)",
            "passive stack hint",
            "benign load-balancer",
            "header variance",
        ]
        .iter()
        .any(|k| sig_lc.contains(k))
        {
            return ErrorOracleClassification {
                tier: ErrorOracleTier::PassiveVerboseLeak,
                family_key: "runtime_stack_leak",
                risk_area: "info_leak",
            };
        }
    }

    // 4. Ambiguous / unknown error oracle -> bias conservatively to ActiveSyntaxOracle (`R4`).
    let risk_area = if sig_lc.contains("stack") || sig_lc.contains("exception") {
        "business_logic"
    } else {
        "sqli"
    };
    ErrorOracleClassification {
        tier: ErrorOracleTier::ActiveSyntaxOracle,
        family_key: "generic_backend_oracle",
        risk_area,
    }
}
