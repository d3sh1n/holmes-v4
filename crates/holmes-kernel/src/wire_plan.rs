//! Declarative Turing-incomplete wire sub-workflows (`WirePlanSpec`), first-class partial/resumable
//! `WirePlanExecution` records, exploration-to-plan crystallization helpers (`crystallize_wire_plan`),
//! frozen verification compilation, and symmetry-by-construction `DifferentialExperiment` contracts
//! (`v4.5` Wave 1A & Wave 1B).

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::model::{
    EnvelopeVerdict, HttpRaceMode, HttpSequenceStep, MultipartPartSpec, VerificationSpec,
    sanitize_sequence_template_url, url_authority_contains_random_ipv4_macro,
    validate_bounded_json_pointer,
};
use crate::redact::{is_sensitive_header_name, is_sensitive_json_key_name};
use crate::{Error, Result, ensure, valid_hash, valid_id, valid_text};

/// Hard ceiling on steps per `WirePlanSpec` (`v4.5` §1.3 & §3.2 — prevents Turing-complete sprawl).
pub const MAX_WIRE_PLAN_STEPS: usize = 12;

fn default_true() -> bool {
    true
}

fn default_cohort_repeat() -> u32 {
    4
}

fn default_cohort_settle_ms() -> u64 {
    50
}

fn default_min_wins() -> u32 {
    2
}

/// HTTP request template inside a `WirePlanStep` or `TerminalCohortSpec`, supporting
/// `{{step_id.var}}`, `{{var}}`, and `{{graph:param_key@role}}` placeholders.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WireRequestTemplate {
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multipart_parts: Vec<MultipartPartSpec>,
    #[serde(default)]
    pub follow_redirects: bool,
}

impl WireRequestTemplate {
    pub fn normalized_method(&self) -> String {
        self.method.trim().to_ascii_uppercase()
    }

    pub fn is_naturally_idempotent(&self) -> bool {
        matches!(
            self.normalized_method().as_str(),
            "GET" | "HEAD" | "OPTIONS"
        )
    }

    pub fn validate(&self, ctx_label: &str) -> Result<()> {
        let m = self.normalized_method();
        ensure(
            matches!(
                m.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            ),
            format!("{ctx_label}: unsupported HTTP method '{}'", self.method),
        )?;
        ensure(
            !url_authority_contains_random_ipv4_macro(self.url.trim()),
            format!("{ctx_label}: URL forbids `{{{{random_ipv4}}}}` in host/authority position"),
        )?;
        let sanitized = sanitize_sequence_template_url(self.url.trim());
        let parsed = Url::parse(&sanitized)
            .map_err(|_| Error::Denied(format!("{ctx_label}: invalid URL '{}'", self.url)))?;
        ensure(
            matches!(parsed.scheme(), "http" | "https"),
            format!("{ctx_label}: URL must use http or https scheme"),
        )?;
        ensure(
            self.headers.len() <= 64,
            format!("{ctx_label}: headers cannot exceed 64 entries"),
        )?;
        if let Some(ref b) = self.body {
            ensure(
                b.len() <= 256 * 1024,
                format!("{ctx_label}: request body exceeds 256 KiB cap"),
            )?;
        }
        ensure(
            self.multipart_parts.len() <= 32,
            format!("{ctx_label}: multipart_parts cannot exceed 32 parts"),
        )?;
        if !self.multipart_parts.is_empty() {
            ensure(
                self.body.as_deref().unwrap_or("").is_empty(),
                format!("{ctx_label}: cannot set both `body` and `multipart_parts`"),
            )?;
            for (pidx, part) in self.multipart_parts.iter().enumerate() {
                part.validate(&format!("{ctx_label}: multipart_parts[{pidx}]"))?;
            }
        }
        Ok(())
    }
}

/// Structured cross-step variable extractor (`v4.5` §3.2).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireExtractor {
    JsonPointer {
        var: String,
        pointer: String,
    },
    Header {
        var: String,
        header_name: String,
    },
    Cookie {
        var: String,
        cookie_name: String,
    },
    /// Native HTML `<meta name="...">` or `<input type="hidden" name="...">` CSRF/nonce extractor.
    HtmlCsrf {
        var: String,
        selector_name: String,
    },
}

impl WireExtractor {
    pub fn var_name(&self) -> &str {
        match self {
            Self::JsonPointer { var, .. }
            | Self::Header { var, .. }
            | Self::Cookie { var, .. }
            | Self::HtmlCsrf { var, .. } => var,
        }
    }

    /// Whether this extractor captures an ephemeral session/CSRF/nonce secret that must be
    /// re-minted on verification replay rather than frozen as a static entity literal (`§4.2`, `§4.5`).
    pub fn is_ephemeral_nonce_or_secret(&self) -> bool {
        match self {
            Self::Cookie { .. } | Self::HtmlCsrf { .. } => true,
            Self::Header { header_name, var } => {
                let h = header_name.trim().to_ascii_lowercase();
                is_sensitive_header_name(&h)
                    || h.contains("csrf")
                    || h.contains("xsrf")
                    || h.contains("nonce")
                    || var.to_ascii_lowercase().contains("csrf")
                    || var.to_ascii_lowercase().contains("nonce")
                    || var.to_ascii_lowercase().contains("token")
            }
            Self::JsonPointer { pointer, var } => {
                let last_seg = pointer.rsplit('/').next().unwrap_or(pointer);
                is_sensitive_json_key_name(last_seg)
                    || is_sensitive_json_key_name(var)
                    || var.to_ascii_lowercase().contains("csrf")
                    || var.to_ascii_lowercase().contains("nonce")
            }
        }
    }

    /// Encode into `HttpSequenceStep.extract_json_pointers` compatible expression.
    pub fn to_sequence_extractor_expr(&self) -> String {
        match self {
            Self::JsonPointer { pointer, .. } => pointer.clone(),
            Self::Header { header_name, .. } => format!("header:{}", header_name.trim()),
            Self::Cookie { cookie_name, .. } => format!("cookie:{}", cookie_name.trim()),
            Self::HtmlCsrf { selector_name, .. } => format!("html_csrf:{}", selector_name.trim()),
        }
    }

    pub fn validate(&self, ctx_label: &str) -> Result<()> {
        let v = self.var_name();
        ensure(
            !v.is_empty()
                && v.len() <= 64
                && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            format!(
                "{ctx_label}: extractor variable '{v}' must be 1..=64 ASCII [A-Za-z0-9_] bytes"
            ),
        )?;
        match self {
            Self::JsonPointer { pointer, .. } => {
                validate_bounded_json_pointer(pointer)?;
            }
            Self::Header { header_name, .. } => {
                let t = header_name.trim();
                ensure(
                    !t.is_empty() && t.len() <= 128 && !t.chars().any(char::is_whitespace),
                    format!("{ctx_label}: invalid header_name '{header_name}'"),
                )?;
            }
            Self::Cookie { cookie_name, .. } => {
                let t = cookie_name.trim();
                ensure(
                    !t.is_empty() && t.len() <= 128 && !t.chars().any(char::is_whitespace),
                    format!("{ctx_label}: invalid cookie_name '{cookie_name}'"),
                )?;
            }
            Self::HtmlCsrf { selector_name, .. } => {
                let t = selector_name.trim();
                ensure(
                    !t.is_empty() && t.len() <= 128 && !t.chars().any(char::is_control),
                    format!("{ctx_label}: invalid html_csrf selector_name '{selector_name}'"),
                )?;
            }
        }
        Ok(())
    }
}

/// Bounded forward-only single-hop condition guard (`index(depends_on_step) < index(self)`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct StepGuard {
    pub depends_on_step: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status_in: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_pointer_eq: Option<(String, serde_json::Value)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_verdict: Option<EnvelopeVerdict>,
}

impl StepGuard {
    pub fn validate(&self, ctx_label: &str) -> Result<()> {
        ensure(
            valid_id(&self.depends_on_step),
            format!(
                "{ctx_label}: guard depends_on_step '{}' is invalid",
                self.depends_on_step
            ),
        )?;
        ensure(
            !self.status_in.is_empty()
                || self.json_pointer_eq.is_some()
                || self.envelope_verdict.is_some(),
            format!(
                "{ctx_label}: StepGuard must specify at least one condition (status_in, json_pointer_eq, or envelope_verdict)"
            ),
        )?;
        if let Some((ref ptr, _)) = self.json_pointer_eq {
            validate_bounded_json_pointer(ptr)?;
        }
        Ok(())
    }
}

/// Per-step response assertion (`v4.5` §3.2).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepAssertion {
    StatusIn {
        statuses: Vec<u16>,
    },
    BodyContains {
        needle: String,
    },
    BodyNotContains {
        needle: String,
    },
    HeaderContains {
        needle: String,
    },
    JsonPointerEquals {
        pointer: String,
        expected: serde_json::Value,
    },
    JsonPointerNeVar {
        pointer: String,
        var: String,
    },
    EnvelopeVerdict {
        expected: EnvelopeVerdict,
    },
}

impl StepAssertion {
    pub fn validate(&self, ctx_label: &str) -> Result<()> {
        match self {
            Self::StatusIn { statuses } => {
                ensure(
                    !statuses.is_empty() && statuses.len() <= 16,
                    format!("{ctx_label}: status_in requires 1..=16 status codes"),
                )?;
            }
            Self::BodyContains { needle }
            | Self::BodyNotContains { needle }
            | Self::HeaderContains { needle } => {
                ensure(
                    !needle.is_empty() && needle.len() <= 4096,
                    format!("{ctx_label}: assertion needle must be 1..=4096 bytes"),
                )?;
            }
            Self::JsonPointerEquals { pointer, .. } => {
                validate_bounded_json_pointer(pointer)?;
            }
            Self::JsonPointerNeVar { pointer, var } => {
                validate_bounded_json_pointer(pointer)?;
                ensure(
                    !var.is_empty()
                        && var.len() <= 64
                        && var
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
                    format!("{ctx_label}: invalid JsonPointerNeVar variable '{var}'"),
                )?;
            }
            Self::EnvelopeVerdict { .. } => {}
        }
        Ok(())
    }
}

/// Single step in a `WirePlanSpec` DAG (`v4.5` §3.2).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WirePlanStep {
    pub step_id: String,
    pub request: WireRequestTemplate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_browser_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<StepGuard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extractors: Vec<WireExtractor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertions: Vec<StepAssertion>,
    /// Whether this step can be safely re-executed if a later step in the plan fails (`§4.1`).
    /// Defaults to `true` for `GET`/`HEAD`/`OPTIONS` or when explicitly marked safe; mutating
    /// steps (`POST`/`PUT`/`PATCH`/`DELETE`) check `request.is_naturally_idempotent() && self.idempotent_replay_safe`
    /// unless overridden via `allow_mutating_rerun`.
    #[serde(default = "default_true")]
    pub idempotent_replay_safe: bool,
    #[serde(default)]
    pub allow_mutating_rerun: bool,
}

impl WirePlanStep {
    pub fn can_replay_on_resume(&self) -> bool {
        if self.request.is_naturally_idempotent() {
            self.idempotent_replay_safe
        } else {
            self.allow_mutating_rerun
        }
    }
}

/// Optional terminal client-coordinated concurrency cohort consuming freshly minted handles/nonces
/// from preceding steps (`v4.5` §3.2).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct TerminalCohortSpec {
    pub request: WireRequestTemplate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_profile: Option<String>,
    #[serde(default = "default_cohort_repeat")]
    pub repeat: u32,
    #[serde(default)]
    pub race_mode: HttpRaceMode,
    #[serde(default = "default_cohort_settle_ms")]
    pub settle_ms: u64,
    #[serde(default = "default_min_wins")]
    pub min_winning_responses: u32,
    /// Optional persistent-state readback verification step(s) executed after the race settles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readback_steps: Vec<WirePlanStep>,
}

/// Turing-incomplete declarative wire sub-workflow (`1..=12` steps, 100% `on_wire: true`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WirePlanSpec {
    pub plan_id: String,
    pub steps: Vec<WirePlanStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_concurrency_cohort: Option<TerminalCohortSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl WirePlanSpec {
    pub fn canonical_spec_hash(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        blake3::hash(&bytes).to_hex().to_string()
    }

    /// Static DAG validation: bounds `1..=12` steps, verifies unique `step_id`s, and enforces
    /// strict topological ordering (`index(dep) < index(self)`) across `StepGuard` and `{{step_id.var}}`.
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.plan_id), "WirePlanSpec.plan_id is invalid")?;
        ensure(
            (1..=MAX_WIRE_PLAN_STEPS).contains(&self.steps.len()),
            format!(
                "WirePlanSpec requires 1..={MAX_WIRE_PLAN_STEPS} steps, got {}",
                self.steps.len()
            ),
        )?;
        if let Some(ref slot) = self.session_slot {
            ensure(
                valid_id(slot),
                "WirePlanSpec.session_slot must be a valid identifier",
            )?;
        }
        if let Some(ref ikey) = self.idempotency_key {
            ensure(
                valid_text(ikey, 128),
                "WirePlanSpec.idempotency_key must be 1..=128 valid chars",
            )?;
        }

        let mut step_index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
        let mut produced_by_step: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut produced_unqualified: BTreeSet<&str> = BTreeSet::new();

        for (idx, step) in self.steps.iter().enumerate() {
            let label = format!(
                "WirePlanSpec '{}' step[{idx}] ('{}')",
                self.plan_id, step.step_id
            );
            ensure(
                valid_id(&step.step_id),
                format!("{label}: step_id must be a valid ASCII slug"),
            )?;
            ensure(
                !step_index_by_id.contains_key(step.step_id.as_str()),
                format!("{label}: duplicate step_id '{}'", step.step_id),
            )?;
            step.request.validate(&label)?;
            if let Some(ref slot) = step.via_browser_slot {
                ensure(
                    valid_id(slot),
                    format!("{label}: via_browser_slot '{slot}' is invalid"),
                )?;
            }
            if let Some(ref guard) = step.when {
                guard.validate(&label)?;
                let Some(&dep_idx) = step_index_by_id.get(guard.depends_on_step.as_str()) else {
                    return Err(Error::Denied(format!(
                        "{label}: StepGuard.depends_on_step '{}' must reference an earlier step (no cycles or forward jumps)",
                        guard.depends_on_step
                    )));
                };
                ensure(
                    dep_idx < idx,
                    format!("{label}: StepGuard.depends_on_step must precede current step"),
                )?;
            }

            // Validate placeholder references strictly against already-executed steps (`0..idx`).
            validate_template_placeholders_against_dag(
                &step.request,
                &step.assertions,
                &step_index_by_id,
                &produced_by_step,
                &produced_unqualified,
                &label,
            )?;

            ensure(
                step.extractors.len() <= 16,
                format!("{label}: extractors cannot exceed 16 per step"),
            )?;
            let mut step_vars = BTreeSet::new();
            for ext in &step.extractors {
                ext.validate(&label)?;
                step_vars.insert(ext.var_name());
                produced_unqualified.insert(ext.var_name());
            }
            ensure(
                step.assertions.len() <= 16,
                format!("{label}: assertions cannot exceed 16 per step"),
            )?;
            for assertion in &step.assertions {
                assertion.validate(&label)?;
            }

            step_index_by_id.insert(step.step_id.as_str(), idx);
            produced_by_step.insert(step.step_id.as_str(), step_vars);
        }

        if let Some(ref cohort) = self.terminal_concurrency_cohort {
            let clabel = format!(
                "WirePlanSpec '{}' terminal_concurrency_cohort",
                self.plan_id
            );
            cohort.request.validate(&clabel)?;
            ensure(
                (2..=20).contains(&cohort.repeat),
                format!("{clabel}: repeat must be between 2 and 20"),
            )?;
            ensure(
                (10..=250).contains(&cohort.settle_ms),
                format!("{clabel}: settle_ms must be between 10 and 250"),
            )?;
            ensure(
                cohort.readback_steps.len() <= 4,
                format!("{clabel}: readback_steps cannot exceed 4"),
            )?;
            validate_template_placeholders_against_dag(
                &cohort.request,
                &[],
                &step_index_by_id,
                &produced_by_step,
                &produced_unqualified,
                &clabel,
            )?;
            for (ridx, rstep) in cohort.readback_steps.iter().enumerate() {
                let rlabel = format!("{clabel} readback[{ridx}]");
                ensure(
                    valid_id(&rstep.step_id),
                    format!("{rlabel}: invalid step_id"),
                )?;
                rstep.request.validate(&rlabel)?;
                validate_template_placeholders_against_dag(
                    &rstep.request,
                    &rstep.assertions,
                    &step_index_by_id,
                    &produced_by_step,
                    &produced_unqualified,
                    &rlabel,
                )?;
            }
        }
        Ok(())
    }
}

fn collect_placeholders(raw: &str, out: &mut Vec<String>) {
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            break;
        };
        let key = after[..close].trim();
        if !key.is_empty() {
            out.push(key.to_string());
        }
        rest = &after[close + 2..];
    }
}

fn validate_template_placeholders_against_dag(
    req: &WireRequestTemplate,
    assertions: &[StepAssertion],
    step_index_by_id: &BTreeMap<&str, usize>,
    produced_by_step: &BTreeMap<&str, BTreeSet<&str>>,
    _produced_unqualified: &BTreeSet<&str>,
    ctx_label: &str,
) -> Result<()> {
    let mut refs = Vec::new();
    collect_placeholders(&req.url, &mut refs);
    for v in req.headers.values() {
        collect_placeholders(v, &mut refs);
    }
    if let Some(ref b) = req.body {
        collect_placeholders(b, &mut refs);
    }
    for p in &req.multipart_parts {
        if let Some(ref fname) = p.filename {
            collect_placeholders(fname, &mut refs);
        }
        collect_placeholders(&p.value, &mut refs);
        if let Some(ref b64) = p.value_base64 {
            collect_placeholders(b64, &mut refs);
        }
    }
    for a in assertions {
        match a {
            StepAssertion::BodyContains { needle }
            | StepAssertion::BodyNotContains { needle }
            | StepAssertion::HeaderContains { needle } => collect_placeholders(needle, &mut refs),
            StepAssertion::JsonPointerNeVar { var, .. } => refs.push(var.clone()),
            _ => {}
        }
    }
    for r in refs {
        if matches!(
            r.as_str(),
            "random_uuid"
                | "random_slug"
                | "race_idx"
                | "race_uuid"
                | "random_ipv4"
                | "random_ipv4_2"
                | "minimal_png_base64"
        ) || r.starts_with("graph:")
        {
            continue;
        }
        if let Some((step_ref, var_name)) = r.split_once('.') {
            // Allow legacy `step0.var` syntax as well as `s0_csrf.token` step_id syntax.
            if let Some(num_str) = step_ref.strip_prefix("step")
                && let Ok(n) = num_str.parse::<usize>()
            {
                ensure(
                    n < step_index_by_id.len(),
                    format!(
                        "{ctx_label}: placeholder '{{{{{r}}}}}' references future/self step index {n}"
                    ),
                )?;
                continue;
            }
            let Some(_) = step_index_by_id.get(step_ref) else {
                return Err(Error::Denied(format!(
                    "{ctx_label}: placeholder '{{{{{r}}}}}' references unknown or future step '{step_ref}'"
                )));
            };
            if let Some(vars) = produced_by_step.get(step_ref) {
                ensure(
                    vars.contains(var_name),
                    format!(
                        "{ctx_label}: step '{step_ref}' does not declare extractor for '{var_name}'"
                    ),
                )?;
            }
        }
    }
    Ok(())
}

/// Lifecycle state of a persisted `WirePlanExecution` (`v4.5` Review §4.1).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WirePlanExecutionStatus {
    #[default]
    Running,
    PartiallyExecuted,
    Succeeded,
    Failed,
    OutcomeUnknown,
}

impl WirePlanExecutionStatus {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// Per-step execution receipt inside `WirePlanExecution` (`v4.5` Review §4.1).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WirePlanStepReceipt {
    pub step_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
    pub method: String,
    pub resolved_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_verdict: Option<EnvelopeVerdict>,
    #[serde(default)]
    pub skipped_by_guard: bool,
    #[serde(default = "default_true")]
    pub assertions_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extracted_var_names: Vec<String>,
    #[serde(default)]
    pub idempotent_replay_safe: bool,
}

/// First-class persisted wire plan execution entity (`v4.5` Review §4.1 & §4.2).
///
/// Never persists raw secret/CSRF/Cookie values in `frozen_bindings`; `frozen_bindings` holds
/// only non-secret entity/path/graph variable values so `compile_frozen_verification_spec` can
/// freeze entity targets while preserving dynamic re-minting for `refreshable_nonce_vars`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WirePlanExecution {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    pub plan_id: String,
    pub spec_hash: String,
    pub spec: WirePlanSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_bindings_artifact_hash: Option<String>,
    /// Frozen non-secret bindings (`order_id`, `graph:order_id@user_a`, etc.) captured at execution time.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub frozen_bindings: BTreeMap<String, String>,
    /// Variable names (`csrf`, `s0_csrf.csrf`, etc.) representing ephemeral nonces/cookies that
    /// MUST be dynamically re-extracted during verification replay rather than frozen (`§4.2`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub refreshable_nonce_vars: BTreeSet<String>,
    #[serde(default)]
    pub status: WirePlanExecutionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub step_receipts: Vec<WirePlanStepReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cohort_artifact_hashes: Vec<String>,
    #[serde(default)]
    pub cohort_winning_responses: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readback_receipts: Vec<WirePlanStepReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
}

impl WirePlanExecution {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "WirePlanExecution.id is invalid")?;
        self.spec.validate()?;
        if let Some(ref h) = self.resolved_bindings_artifact_hash {
            ensure(
                valid_hash(h),
                "WirePlanExecution.resolved_bindings_artifact_hash is invalid",
            )?;
        }
        Ok(())
    }

    /// Collect all real `on_wire` BLAKE3 artifact hashes produced during this execution.
    pub fn all_artifact_hashes(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for r in &self.step_receipts {
            if let Some(ref h) = r.artifact_hash {
                out.insert(h.clone());
            }
        }
        for h in &self.cohort_artifact_hashes {
            out.insert(h.clone());
        }
        for r in &self.readback_receipts {
            if let Some(ref h) = r.artifact_hash {
                out.insert(h.clone());
            }
        }
        out
    }

    /// Compile this executed wire plan 1:1 into a Truth Gate #2 `VerificationSpec` (`§3.3` & Review `§4.2`):
    /// - Freezes all `{{graph:...}}` and non-nonce entity bindings to the exact concrete objects
    ///   exercised during this run so verification replay never drifts to another object/tenant;
    /// - Preserves dynamic extraction + `{{var}}` interpolation for `refreshable_nonce_vars`
    ///   (and intra-window `extractors`) so ephemeral CSRF/nonce/lock tokens re-mint cleanly.
    pub fn compile_frozen_verification_spec(&self) -> Result<VerificationSpec> {
        let executed_steps: Vec<&WirePlanStep> = self
            .spec
            .steps
            .iter()
            .filter(|s| {
                self.step_receipts
                    .iter()
                    .any(|r| r.step_id == s.step_id && !r.skipped_by_guard)
            })
            .collect();
        ensure(
            !executed_steps.is_empty(),
            "cannot compile VerificationSpec from a WirePlanExecution with 0 executed steps",
        )?;

        let receipt_by_id: BTreeMap<&str, &WirePlanStepReceipt> = self
            .step_receipts
            .iter()
            .map(|r| (r.step_id.as_str(), r))
            .collect();

        // Path A: Terminal concurrency cohort -> `VerificationSpec::HttpRace`.
        if let Some(ref cohort) = self.spec.terminal_concurrency_cohort {
            let mut extra_reqs: Vec<&WireRequestTemplate> = vec![&cohort.request];
            for rstep in &cohort.readback_steps {
                extra_reqs.push(&rstep.request);
            }
            let window = select_bounded_verification_window(
                &executed_steps,
                &extra_reqs,
                &self.frozen_bindings,
                &self.refreshable_nonce_vars,
                false,
            );
            let live_step_ids: BTreeSet<&str> = window.iter().map(|s| s.step_id.as_str()).collect();
            let live_produced_vars: BTreeSet<&str> = window
                .iter()
                .flat_map(|s| s.extractors.iter().map(WireExtractor::var_name))
                .collect();

            let mut setup_steps: Vec<HttpSequenceStep> = window
                .iter()
                .map(|s| {
                    compile_step_to_sequence_step(
                        s,
                        receipt_by_id.get(s.step_id.as_str()).copied(),
                        &self.frozen_bindings,
                        &self.refreshable_nonce_vars,
                        &live_step_ids,
                        &live_produced_vars,
                    )
                })
                .collect();
            if let Some(last_setup) = setup_steps.last_mut()
                && last_setup.expect_status.is_none()
            {
                last_setup.expect_status = Some(200);
            }

            let race_step = compile_template_to_sequence_step(
                &cohort.request,
                cohort.auth_profile.as_deref(),
                &[],
                &[],
                Some(200),
                &self.frozen_bindings,
                &self.refreshable_nonce_vars,
                &live_step_ids,
                &live_produced_vars,
            );

            let readback_rec_by_id: BTreeMap<&str, &WirePlanStepReceipt> = self
                .readback_receipts
                .iter()
                .map(|r| (r.step_id.as_str(), r))
                .collect();
            let mut verify_steps: Vec<HttpSequenceStep> = cohort
                .readback_steps
                .iter()
                .map(|s| {
                    compile_step_to_sequence_step(
                        s,
                        readback_rec_by_id.get(s.step_id.as_str()).copied(),
                        &self.frozen_bindings,
                        &self.refreshable_nonce_vars,
                        &live_step_ids,
                        &live_produced_vars,
                    )
                })
                .collect();
            if let Some(last_v) = verify_steps.last_mut()
                && last_v.expect_status.is_none()
            {
                last_v.expect_status = Some(200);
            }

            let spec = VerificationSpec::HttpRace {
                setup_steps,
                race_requests: vec![race_step],
                repeat: cohort.repeat,
                race_mode: cohort.race_mode,
                settle_ms: cohort.settle_ms,
                min_winning_responses: cohort.min_winning_responses,
                verify_steps,
            };
            spec.validate()?;
            return Ok(spec);
        }

        // Path B: Single executed step -> `VerificationSpec::HttpReplay`.
        if executed_steps.len() == 1 {
            let s = executed_steps[0];
            let rec = receipt_by_id.get(s.step_id.as_str()).copied();
            let seq_step = compile_step_to_sequence_step(
                s,
                rec,
                &self.frozen_bindings,
                &self.refreshable_nonce_vars,
                &BTreeSet::new(),
                &BTreeSet::new(),
            );
            let spec = VerificationSpec::HttpReplay {
                method: seq_step.method,
                url: seq_step.url,
                headers: seq_step.headers,
                body: seq_step.body,
                expect_status: seq_step
                    .expect_status
                    .or_else(|| rec.and_then(|r| r.status_code)),
                expect_body_contains: seq_step.expect_body_contains,
                expect_header_contains: seq_step.expect_header_contains,
                negative_control_url: None,
                negative_control_method: None,
                negative_control_headers: BTreeMap::new(),
                negative_control_body: None,
                negative_control_must_not_contain: seq_step.expect_body_not_contains,
                negative_control_must_not_contain_header: None,
                object_id_location: None,
                sentinel_object_id: None,
            };
            spec.validate()?;
            return Ok(spec);
        }

        // Path C: Multi-step sequence -> `VerificationSpec::HttpSequence` (`2..=4` active steps,
        // freezing earlier prefix entity bindings while retaining any prerequisite GET/HEAD
        // ephemeral nonce-minting step so no `{{csrf}}` placeholder is ever left dangling, `§4.2`).
        let window = select_bounded_verification_window(
            &executed_steps,
            &[],
            &self.frozen_bindings,
            &self.refreshable_nonce_vars,
            true,
        );
        let live_step_ids: BTreeSet<&str> = window.iter().map(|s| s.step_id.as_str()).collect();
        let live_produced_vars: BTreeSet<&str> = window
            .iter()
            .flat_map(|s| s.extractors.iter().map(WireExtractor::var_name))
            .collect();
        let mut seq_steps: Vec<HttpSequenceStep> = window
            .iter()
            .map(|s| {
                compile_step_to_sequence_step(
                    s,
                    receipt_by_id.get(s.step_id.as_str()).copied(),
                    &self.frozen_bindings,
                    &self.refreshable_nonce_vars,
                    &live_step_ids,
                    &live_produced_vars,
                )
            })
            .collect();
        if let Some(last) = seq_steps.last_mut()
            && last.expect_status.is_none()
            && last.expect_body_contains.is_none()
            && last.expect_json_pointer_equals.is_empty()
            && last.expect_json_pointer_ne_var.is_empty()
        {
            let fallback_status = window
                .last()
                .and_then(|s| receipt_by_id.get(s.step_id.as_str()))
                .and_then(|r| r.status_code)
                .unwrap_or(200);
            last.expect_status = Some(fallback_status);
        }
        let spec = VerificationSpec::HttpSequence { steps: seq_steps };
        spec.validate()?;
        Ok(spec)
    }
}

fn step_outputs_all_frozen(
    step: &WirePlanStep,
    frozen_bindings: &BTreeMap<String, String>,
) -> bool {
    step.extractors.iter().all(|ext| {
        let qual = format!("{}.{}", step.step_id, ext.var_name());
        frozen_bindings.contains_key(&qual) || frozen_bindings.contains_key(ext.var_name())
    })
}

fn collect_step_placeholders(step: &WirePlanStep, out: &mut Vec<String>) {
    collect_request_placeholders(&step.request, out);
    for a in &step.assertions {
        match a {
            StepAssertion::BodyContains { needle }
            | StepAssertion::BodyNotContains { needle }
            | StepAssertion::HeaderContains { needle } => collect_placeholders(needle, out),
            _ => {}
        }
    }
}

fn collect_request_placeholders(req: &WireRequestTemplate, out: &mut Vec<String>) {
    collect_placeholders(&req.url, out);
    for v in req.headers.values() {
        collect_placeholders(v, out);
    }
    if let Some(ref b) = req.body {
        collect_placeholders(b, out);
    }
}

fn select_bounded_verification_window<'a>(
    executed_steps: &[&'a WirePlanStep],
    extra_consumer_requests: &[&WireRequestTemplate],
    frozen_bindings: &BTreeMap<String, String>,
    refreshable_nonce_vars: &BTreeSet<String>,
    trim_dangling_frozen_prefix: bool,
) -> Vec<&'a WirePlanStep> {
    let mut window_start = executed_steps.len().saturating_sub(4);
    if trim_dangling_frozen_prefix {
        while executed_steps.len().saturating_sub(window_start) > 2 {
            let candidate_window = &executed_steps[window_start..];
            let cand_ids: BTreeSet<&str> = candidate_window
                .iter()
                .map(|s| s.step_id.as_str())
                .collect();
            let cand_vars: BTreeSet<&str> = candidate_window
                .iter()
                .flat_map(|s| s.extractors.iter().map(WireExtractor::var_name))
                .collect();
            let head = candidate_window[0];
            let has_dangling_ephemeral_dep = step_has_unresolved_external_placeholder(
                head,
                &cand_ids,
                &cand_vars,
                frozen_bindings,
            );
            if has_dangling_ephemeral_dep && step_outputs_all_frozen(head, frozen_bindings) {
                window_start += 1;
            } else {
                break;
            }
        }
    }

    let mut selected: Vec<&'a WirePlanStep> = executed_steps[window_start..].to_vec();
    if window_start == 0 {
        return selected;
    }

    // Check whether any retained step (or terminal race/readback request) references an ephemeral
    // `refreshable_nonce_vars` placeholder (`{{var}}` or `{{step.var}}`) minted in an earlier
    // `GET`/`HEAD` step (`0..window_start`). If so, retain/prepend that prerequisite nonce-minting
    // step at `selected[0]` (dropping an intermediate already-frozen setup step if needed to stay `<= 4`).
    let prefix = &executed_steps[..window_start];
    let selected_ids: BTreeSet<&str> = selected.iter().map(|s| s.step_id.as_str()).collect();
    let selected_vars: BTreeSet<&str> = selected
        .iter()
        .flat_map(|s| s.extractors.iter().map(WireExtractor::var_name))
        .collect();

    let mut refs = Vec::new();
    for s in &selected {
        collect_step_placeholders(s, &mut refs);
    }
    for req in extra_consumer_requests {
        collect_request_placeholders(req, &mut refs);
    }

    let mut needed_prefix_indices = BTreeSet::new();
    for r in &refs {
        if matches!(
            r.as_str(),
            "random_uuid"
                | "random_slug"
                | "race_idx"
                | "race_uuid"
                | "random_ipv4"
                | "random_ipv4_2"
                | "minimal_png_base64"
        ) || r.starts_with("graph:")
        {
            continue;
        }
        if let Some((step_id, var_name)) = r.split_once('.') {
            if selected_ids.contains(step_id) {
                continue;
            }
            let is_refreshable = refreshable_nonce_vars.contains(r)
                || refreshable_nonce_vars.contains(var_name)
                || (!frozen_bindings.contains_key(r) && !frozen_bindings.contains_key(var_name));
            if !is_refreshable {
                continue;
            }
            if let Some(p_idx) = prefix.iter().rposition(|p| {
                p.step_id == step_id
                    && matches!(p.request.normalized_method().as_str(), "GET" | "HEAD")
                    && p.extractors.iter().any(|ext| {
                        ext.var_name() == var_name
                            && (refreshable_nonce_vars.contains(r)
                                || refreshable_nonce_vars.contains(var_name)
                                || ext.is_ephemeral_nonce_or_secret())
                    })
            }) {
                needed_prefix_indices.insert(p_idx);
            }
        } else {
            let var_name = r.as_str();
            if selected_vars.contains(var_name) {
                continue;
            }
            let is_refreshable = refreshable_nonce_vars.contains(var_name)
                || !frozen_bindings.contains_key(var_name);
            if !is_refreshable {
                continue;
            }
            if let Some(p_idx) = prefix.iter().rposition(|p| {
                matches!(p.request.normalized_method().as_str(), "GET" | "HEAD")
                    && p.extractors.iter().any(|ext| {
                        ext.var_name() == var_name
                            && (refreshable_nonce_vars.contains(var_name)
                                || refreshable_nonce_vars
                                    .contains(&format!("{}.{}", p.step_id, var_name))
                                || ext.is_ephemeral_nonce_or_secret())
                    })
            }) {
                needed_prefix_indices.insert(p_idx);
            }
        }
    }

    if needed_prefix_indices.is_empty() {
        return selected;
    }

    // Prepend required GET/HEAD nonce-minting steps (at most 2 so at least attack + readback remain).
    let prereqs: Vec<&'a WirePlanStep> = needed_prefix_indices
        .into_iter()
        .rev()
        .take(2)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|idx| prefix[idx])
        .collect();

    while selected.len() + prereqs.len() > 4 && selected.len() > 1 {
        let non_final_len = selected.len() - 1;
        // Prefer dropping an intermediate setup step whose outputs are all frozen and where at
        // least one subsequent mutating/action step still remains in `selected`.
        let drop_idx = (0..non_final_len)
            .find(|&idx| {
                step_outputs_all_frozen(selected[idx], frozen_bindings)
                    && selected[idx + 1..]
                        .iter()
                        .any(|later| !later.request.is_naturally_idempotent())
            })
            .or_else(|| {
                (0..non_final_len)
                    .find(|&idx| step_outputs_all_frozen(selected[idx], frozen_bindings))
            })
            .unwrap_or(0);
        selected.remove(drop_idx);
    }

    let mut combined = Vec::with_capacity(prereqs.len() + selected.len());
    let prereq_count = prereqs.len();
    combined.extend(prereqs);
    combined.extend(selected);

    // If any intermediate frozen setup step right after `prereqs` still has a dangling external
    // placeholder to a *different* dropped step, trim it while keeping `>= 2` steps.
    if trim_dangling_frozen_prefix {
        let mut idx = prereq_count;
        while combined.len() > 2 && idx + 1 < combined.len() {
            let cand_ids: BTreeSet<&str> =
                combined[..idx].iter().map(|s| s.step_id.as_str()).collect();
            let cand_vars: BTreeSet<&str> = combined[..idx]
                .iter()
                .flat_map(|s| s.extractors.iter().map(WireExtractor::var_name))
                .collect();
            let step = combined[idx];
            if step_has_unresolved_external_placeholder(
                step,
                &cand_ids,
                &cand_vars,
                frozen_bindings,
            ) && step_outputs_all_frozen(step, frozen_bindings)
            {
                combined.remove(idx);
            } else {
                idx += 1;
            }
        }
    }

    combined
}

fn step_has_unresolved_external_placeholder(
    step: &WirePlanStep,
    available_step_ids: &BTreeSet<&str>,
    available_vars: &BTreeSet<&str>,
    frozen_bindings: &BTreeMap<String, String>,
) -> bool {
    let mut refs = Vec::new();
    collect_request_placeholders(&step.request, &mut refs);
    refs.into_iter().any(|r| {
        if matches!(
            r.as_str(),
            "random_uuid"
                | "random_slug"
                | "race_idx"
                | "race_uuid"
                | "random_ipv4"
                | "random_ipv4_2"
                | "minimal_png_base64"
        ) {
            return false;
        }
        if r.starts_with("graph:") {
            return !frozen_bindings.contains_key(&r);
        }
        if let Some((step_id, var_name)) = r.split_once('.') {
            if available_step_ids.contains(step_id) {
                return false;
            }
            return !frozen_bindings.contains_key(&r) && !frozen_bindings.contains_key(var_name);
        }
        if available_vars.contains(r.as_str()) {
            return false;
        }
        !frozen_bindings.contains_key(&r)
    })
}

fn rewrite_template_for_frozen_verification(
    raw: &str,
    frozen_bindings: &BTreeMap<String, String>,
    refreshable_nonce_vars: &BTreeSet<String>,
    live_step_ids: &BTreeSet<&str>,
    live_produced_vars: &BTreeSet<&str>,
) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str("{{");
            rest = after;
            break;
        };
        let key = after[..close].trim();
        if key.starts_with("graph:") {
            // Review §4.2: `{{graph:...}}` MUST be frozen to concrete entity value on verification!
            if let Some(val) = frozen_bindings.get(key) {
                out.push_str(val);
            } else {
                out.push_str("{{");
                out.push_str(key);
                out.push_str("}}");
            }
        } else if let Some((step_id, var_name)) = key.split_once('.') {
            if live_step_ids.contains(step_id) {
                // Keep unqualified `{{var_name}}` so `run_http_sequence_verification` resolves it cleanly!
                if refreshable_nonce_vars.contains(key)
                    || refreshable_nonce_vars.contains(var_name)
                    || !frozen_bindings.contains_key(key)
                {
                    out.push_str("{{");
                    out.push_str(var_name);
                    out.push_str("}}");
                } else if let Some(val) = frozen_bindings.get(key) {
                    out.push_str(val);
                } else {
                    out.push_str("{{");
                    out.push_str(var_name);
                    out.push_str("}}");
                }
            } else if !refreshable_nonce_vars.contains(key)
                && !refreshable_nonce_vars.contains(var_name)
                && let Some(val) = frozen_bindings
                    .get(key)
                    .or_else(|| frozen_bindings.get(var_name))
            {
                out.push_str(val);
            } else if live_produced_vars.contains(var_name) {
                out.push_str("{{");
                out.push_str(var_name);
                out.push_str("}}");
            } else if let Some(val) = frozen_bindings
                .get(key)
                .or_else(|| frozen_bindings.get(var_name))
            {
                out.push_str(val);
            } else {
                out.push_str("{{");
                out.push_str(var_name);
                out.push_str("}}");
            }
        } else if !refreshable_nonce_vars.contains(key)
            && !live_produced_vars.contains(key)
            && let Some(val) = frozen_bindings.get(key)
        {
            out.push_str(val);
        } else {
            out.push_str("{{");
            out.push_str(key);
            out.push_str("}}");
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

#[allow(clippy::too_many_arguments)]
fn compile_template_to_sequence_step(
    req: &WireRequestTemplate,
    auth_profile: Option<&str>,
    extractors: &[WireExtractor],
    assertions: &[StepAssertion],
    observed_status: Option<u16>,
    frozen_bindings: &BTreeMap<String, String>,
    refreshable_nonce_vars: &BTreeSet<String>,
    live_step_ids: &BTreeSet<&str>,
    live_produced_vars: &BTreeSet<&str>,
) -> HttpSequenceStep {
    let url = rewrite_template_for_frozen_verification(
        &req.url,
        frozen_bindings,
        refreshable_nonce_vars,
        live_step_ids,
        live_produced_vars,
    );
    let mut headers = BTreeMap::new();
    for (hk, hv) in &req.headers {
        headers.insert(
            hk.clone(),
            rewrite_template_for_frozen_verification(
                hv,
                frozen_bindings,
                refreshable_nonce_vars,
                live_step_ids,
                live_produced_vars,
            ),
        );
    }
    let body = req.body.as_deref().map(|b| {
        rewrite_template_for_frozen_verification(
            b,
            frozen_bindings,
            refreshable_nonce_vars,
            live_step_ids,
            live_produced_vars,
        )
    });

    let mut extract_json_pointers = BTreeMap::new();
    for ext in extractors {
        extract_json_pointers.insert(ext.var_name().to_string(), ext.to_sequence_extractor_expr());
    }

    let mut expect_status = observed_status;
    let mut expect_body_contains = None;
    let mut expect_body_not_contains = None;
    let mut expect_header_contains = None;
    let mut expect_json_pointer_equals = BTreeMap::new();
    let mut expect_json_pointer_ne_var = BTreeMap::new();

    for a in assertions {
        match a {
            StepAssertion::StatusIn { statuses } => {
                if statuses.len() == 1 {
                    expect_status = Some(statuses[0]);
                } else if let Some(obs) = observed_status
                    && statuses.contains(&obs)
                {
                    expect_status = Some(obs);
                }
            }
            StepAssertion::BodyContains { needle } => {
                expect_body_contains = Some(rewrite_template_for_frozen_verification(
                    needle,
                    frozen_bindings,
                    refreshable_nonce_vars,
                    live_step_ids,
                    live_produced_vars,
                ));
            }
            StepAssertion::BodyNotContains { needle } => {
                expect_body_not_contains = Some(rewrite_template_for_frozen_verification(
                    needle,
                    frozen_bindings,
                    refreshable_nonce_vars,
                    live_step_ids,
                    live_produced_vars,
                ));
            }
            StepAssertion::HeaderContains { needle } => {
                expect_header_contains = Some(rewrite_template_for_frozen_verification(
                    needle,
                    frozen_bindings,
                    refreshable_nonce_vars,
                    live_step_ids,
                    live_produced_vars,
                ));
            }
            StepAssertion::JsonPointerEquals { pointer, expected } => {
                expect_json_pointer_equals.insert(pointer.clone(), expected.clone());
            }
            StepAssertion::JsonPointerNeVar { pointer, var } => {
                let clean_var = var
                    .split_once('.')
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_else(|| var.clone());
                expect_json_pointer_ne_var.insert(pointer.clone(), clean_var);
            }
            StepAssertion::EnvelopeVerdict { .. } => {}
        }
    }

    let multipart_parts: Vec<MultipartPartSpec> = req
        .multipart_parts
        .iter()
        .map(|p| MultipartPartSpec {
            name: p.name.clone(),
            filename: p.filename.as_ref().map(|f| {
                rewrite_template_for_frozen_verification(
                    f,
                    frozen_bindings,
                    refreshable_nonce_vars,
                    live_step_ids,
                    live_produced_vars,
                )
            }),
            content_type: p.content_type.clone(),
            value: rewrite_template_for_frozen_verification(
                &p.value,
                frozen_bindings,
                refreshable_nonce_vars,
                live_step_ids,
                live_produced_vars,
            ),
            value_base64: p.value_base64.as_ref().map(|b64| {
                rewrite_template_for_frozen_verification(
                    b64,
                    frozen_bindings,
                    refreshable_nonce_vars,
                    live_step_ids,
                    live_produced_vars,
                )
            }),
        })
        .collect();

    HttpSequenceStep {
        step_id: None,
        method: req.normalized_method(),
        url,
        auth_profile: auth_profile.map(ToOwned::to_owned),
        headers,
        body,
        multipart_parts,
        expect_status,
        expect_body_contains,
        expect_body_not_contains,
        expect_header_contains,
        extract_json_pointers,
        expect_json_pointer_equals,
        expect_json_pointer_ne_var,
    }
}

fn compile_step_to_sequence_step(
    step: &WirePlanStep,
    receipt: Option<&WirePlanStepReceipt>,
    frozen_bindings: &BTreeMap<String, String>,
    refreshable_nonce_vars: &BTreeSet<String>,
    live_step_ids: &BTreeSet<&str>,
    live_produced_vars: &BTreeSet<&str>,
) -> HttpSequenceStep {
    compile_template_to_sequence_step(
        &step.request,
        step.auth_profile.as_deref(),
        &step.extractors,
        &step.assertions,
        receipt.and_then(|r| r.status_code),
        frozen_bindings,
        refreshable_nonce_vars,
        live_step_ids,
        live_produced_vars,
    )
}

// ============================================================================
// First-Class Controlled Experiment (`DifferentialExperiment` — `v4.5` Wave 1B)
// ============================================================================

/// Single-variable perturbation delta compiled symmetrically from `baseline_arm` (`v4.5` §3.3).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "delta_kind", rename_all = "snake_case")]
pub enum PerturbationDelta {
    CrossRole {
        attacker_auth_profile: String,
    },
    CrossObject {
        pointer_or_path_var: String,
        foreign_value_expr: String,
    },
    StateOrder {
        omitted_or_replayed_step_id: String,
        #[serde(default)]
        replay_twice: bool,
    },
    BoundaryMutation {
        body_pointer: String,
        mutated_value: serde_json::Value,
    },
    ConcurrentRace {
        cohort_size: u8,
        #[serde(default)]
        barrier_mode: HttpRaceMode,
    },
}

/// Optional cross-endpoint persistent-state readback arm ("Write A, Read B" — `v4.5` §3.3).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ReadbackVerificationArm {
    pub step: WirePlanStep,
    /// When `true`, passing `step.assertions` indicates the invariant WAS violated (supports hypothesis).
    #[serde(default = "default_true")]
    pub assertions_confirm_violation: bool,
}

/// First-class controlled experiment contract (`v4.5` §3.3).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DifferentialExperiment {
    pub id: String,
    pub hypothesis_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub competing_hypothesis_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_steps: Vec<WirePlanStep>,
    pub baseline_arm: WirePlanStep,
    pub perturbation: PerturbationDelta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback_arm: Option<ReadbackVerificationArm>,
}

impl DifferentialExperiment {
    pub fn validate(&self) -> Result<()> {
        ensure(valid_id(&self.id), "DifferentialExperiment.id is invalid")?;
        ensure(
            valid_id(&self.hypothesis_id),
            "DifferentialExperiment.hypothesis_id is invalid",
        )?;
        ensure(
            self.setup_steps.len() <= 8,
            "DifferentialExperiment.setup_steps cannot exceed 8 steps",
        )?;
        self.baseline_arm
            .request
            .validate("DifferentialExperiment.baseline_arm")?;
        if let PerturbationDelta::BoundaryMutation {
            ref body_pointer, ..
        } = self.perturbation
        {
            validate_bounded_json_pointer(body_pointer)?;
        }
        if let PerturbationDelta::ConcurrentRace { cohort_size, .. } = self.perturbation {
            ensure(
                (2..=20).contains(&cohort_size),
                "ConcurrentRace cohort_size must be 2..=20",
            )?;
        }
        if let Some(ref rb) = self.readback_arm {
            rb.step
                .request
                .validate("DifferentialExperiment.readback_arm")?;
        }
        Ok(())
    }

    /// Symmetry by Construction (`v4.5` §3.3):
    /// Compiles `DifferentialExperiment` into a deterministic `WirePlanSpec` where `perturbation_arm`
    /// is cloned directly from `baseline_arm`, inheriting 100% of non-auth business headers
    /// (`X-Tenant-Version`, `X-Requested-With`, `Content-Type`, etc.) and JSON body skeleton while
    /// mutating ONLY the declared `PerturbationDelta` axis.
    pub fn compile_to_wire_plan(&self) -> Result<WirePlanSpec> {
        self.validate()?;
        let mut steps = Vec::new();
        for s in &self.setup_steps {
            if let PerturbationDelta::StateOrder {
                ref omitted_or_replayed_step_id,
                replay_twice: false,
            } = self.perturbation
                && s.step_id == *omitted_or_replayed_step_id
            {
                // Omit prerequisite step in perturbation arm; keep baseline arm first if separate.
                continue;
            }
            steps.push(s.clone());
            if let PerturbationDelta::StateOrder {
                ref omitted_or_replayed_step_id,
                replay_twice: true,
            } = self.perturbation
                && s.step_id == *omitted_or_replayed_step_id
            {
                let mut dup = s.clone();
                dup.step_id = format!("{}_replay", s.step_id);
                dup.extractors.clear();
                steps.push(dup);
            }
        }

        let mut base = self.baseline_arm.clone();
        if base.step_id.is_empty() {
            base.step_id = "baseline_arm".into();
        }
        steps.push(base.clone());

        let mut terminal_cohort = None;
        match &self.perturbation {
            PerturbationDelta::CrossRole {
                attacker_auth_profile,
            } => {
                let mut pert = base.clone();
                pert.step_id = "perturbation_arm".into();
                pert.auth_profile = Some(attacker_auth_profile.clone());
                pert.extractors.clear();
                // Strip raw auth headers from template so `attacker_auth_profile` cleanly injects its own
                // credentials while preserving ALL non-auth business headers (`X-Tenant-Version`, etc.)!
                pert.request.headers.retain(|k, _| {
                    !matches!(
                        k.trim().to_ascii_lowercase().as_str(),
                        "authorization" | "cookie" | "x-api-key" | "x-auth-token"
                    )
                });
                steps.push(pert);
            }
            PerturbationDelta::CrossObject {
                pointer_or_path_var,
                foreign_value_expr,
            } => {
                let mut pert = base.clone();
                pert.step_id = "perturbation_arm".into();
                pert.extractors.clear();
                if pointer_or_path_var.starts_with('/') {
                    if let Some(ref raw_body) = pert.request.body
                        && let Ok(mut jval) = serde_json::from_str::<serde_json::Value>(raw_body)
                        && set_json_pointer_value(
                            &mut jval,
                            pointer_or_path_var,
                            serde_json::Value::String(foreign_value_expr.clone()),
                        )
                    {
                        pert.request.body = serde_json::to_string(&jval).ok();
                    }
                } else {
                    let placeholder = format!("{{{{{pointer_or_path_var}}}}}");
                    if pert.request.url.contains(&placeholder) {
                        pert.request.url =
                            pert.request.url.replace(&placeholder, foreign_value_expr);
                    } else if pert.request.url.contains(pointer_or_path_var) {
                        pert.request.url = pert
                            .request
                            .url
                            .replace(pointer_or_path_var, foreign_value_expr);
                    }
                    if let Some(ref b) = pert.request.body
                        && b.contains(&placeholder)
                    {
                        pert.request.body = Some(b.replace(&placeholder, foreign_value_expr));
                    }
                }
                steps.push(pert);
            }
            PerturbationDelta::StateOrder { .. } => {
                let mut pert = base.clone();
                pert.step_id = "perturbation_arm".into();
                pert.extractors.clear();
                steps.push(pert);
            }
            PerturbationDelta::BoundaryMutation {
                body_pointer,
                mutated_value,
            } => {
                let mut pert = base.clone();
                pert.step_id = "perturbation_arm".into();
                pert.extractors.clear();
                let mut jval = pert
                    .request
                    .body
                    .as_deref()
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                    .unwrap_or_else(|| serde_json::json!({}));
                ensure(
                    set_json_pointer_value(&mut jval, body_pointer, mutated_value.clone()),
                    format!(
                        "BoundaryMutation failed to mutate JSON pointer '{body_pointer}' on baseline_arm body"
                    ),
                )?;
                pert.request.body = Some(
                    serde_json::to_string(&jval)
                        .map_err(|e| Error::Denied(format!("JSON serialize failed: {e}")))?,
                );
                steps.push(pert);
            }
            PerturbationDelta::ConcurrentRace {
                cohort_size,
                barrier_mode,
            } => {
                let readback_steps = self
                    .readback_arm
                    .as_ref()
                    .map(|rb| vec![rb.step.clone()])
                    .unwrap_or_default();
                terminal_cohort = Some(TerminalCohortSpec {
                    request: base.request.clone(),
                    auth_profile: base.auth_profile.clone(),
                    repeat: u32::from(*cohort_size),
                    race_mode: *barrier_mode,
                    settle_ms: 50,
                    min_winning_responses: 2,
                    readback_steps,
                });
            }
        }

        if terminal_cohort.is_none()
            && let Some(ref rb) = self.readback_arm
        {
            let mut rb_step = rb.step.clone();
            if rb_step.step_id.is_empty() {
                rb_step.step_id = "readback_arm".into();
            }
            steps.push(rb_step);
        }

        let plan = WirePlanSpec {
            plan_id: format!("exp-plan-{}", self.id),
            steps,
            terminal_concurrency_cohort: terminal_cohort,
            session_slot: None,
            idempotency_key: Some(format!("exp:{}", self.id)),
        };
        plan.validate()?;
        Ok(plan)
    }
}

/// Outcome disposition of a completed `DifferentialExperiment`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExperimentVerdict {
    SupportsHypothesis,
    RefutesHypothesis,
    Inconclusive,
}

/// Persisted ledger record of a `DifferentialExperiment` run (`v4.5` Wave 1B).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DifferentialExperimentRecord {
    pub id: String,
    pub experiment: DifferentialExperiment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub wire_plan_execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbation_artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback_artifact_hash: Option<String>,
    pub verdict: ExperimentVerdict,
    pub summary: String,
    pub recorded_at_ms: u64,
}

fn set_json_pointer_value(
    root: &mut serde_json::Value,
    pointer: &str,
    new_val: serde_json::Value,
) -> bool {
    let clean = pointer.trim();
    if clean.is_empty() || !clean.starts_with('/') {
        return false;
    }
    let segments: Vec<String> = clean[1..]
        .split('/')
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect();
    if segments.is_empty() {
        return false;
    }
    let mut cur = root;
    for seg in &segments[..segments.len() - 1] {
        match cur {
            serde_json::Value::Object(map) => {
                cur = map
                    .entry(seg.clone())
                    .or_insert_with(|| serde_json::json!({}));
            }
            serde_json::Value::Array(arr) => {
                let Ok(idx) = seg.parse::<usize>() else {
                    return false;
                };
                if idx >= arr.len() {
                    return false;
                }
                cur = &mut arr[idx];
            }
            _ => return false,
        }
    }
    let last = &segments[segments.len() - 1];
    match cur {
        serde_json::Value::Object(map) => {
            map.insert(last.clone(), new_val);
            true
        }
        serde_json::Value::Array(arr) => {
            let Ok(idx) = last.parse::<usize>() else {
                return false;
            };
            if idx < arr.len() {
                arr[idx] = new_val;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

// ============================================================================
// Pure Deterministic HTML CSRF / Cookie / Header Value Extractors
// ============================================================================

/// Extract an HTML `<meta name="SELECTOR" content="VALUE">` or
/// `<input ... name="SELECTOR" ... value="VALUE">` token without regex backtracking.
pub fn extract_html_csrf_token(html: &str, selector_name: &str) -> Option<String> {
    let want = selector_name.trim();
    if want.is_empty() {
        return None;
    }
    let capped = if html.len() > 512 * 1024 {
        &html[..512 * 1024]
    } else {
        html
    };
    let mut rest = capped;
    while let Some(lt) = rest.find('<') {
        let after_lt = &rest[lt + 1..];
        let Some(gt) = after_lt.find('>') else {
            break;
        };
        let tag_raw = &after_lt[..gt];
        rest = &after_lt[gt + 1..];

        let tag_trim = tag_raw.trim_start();
        let tag_lower_prefix: String = tag_trim
            .chars()
            .take(6)
            .collect::<String>()
            .to_ascii_lowercase();
        if tag_lower_prefix.starts_with("meta")
            && tag_trim
                .chars()
                .nth(4)
                .is_some_and(|c| c.is_whitespace() || c == '/')
        {
            let name_attr =
                extract_html_attr(tag_trim, "name").or_else(|| extract_html_attr(tag_trim, "id"));
            if name_attr
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(want))
                && let Some(content) = extract_html_attr(tag_trim, "content")
                    .filter(|v| !v.is_empty() && v.len() <= 4096)
            {
                return Some(content);
            }
        } else if tag_lower_prefix.starts_with("input")
            && tag_trim
                .chars()
                .nth(5)
                .is_some_and(|c| c.is_whitespace() || c == '/')
        {
            let name_attr =
                extract_html_attr(tag_trim, "name").or_else(|| extract_html_attr(tag_trim, "id"));
            if name_attr
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(want))
                && let Some(val) = extract_html_attr(tag_trim, "value")
                    .filter(|v| !v.is_empty() && v.len() <= 4096)
            {
                return Some(val);
            }
        }
    }
    None
}

fn extract_html_attr(tag: &str, attr_name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut i = 0usize;
    // Skip tag name
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            break;
        }
        let cur_name = &tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let vstart = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let slice = &tag[vstart..i];
            if i < bytes.len() {
                i += 1;
            }
            slice
        } else {
            let vstart = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                i += 1;
            }
            &tag[vstart..i]
        };
        if cur_name.eq_ignore_ascii_case(attr_name) {
            return Some(html_unescape_minimal(val));
        }
    }
    None
}

fn html_unescape_minimal(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// Extract a named cookie value from response `Set-Cookie` headers.
pub fn extract_cookie_from_headers(
    headers: &BTreeMap<String, String>,
    cookie_name: &str,
) -> Option<String> {
    let want = cookie_name.trim();
    if want.is_empty() {
        return None;
    }
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        for line in v.lines() {
            let first_pair = line.split(';').next().unwrap_or("").trim();
            if let Some((ck, cv)) = first_pair.split_once('=')
                && ck.trim().eq_ignore_ascii_case(want)
            {
                let trimmed = cv.trim().trim_matches('"');
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

// ============================================================================
// Wave 1B (v4.5): Mechanical 0-Token AttemptWireReceipt, OpenSeamSpec &
// Persisted PendingMicroCritic
// ============================================================================

/// Bounded pre-teardown follow-up seam specification (`v4.5` Wave 1B, `seam_depth < 3`, max 2/attempt).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSeamSpec {
    pub title: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_mechanism: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisite_plan_id: Option<String>,
    #[serde(default = "default_open_seam_priority")]
    pub priority: u8,
}

fn default_open_seam_priority() -> u8 {
    60
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicroCriticStatus {
    Pending,
    Approved,
    Overturned,
    TimedOut,
    NeedsOperatorReview,
}

/// Persisted `PendingMicroCritic` record (`v4.5` Wave 1B Review §4.4) with explicit deadline,
/// browser-slot release confirmation, timeout handling, and `NeedsOperatorReview` escalation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMicroCritic {
    pub id: String,
    pub intent_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub proposed_verdict: crate::cognition::SettlementVerdict,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evidence_artifact_hashes: BTreeSet<String>,
    pub created_at_ms: u64,
    pub deadline_at_ms: u64,
    #[serde(default)]
    pub browser_slot_released: bool,
    #[serde(default)]
    pub consecutive_failure_count: u8,
    pub status: MicroCriticStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
}

/// Deterministic 0-token wire & policy summary of a single Worker `Attempt` (`v4.5` Wave 1B).
///
/// Only strictly mechanical terminal states may short-circuit LLM settlement:
/// - Confirmed on-chain finding(s) -> `Broken`
/// - Completed `DifferentialExperiment` refuting the target hypothesis with paired owner 2xx baseline -> `Narrowed`
/// - Ownerless `403` / `422` (`!has_owner_2xx_baseline`) -> `Opaque(MissingOwnerControl)` (Reached + Inconclusive, NEVER `Narrowed`!)
/// - Pure policy / WAF / outer-gate block with 0 clean wire exchanges -> `Opaque(WafOrRateLimit)`
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptWireReceipt {
    pub attempt_id: String,
    pub intent_id: String,
    pub policy_denied_count: usize,
    pub gate_blocked_count: usize,
    pub wire_exchange_count: usize,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub distinct_roles_probed: BTreeSet<String>,
    pub has_owner_2xx_baseline: bool,
    pub non_403_422_exchange_count: usize,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ownerless_403_or_422_artifacts: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub all_attempt_artifacts: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_experiment_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub proposed_finding_ids: BTreeSet<String>,
}

impl AttemptWireReceipt {
    pub fn from_case_state(
        state: &crate::state::CaseState,
        attempt_id: &str,
        intent_id: &str,
        proposed_finding_ids: &BTreeSet<String>,
    ) -> Self {
        let mut receipt = Self {
            attempt_id: attempt_id.to_string(),
            intent_id: intent_id.to_string(),
            proposed_finding_ids: proposed_finding_ids.clone(),
            ..Self::default()
        };
        let mut per_403_422 = BTreeSet::new();
        for exec in state.executions.values() {
            if exec.attempt_id.as_deref() != Some(attempt_id) {
                continue;
            }
            if exec.status == crate::model::ExecutionStatus::Denied {
                receipt.policy_denied_count += 1;
                continue;
            }
            let Some(ref ep) = exec.endpoint else {
                continue;
            };
            if !ep.on_wire {
                continue;
            }
            receipt.wire_exchange_count += 1;
            for h in &exec.artifact_hashes {
                receipt.all_attempt_artifacts.insert(h.clone());
            }
            let status_code = ep.status.unwrap_or(0);
            if ep.signal == crate::model::EndpointSignal::WafBlock
                || matches!(status_code, 429 | 502 | 503 | 504)
            {
                receipt.gate_blocked_count += 1;
            }
            let rl = ep.role.trim().to_ascii_lowercase();
            if !rl.is_empty() {
                receipt.distinct_roles_probed.insert(rl.clone());
            }
            if (200..300).contains(&status_code)
                && !matches!(rl.as_str(), "" | "none" | "unauth" | "anonymous")
            {
                receipt.has_owner_2xx_baseline = true;
            }
            if matches!(status_code, 403 | 422) {
                for h in &exec.artifact_hashes {
                    per_403_422.insert(h.clone());
                }
            } else if status_code > 0 {
                receipt.non_403_422_exchange_count += 1;
            }
        }
        // Also check endpoint ledger observations on the intent's target for an owner 2xx baseline.
        if !receipt.has_owner_2xx_baseline
            && let Some(intent) = state.intents.get(intent_id)
            && let Some(ref target) = intent.target
        {
            for obs in state.obs_by_artifact.values() {
                let full_url = format!("{}{}", obs.origin, obs.path);
                let full_tpl = format!("{}{}", obs.origin, obs.path_template);
                if (target.contains(&full_url) || target.contains(&full_tpl))
                    && obs.on_wire
                    && obs.status.is_some_and(|s| (200..300).contains(&s))
                {
                    let rl = obs.role.trim().to_ascii_lowercase();
                    if !matches!(rl.as_str(), "" | "none" | "unauth" | "anonymous") {
                        receipt.has_owner_2xx_baseline = true;
                        break;
                    }
                }
            }
        }
        if !receipt.has_owner_2xx_baseline {
            receipt.ownerless_403_or_422_artifacts = per_403_422;
        }
        for exp in state.differential_experiments.values() {
            let matches_attempt = state
                .wire_plan_executions
                .get(&exp.wire_plan_execution_id)
                .is_some_and(|wpe| {
                    wpe.attempt_id.as_deref() == Some(attempt_id)
                        || wpe.intent_id.as_deref() == Some(intent_id)
                });
            if matches_attempt {
                receipt.completed_experiment_ids.push(exp.id.clone());
            }
        }
        receipt
    }

    /// Evaluate ONLY strictly mechanical 0-token settlement outcomes (`v4.5` Review §4.4).
    /// Returns `Some((verdict, summary, evidence_hashes))` when a deterministic wire receipt
    /// settles the Attempt without spending settlement LLM tokens; returns `None` whenever
    /// semantic judgement (`ReconMapped`, `RuledOut`, mixed multi-step outcomes) is needed.
    pub fn try_mechanical_zero_token_verdict(
        &self,
        state: &crate::state::CaseState,
        intent: &crate::cognition::Intent,
    ) -> Option<(
        crate::cognition::SettlementVerdict,
        String,
        BTreeSet<String>,
    )> {
        // 1. Confirmed on-chain finding(s) proposed/appended during this Attempt -> `Broken`.
        let mut valid_fids = BTreeSet::new();
        let mut ev_hashes = BTreeSet::new();
        for fid in &self.proposed_finding_ids {
            if let Some(f) = state.findings.get(fid)
                && f.status != crate::model::FindingStatus::Rejected
            {
                valid_fids.insert(f.id.clone());
                ev_hashes.extend(f.artifact_hashes.iter().cloned());
            }
        }
        if !valid_fids.is_empty() && !ev_hashes.is_empty() {
            let joined = valid_fids.iter().cloned().collect::<Vec<_>>().join(", ");
            return Some((
                crate::cognition::SettlementVerdict::Broken {
                    finding_ids: valid_fids,
                    evidence_hashes: ev_hashes.clone(),
                },
                format!(
                    "[0-TOKEN WIRE-RECEIPT Broken: {joined}] Confirmed on-chain finding(s) backed by wire artifacts."
                ),
                ev_hashes,
            ));
        }

        // 2. Completed `DifferentialExperiment` on `intent.hypothesis_id` with deterministic `RefutesHypothesis`
        //    (clean owner 2xx baseline + explicit 401/403/404/BusinessDenied perturbation).
        if let Some(ref hyp_id) = intent.hypothesis_id {
            for exp_id in &self.completed_experiment_ids {
                if let Some(rec) = state.differential_experiments.get(exp_id)
                    && rec.experiment.hypothesis_id == *hyp_id
                    && rec.verdict == ExperimentVerdict::RefutesHypothesis
                    && let (Some(bh), Some(ph)) = (
                        rec.baseline_artifact_hash.as_ref(),
                        rec.perturbation_artifact_hash.as_ref(),
                    )
                {
                    let mut guard_hashes = BTreeSet::new();
                    guard_hashes.insert(ph.clone());
                    let mut hashes = BTreeSet::new();
                    hashes.insert(bh.clone());
                    hashes.insert(ph.clone());
                    if let Some(ref rh) = rec.readback_artifact_hash {
                        hashes.insert(rh.clone());
                    }
                    return Some((
                        crate::cognition::SettlementVerdict::Narrowed {
                            guard_evidence_hashes: guard_hashes,
                            owner_control_artifact_hash: Some(bh.clone()),
                            canary_artifact_hash: None,
                            readback_artifact_hash: rec.readback_artifact_hash.clone(),
                            charter_ref: None,
                            inferred_guard_mechanism: format!(
                                "DifferentialExperiment `{}` refuted hypothesis `{}`: {}",
                                rec.id, hyp_id, rec.summary
                            ),
                            open_seams: Vec::new(),
                        },
                        format!(
                            "[0-TOKEN WIRE-RECEIPT Narrowed via DifferentialExperiment `{}`] {}",
                            rec.id, rec.summary
                        ),
                        hashes,
                    ));
                }
            }
        }

        // 3. Ownerless 403 / 422 (`!has_owner_2xx_baseline`) where ALL wire probes returned 403/422:
        //    MUST classify as `Opaque(MissingOwnerControl)` (Reached + Inconclusive), NEVER `Narrowed`!
        if !matches!(
            intent.kind,
            crate::cognition::IntentKind::Explore | crate::cognition::IntentKind::ModuleMap
        ) && self.wire_exchange_count > 0
            && self.non_403_422_exchange_count == 0
            && !self.has_owner_2xx_baseline
            && !self.ownerless_403_or_422_artifacts.is_empty()
        {
            return Some((
                crate::cognition::SettlementVerdict::Opaque {
                    blocker: crate::cognition::OpaqueBlockerKind::MissingOwnerControl,
                    raw_hashes: self.ownerless_403_or_422_artifacts.clone(),
                    pivot_plan: "Acquire or bind an authenticated owner 2xx baseline on this surface before testing cross-principal perturbation."
                        .into(),
                },
                "[0-TOKEN WIRE-RECEIPT Opaque(MissingOwnerControl)] Reached HTTP 403/422 without paired owner 2xx baseline; classified as Inconclusive rather than falsely Narrowed."
                    .into(),
                self.ownerless_403_or_422_artifacts.clone(),
            ));
        }

        // 4. Pure policy / WAF / outer-gate block with zero clean non-blocked wire exchanges.
        if self.wire_exchange_count > 0
            && self.gate_blocked_count == self.wire_exchange_count
            && !self.all_attempt_artifacts.is_empty()
        {
            return Some((
                crate::cognition::SettlementVerdict::Opaque {
                    blocker: crate::cognition::OpaqueBlockerKind::WafOrRateLimit,
                    raw_hashes: self.all_attempt_artifacts.clone(),
                    pivot_plan: format!(
                        "Throttle or pivot transport after all {} wire exchange(s) hit outer rate-limit / gateway fault (429/502/503/504).",
                        self.wire_exchange_count
                    ),
                },
                "[0-TOKEN WIRE-RECEIPT Opaque(WafOrRateLimit)] All wire exchanges were blocked by outer gateway / rate limit."
                    .into(),
                self.all_attempt_artifacts.clone(),
            ));
        }

        None
    }
}

/// Extract a response header value case-insensitively.
pub fn extract_header_value_case_insensitive(
    headers: &BTreeMap<String, String>,
    header_name: &str,
) -> Option<String> {
    let want = header_name.trim();
    headers
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(want))
        .map(|(_, v)| v.lines().next().unwrap_or(v).trim().to_string())
        .filter(|v| !v.is_empty())
}
