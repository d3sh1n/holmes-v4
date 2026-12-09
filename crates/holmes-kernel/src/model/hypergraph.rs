use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::endpoint::{EndpointObservation, EndpointSignal, is_synthetic_role};
use super::finding::normalize_web_origin_url;

// ---------------------------------------------------------------------------
// Holmes v4.1: 5-D Penetration Hypergraph, Closed Axes, Outer-Gate Classes &
// 8-Rule DomainFixtureBag
// ---------------------------------------------------------------------------

pub(super) fn percent_decode_lossy(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn sanitize_operation_atom(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '-' | '.' | ':' | '/'))
        .take(64)
        .collect();
    let cleaned = cleaned.trim_matches(['/', ':', '.']);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Extract the first top-level GraphQL selection field name after `query`/`mutation`/`subscription`
/// and the opening selection `{` (resolving aliases like `alias: allOrders` -> `allOrders`).
pub(super) fn extract_graphql_first_selection_field(doc: &str) -> Option<String> {
    if !doc.contains('{') {
        return None;
    }
    // Strip `# ...` GraphQL line comments.
    let mut stripped = String::with_capacity(doc.len());
    for line in doc.lines() {
        let mut in_str = false;
        let mut prev_esc = false;
        let mut cut_idx = line.len();
        for (idx, ch) in line.char_indices() {
            if in_str {
                if ch == '"' && !prev_esc {
                    in_str = false;
                }
                prev_esc = ch == '\\' && !prev_esc;
            } else if ch == '"' {
                in_str = true;
            } else if ch == '#' {
                cut_idx = idx;
                break;
            }
        }
        stripped.push_str(&line[..cut_idx]);
        stripped.push('\n');
    }

    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Find the first top-level `{` outside parentheses `(...)` and string literals `"..."`.
    let mut paren_depth = 0usize;
    let mut in_str = false;
    let mut prev_esc = false;
    let mut open_brace_byte = None;
    for (idx, ch) in trimmed.char_indices() {
        if in_str {
            if ch == '"' && !prev_esc {
                in_str = false;
            }
            prev_esc = ch == '\\' && !prev_esc;
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '{' if paren_depth == 0 => {
                open_brace_byte = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let brace_idx = open_brace_byte?;
    let after =
        trimmed[brace_idx + 1..].trim_start_matches(|c: char| c.is_whitespace() || c == ',');
    let mut chars = after.char_indices().peekable();
    let &(_, first_ch) = chars.peek()?;
    if !(first_ch.is_ascii_alphabetic() || first_ch == '_') {
        return None;
    }
    let mut end_ident1 = 0;
    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            end_ident1 = idx + ch.len_utf8();
            chars.next();
        } else {
            break;
        }
    }
    let ident1 = &after[..end_ident1];
    if ident1.is_empty() {
        return None;
    }
    // Check if `ident1` is a field alias (`myAlias: realField`).
    let rest_after_ident1 = after[end_ident1..].trim_start();
    if let Some(after_colon) = rest_after_ident1.strip_prefix(':') {
        let after_colon = after_colon.trim_start();
        let ident2: String = after_colon
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident2.is_empty()
            && ident2
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            if ident2 == "__typename" {
                return None;
            }
            return Some(ident2);
        }
    }
    if ident1 == "__typename" {
        return None;
    }
    Some(ident1.to_string())
}

/// Deterministic 64-bit digest of sorted request parameter names and top-level JSON body keys.
pub fn compute_request_shape_hash(
    param_names: &BTreeSet<String>,
    body_keys: &BTreeSet<String>,
) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"holmes-v4.1-req-shape\0");
    for p in param_names {
        hasher.update(b"p:");
        hasher.update(p.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"\0");
    }
    for k in body_keys {
        hasher.update(b"b:");
        hasher.update(k.trim().as_bytes());
        hasher.update(b"\0");
    }
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(buf)
}

/// Canonical 5-D operation key unifying Phase 0–3 endpoint deduplication and axis closure.
#[derive(
    Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub struct FiveDimOperationKey {
    pub origin: String,
    pub path_template: String,
    pub method: String,
    pub operation: String,
    pub credential_epoch: u64,
}

impl FiveDimOperationKey {
    pub fn new(
        origin: impl Into<String>,
        path_template: impl Into<String>,
        method: impl Into<String>,
        operation: impl Into<String>,
        credential_epoch: u64,
    ) -> Self {
        let raw_orig = origin.into();
        let norm_orig =
            normalize_web_origin_url(&raw_orig).unwrap_or_else(|| raw_orig.trim().to_string());
        let raw_pt = path_template.into();
        let pt = if raw_pt.trim().is_empty() {
            "/".to_string()
        } else {
            raw_pt.trim().to_string()
        };
        let m = method.into().trim().to_ascii_uppercase();
        let raw_op = operation.into();
        let op = if EndpointObservation::is_default_operation(&raw_op) {
            EndpointObservation::default_operation()
        } else {
            raw_op.trim().to_string()
        };
        Self {
            origin: norm_orig,
            path_template: pt,
            method: m,
            operation: op,
            credential_epoch,
        }
    }

    pub fn from_observation(obs: &EndpointObservation, credential_epoch: u64) -> Self {
        Self::new(
            &obs.origin,
            &obs.path_template,
            &obs.method,
            obs.effective_operation(),
            credential_epoch,
        )
    }

    pub fn surface_label(&self) -> String {
        if EndpointObservation::is_default_operation(&self.operation) {
            format!("{} {}{}", self.method, self.origin, self.path_template)
        } else {
            format!(
                "{} {}{} [{}]",
                self.method, self.origin, self.path_template, self.operation
            )
        }
    }
}

/// Envelope-first, Canary-calibrated 5-state penetration depth (`Unprobed < OuterGated < SchemaRejected < HandlerReached < Evaluated`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum PenetrationDepth {
    #[default]
    Unprobed,
    OuterGated,
    SchemaRejected,
    HandlerReached,
    Evaluated,
}

/// Closed catalog of deterministic required attack axes per 5-D operation.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum RequiredAxis {
    AuthzCrossRole,
    ParamErrorOracle,
    InputInjectionOrTraversal,
    OutboundUrlFetch,
    MassAssignmentEcho,
    NumericSignBoundary,
    TokenOrCryptoIntegrity,
}

/// True when `operation` is inherently self-scoped to the authenticated caller (e.g. `gql:me`,
/// `gql:myProfile`, `act:me`, `act:my...`, `rpc:me`, `rpc:getMe`).
pub fn is_self_scoped_operation(operation: &str) -> bool {
    let op = operation.trim().to_ascii_lowercase();
    op == "gql:me"
        || op.starts_with("gql:my")
        || op == "act:me"
        || op.starts_with("act:my")
        || op == "rpc:me"
        || op == "rpc:getme"
}

/// Zero-keyword physical required axes for a 5-D operation (`v4.2` Stage 1):
/// always requires `ParamErrorOracle`, and requires `AuthzCrossRole` strictly when `>= 2`
/// authenticated roles exist, an authenticated `2xx` has reached the handler, and the operation
/// is not self-scoped.
pub fn derive_physical_required_axes(
    operation: &str,
    auth_roles_count: usize,
    has_authenticated_2xx: bool,
) -> BTreeSet<RequiredAxis> {
    let mut axes = BTreeSet::new();
    axes.insert(RequiredAxis::ParamErrorOracle);
    if auth_roles_count >= 2 && has_authenticated_2xx && !is_self_scoped_operation(operation) {
        axes.insert(RequiredAxis::AuthzCrossRole);
    }
    axes
}

/// Heuristic exploration priors for a 5-D operation (`suggested_axes`, never blocking `Evaluated`
/// promotion; feeds non-negative `phi_suggested` exploration gain in `ids_frontier_score`).
pub fn derive_suggested_axes(
    method: &str,
    path_template: &str,
    param_names: &BTreeSet<String>,
    body_keys: &BTreeSet<String>,
    auth_roles_count: usize,
) -> BTreeSet<RequiredAxis> {
    let mut axes = BTreeSet::new();
    let m_up = method.trim().to_ascii_uppercase();
    let path_lc = path_template.trim().to_ascii_lowercase();
    let params_lc: Vec<String> = param_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let keys_lc: Vec<String> = body_keys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let mentions_any = |needles: &[&str]| -> bool {
        needles.iter().any(|kw| {
            path_lc.contains(kw)
                || params_lc.iter().any(|p| p.contains(kw))
                || keys_lc.iter().any(|k| k.contains(kw))
        })
    };

    let exact_token_any = |needles: &[&str]| -> bool {
        let split_toks = |s: &str| -> Vec<String> {
            s.split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| !t.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        };
        let path_toks = split_toks(&path_lc);
        let param_toks: Vec<String> = params_lc.iter().flat_map(|p| split_toks(p)).collect();
        let key_toks: Vec<String> = keys_lc.iter().flat_map(|k| split_toks(k)).collect();
        needles.iter().any(|kw| {
            path_toks.iter().any(|t| t == kw)
                || param_toks.iter().any(|t| t == kw)
                || key_toks.iter().any(|t| t == kw)
        })
    };

    // 1. OutboundUrlSink (`G7` deterministic fallback): MUST include `OutboundUrlFetch` whenever
    //    path, params, or body keys mention any outbound URL/fetch sink keyword.
    if mentions_any(&[
        "url", "uri", "avatar", "webhook", "callback", "fetch", "import", "proxy", "endpoint",
    ]) {
        axes.insert(RequiredAxis::OutboundUrlFetch);
    }

    // 2. AuthOrCryptoEntry: login / token / jwt / oauth / sso / signature / cipher endpoints.
    let is_pure_login_or_token = exact_token_any(&[
        "login", "signin", "logout", "oauth", "oidc", "sso", "jwt", "jwks", "refresh",
    ]);
    if is_pure_login_or_token
        || mentions_any(&[
            "token",
            "sign",
            "signature",
            "hmac",
            "cipher",
            "encrypt",
            "crypto",
            "password",
            "auth",
        ])
    {
        axes.insert(RequiredAxis::TokenOrCryptoIntegrity);
    }

    // 3. QueryOrFileSink (`G6` / `G8`): search/filter query parameters or file/path/export sinks.
    if exact_token_any(&[
        "q",
        "query",
        "search",
        "keyword",
        "filter",
        "sort",
        "where",
        "sql",
        "file",
        "filename",
        "filepath",
        "path",
        "dir",
        "folder",
        "download",
        "export",
        "attachment",
        "doc",
        "template",
        "include",
        "report",
    ]) || mentions_any(&["order_by", "file_path", "file_name", " export"])
    {
        axes.insert(RequiredAxis::InputInjectionOrTraversal);
    }

    // 4. ReadResource vs WriteMutation heuristic priors.
    let is_write = matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

    if auth_roles_count >= 2 && !is_pure_login_or_token {
        axes.insert(RequiredAxis::AuthzCrossRole);
    }

    if is_write && !is_pure_login_or_token {
        if matches!(m_up.as_str(), "POST" | "PUT" | "PATCH") || !body_keys.is_empty() {
            axes.insert(RequiredAxis::MassAssignmentEcho);
        }
        if mentions_any(&[
            "amount", "price", "qty", "quantity", "count", "fee", "rate", "discount", "balance",
            "credit", "points", "quota", "total", "refund", "transfer", "withdraw", "pay",
            "coupon", "order", "cart",
        ]) || exact_token_any(&["num"])
        {
            axes.insert(RequiredAxis::NumericSignBoundary);
        }
    }

    axes
}

/// Backward-compatible combined axis derivation (`derive_suggested_axes` unioned with `ParamErrorOracle`).
pub fn derive_required_axes(
    method: &str,
    path_template: &str,
    param_names: &BTreeSet<String>,
    body_keys: &BTreeSet<String>,
    auth_roles_count: usize,
) -> BTreeSet<RequiredAxis> {
    let mut axes = derive_suggested_axes(
        method,
        path_template,
        param_names,
        body_keys,
        auth_roles_count,
    );
    axes.insert(RequiredAxis::ParamErrorOracle);
    axes
}

/// Per-5D-operation penetration ledger record folded deterministically on `CaseState`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OperationPenetrationRecord {
    pub key: FiveDimOperationKey,
    pub depth: PenetrationDepth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_gate_class_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub param_names: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub body_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub req_shape_hashes: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_axes: BTreeSet<RequiredAxis>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub suggested_axes: BTreeSet<RequiredAxis>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evaluated_axes: BTreeSet<RequiredAxis>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub roles_probed: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub roles_2xx: BTreeSet<String>,
    #[serde(default)]
    pub saw_soft_404: bool,
    #[serde(default)]
    pub wire_attempts: u32,
    #[serde(default)]
    pub last_updated_revision: u64,
}

impl OperationPenetrationRecord {
    pub fn mark_axis_evaluated(&mut self, axis: RequiredAxis) {
        self.evaluated_axes.insert(axis);
        self.refresh_evaluated_promotion();
    }

    pub fn refresh_evaluated_promotion(&mut self) {
        if self.depth >= PenetrationDepth::HandlerReached
            && !self.required_axes.is_empty()
            && self.required_axes.is_subset(&self.evaluated_axes)
        {
            self.depth = PenetrationDepth::Evaluated;
        }
    }
}

/// Safe Outer-Gate Equivalence Class (`C_k`): clusters ONLY true `OuterGated` pre-routing / global
/// unauthenticated walls and NEVER clusters authenticated `403` handler denials across routes.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OuterGateEquivalenceClass {
    pub class_id: String,
    pub origin: String,
    pub credential_class: String,
    pub status: u16,
    pub response_skeleton_hash: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub member_operations: BTreeSet<FiveDimOperationKey>,
    #[serde(default)]
    pub evaluated_defended_count: u32,
    #[serde(default)]
    pub breakthrough_observed: bool,
}

impl OuterGateEquivalenceClass {
    /// Strict safety predicate: authenticated `403` responses are NEVER clustered across routes!
    pub fn can_cluster_observation(
        obs: &EndpointObservation,
        matches_canary: bool,
        has_www_authenticate: bool,
        unauth_cluster_distinct_routes: usize,
    ) -> bool {
        if !obs.on_wire || obs.signal == EndpointSignal::Soft404 {
            return false;
        }
        let Some(status) = obs.status else {
            return false;
        };
        let is_authenticated = !is_synthetic_role(&obs.role);
        // Hard invariant: NEVER cluster authenticated 403 responses across routes!
        if status == 403 && is_authenticated {
            return false;
        }
        if matches_canary || obs.signal == EndpointSignal::WafBlock || has_www_authenticate {
            return true;
        }
        let is_unauth_auth_missing = !is_authenticated
            && (status == 401 || ((200..300).contains(&status) && obs.response_envelope_deny_hint));
        is_unauth_auth_missing && unauth_cluster_distinct_routes >= 3
    }
}
