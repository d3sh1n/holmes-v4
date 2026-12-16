use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::hypergraph::{
    PenetrationDepth, extract_graphql_first_selection_field, percent_decode_lossy,
    sanitize_operation_atom,
};
use super::target::ActorRole;
use crate::{Result, ensure, valid_hash, valid_text};

/// Coarse outcome of one request to an endpoint, as the runtime saw it.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndpointSignal {
    /// 2xx/3xx.
    Allowed,
    /// 401/403.
    AuthWall,
    /// 404/410.
    NotFound,
    /// Any other 4xx.
    ClientError,
    /// 5xx.
    ServerError,
    /// 200 with an SPA catch-all HTML shell (not a real endpoint response).
    Soft404,
    /// Uniform 5xx application fault baseline across >=3 distinct paths (`#94` Item 9).
    Soft500,
    /// WAF / rate-limit block page.
    WafBlock,
    /// Never sent: scope, policy, or an operator ban refused it.
    Denied,
    /// Never sent in batch: interactive `RiskTier::Approve` gate required (`#94` Item 3).
    NeedsApproval,
    /// No HTTP status (connection error, timeout).
    #[default]
    TransportError,
    /// Known from a route list or bundle but never requested.
    Discovered,
}

impl EndpointSignal {
    pub fn classify(status: Option<u16>, waf_blocked: bool, soft_404: bool) -> Self {
        if waf_blocked {
            return Self::WafBlock;
        }
        if soft_404 {
            return Self::Soft404;
        }
        match status {
            None => Self::TransportError,
            Some(401 | 403) => Self::AuthWall,
            Some(404 | 410) => Self::NotFound,
            Some(s) if (200..400).contains(&s) => Self::Allowed,
            Some(s) if (500..600).contains(&s) => Self::ServerError,
            Some(_) => Self::ClientError,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeVerdict {
    BusinessSuccess,
    BusinessDenied,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationSource {
    PhysicalAnchor,
    CanaryBlacklist,
    System1Advisory,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OriginEnvelopeCalibration {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub denied_codes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub success_codes: BTreeMap<String, CalibrationSource>,
}

/// Validate a bounded RFC 6901 JSON Pointer (`1..=64` bytes, starts with `'/'`, depth `1..=6`).
pub fn validate_bounded_json_pointer(pointer: &str) -> Result<()> {
    ensure(
        !pointer.is_empty() && pointer.len() <= 64 && pointer.starts_with('/'),
        "JSON pointer must start with '/' and be 1..=64 bytes",
    )?;
    let segments: Vec<&str> = pointer[1..].split('/').collect();
    ensure(
        !segments.is_empty() && segments.len() <= 6 && segments.iter().all(|s| !s.is_empty()),
        "JSON pointer must have between 1 and 6 non-empty path segments",
    )?;
    let bytes = pointer.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'~' {
            ensure(
                idx + 1 < bytes.len() && matches!(bytes[idx + 1], b'0' | b'1'),
                "JSON pointer contains invalid RFC 6901 '~' escape (expected ~0 or ~1)",
            )?;
            idx += 2;
        } else {
            idx += 1;
        }
    }
    Ok(())
}

/// Per-origin protocol operation extraction rule (`WP8` `B1-Core`).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperationExtractorRule {
    Header { name: String },
    QueryParam { name: String },
    JsonPointer { pointer: String },
}

impl OperationExtractorRule {
    pub fn is_forbidden_auth_header(name: &str) -> bool {
        matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "authorization" | "cookie" | "set-cookie" | "proxy-authorization" | "x-api-key"
        )
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Header { name } => {
                let t = name.trim();
                ensure(
                    !t.is_empty()
                        && t.len() <= 64
                        && t.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                    "operation extractor header name must be 1..=64 ASCII [A-Za-z0-9_-] bytes",
                )?;
                ensure(
                    !Self::is_forbidden_auth_header(t),
                    format!(
                        "header '{t}' is a credential/authentication header and cannot be used as an operation extractor"
                    ),
                )?;
            }
            Self::QueryParam { name } => {
                let t = name.trim();
                ensure(
                    !t.is_empty()
                        && t.len() <= 64
                        && !t.chars().any(|c| {
                            c.is_whitespace()
                                || c.is_control()
                                || matches!(c, '&' | '=' | '?' | '#')
                        }),
                    "operation extractor query parameter name must be 1..=64 valid bytes",
                )?;
            }
            Self::JsonPointer { pointer } => {
                validate_bounded_json_pointer(pointer)?;
            }
        }
        Ok(())
    }
}

/// Calibrated per-origin RPC/action & response business-code extractors (`WP8` `B1-Core`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OriginProtocolExtractors {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operation_extractors: Vec<OperationExtractorRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_pointer: Option<String>,
}

impl OriginProtocolExtractors {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.operation_extractors.len() <= 4,
            "origin protocol operation_extractors cannot exceed 4 rules",
        )?;
        for rule in &self.operation_extractors {
            rule.validate()?;
        }
        if let Some(ref ptr) = self.code_pointer {
            validate_bounded_json_pointer(ptr)?;
        }
        ensure(
            !self.operation_extractors.is_empty() || self.code_pointer.is_some(),
            "origin protocol extractors must specify at least one operation_extractor or code_pointer",
        )?;
        Ok(())
    }
}

/// One request's worth of endpoint evidence, folded into the coverage ledger.
///
/// `role` is who the request ran as (`none`, `verifier`, `proxy`, or a credential-vault
/// profile such as `user_a`); `vector` separates the things worth testing separately
/// on the same path (an id-bearing query parameter, or a GraphQL operation).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointObservation {
    pub method: String,
    /// `scheme://host[:port]`.
    pub origin: String,
    /// Request path without query.
    pub path: String,
    /// `path` with object identifiers collapsed to `{id}`.
    pub path_template: String,
    /// Sub-route operation discriminator (`"*"`, `"act:<val>"`, `"gql:<op>"`, `"rpc:<method>"`).
    #[serde(
        default = "EndpointObservation::default_operation",
        skip_serializing_if = "EndpointObservation::is_default_operation"
    )]
    pub operation: String,
    pub role: String,
    /// `""`, `param:<name>`, or `op:<graphql operation>`.
    pub vector: String,
    pub status: Option<u16>,
    pub signal: EndpointSignal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub body_len: u64,
    pub actor: ActorRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    /// True when the runtime saw the exchange on the wire; false when a script
    /// self-reported it (such evidence is a claim, never proof).
    pub on_wire: bool,
    pub observed_at_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub req_header_names: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub req_body_keys: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub response_envelope_deny_hint: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_verdict: Option<EnvelopeVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_code: Option<String>,
    /// True when the runtime observed an explicit perimeter ban/rate-limit signature
    /// (including SSE ban frames) in the HTTP response body or headers (`v4.6.3`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub explicit_ban_signature: bool,
}

impl EndpointObservation {
    pub fn validate(&self) -> Result<()> {
        // `"*"` is the placeholder for a route that is known but never requested.
        let placeholder = self.method == EndpointCoverageNode::DISCOVERED_METHOD;
        ensure(
            placeholder
                || matches!(
                    self.method.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                ),
            "endpoint observation method is unsupported",
        )?;
        ensure(
            !placeholder
                || (self.signal == EndpointSignal::Discovered
                    && self.status.is_none()
                    && !self.on_wire
                    && self.req_header_names.is_empty()
                    && self.req_body_keys.is_empty()
                    && !self.response_envelope_deny_hint
                    && self.envelope_verdict.is_none()
                    && self.business_code.is_none()
                    && !self.explicit_ban_signature),
            "the '*' method is reserved for discovered-but-unrequested routes",
        )?;
        ensure(
            self.business_code
                .as_ref()
                .is_none_or(|c| !c.is_empty() && c.len() <= 64),
            "endpoint observation business_code must be 1..=64 bytes when set",
        )?;
        ensure(
            self.req_header_names.len() <= 64
                && self
                    .req_header_names
                    .iter()
                    .all(|h| !h.is_empty() && h.len() <= 128),
            "endpoint observation req_header_names exceeds bounds",
        )?;
        ensure(
            self.req_body_keys.len() <= 64
                && self
                    .req_body_keys
                    .iter()
                    .all(|k| !k.is_empty() && k.len() <= 128),
            "endpoint observation req_body_keys exceeds bounds",
        )?;
        ensure(
            self.signal != EndpointSignal::Discovered || (self.status.is_none() && !self.on_wire),
            "discovered endpoint observations must not carry HTTP status or on_wire=true",
        )?;
        ensure(
            self.path.starts_with('/') && self.path.len() <= 512,
            "endpoint observation path must be absolute and <= 512 bytes",
        )?;
        ensure(
            !self.path_template.is_empty() && self.path_template.len() <= 512,
            "endpoint observation path_template is invalid",
        )?;
        let origin = Url::parse(&self.origin)
            .map_err(|_| crate::Error::Denied("endpoint observation origin is invalid".into()))?;
        ensure(
            matches!(origin.scheme(), "http" | "https") && origin.host_str().is_some(),
            "endpoint observation origin must be a bare http(s) origin",
        )?;
        ensure(
            valid_text(&self.role, 64) && self.vector.len() <= 128 && self.operation.len() <= 128,
            "endpoint observation role, vector, or operation is invalid",
        )?;
        ensure(
            self.status.is_none_or(|s| s <= 599),
            "endpoint observation status is out of range",
        )?;
        if let Some(ct) = &self.content_type {
            ensure(
                ct.len() <= 128,
                "endpoint observation content_type is too long",
            )?;
        }
        if let Some(hash) = &self.artifact_hash {
            ensure(
                valid_hash(hash),
                "endpoint observation artifact hash is malformed",
            )?;
        }
        if let Some(ref aid) = self.attempt_id {
            ensure(
                crate::valid_id(aid),
                "endpoint observation attempt_id is invalid",
            )?;
        }
        Ok(())
    }

    pub const DEFAULT_OPERATION: &'static str = "*";

    pub fn default_operation() -> String {
        Self::DEFAULT_OPERATION.to_string()
    }

    pub fn is_default_operation(op: &str) -> bool {
        let trimmed = op.trim();
        trimmed.is_empty() || trimmed == Self::DEFAULT_OPERATION
    }

    /// Unified `op:*` vector namespace resolver (`WP8` `14.2`):
    /// preserves `op:rpc:*`, `op:act:*`, `op:hdr:*`, and `op:gql:*`, mapping only bare legacy
    /// `op:GetUser` / `op:mutation updateUser` into `gql:<atom>`.
    pub fn operation_from_vector(raw: &str) -> String {
        let trimmed = raw.trim();
        let Some(after_op) = trimmed.strip_prefix("op:") else {
            return Self::DEFAULT_OPERATION.to_string();
        };
        let body = after_op.trim();
        if body.is_empty() || body.eq_ignore_ascii_case("anonymous") || body == "__overflow__" {
            return Self::DEFAULT_OPERATION.to_string();
        }
        for ns in ["rpc:", "act:", "hdr:", "gql:"] {
            if let Some(rest) = body.strip_prefix(ns) {
                let atom = if ns == "gql:" {
                    rest.split_whitespace().last().unwrap_or(rest).trim()
                } else {
                    rest.trim()
                };
                if !atom.is_empty()
                    && !atom.eq_ignore_ascii_case("anonymous")
                    && let Some(san) = sanitize_operation_atom(atom)
                {
                    return format!("{ns}{san}");
                }
                return Self::DEFAULT_OPERATION.to_string();
            }
        }
        let cleaned = body.split_whitespace().last().unwrap_or(body).trim();
        if !cleaned.is_empty()
            && !cleaned.eq_ignore_ascii_case("anonymous")
            && let Some(san) = sanitize_operation_atom(cleaned)
        {
            return format!("gql:{san}");
        }
        Self::DEFAULT_OPERATION.to_string()
    }

    pub fn effective_operation(&self) -> String {
        let trimmed = self.operation.trim();
        if !trimmed.is_empty() && trimmed != Self::DEFAULT_OPERATION {
            return trimmed.to_string();
        }
        let from_vec = Self::operation_from_vector(&self.vector);
        if from_vec != Self::DEFAULT_OPERATION {
            return from_vec;
        }
        Self::DEFAULT_OPERATION.to_string()
    }

    /// Extract canonical 5-D `operation` discriminator from HTTP method, URL/path, and optional body preview.
    pub fn extract_operation(
        method: &str,
        url_or_path: &str,
        body_preview: Option<&str>,
    ) -> String {
        Self::extract_operation_with_spec(method, url_or_path, None, body_preview, None)
    }

    /// Extract canonical 5-D `operation` discriminator using verified `OriginProtocolExtractors`
    /// and built-in RPC header / gRPC / Query / GraphQL / JSON-RPC pipelines (`WP8` `14.2`).
    pub fn extract_operation_with_spec(
        _method: &str,
        url_or_path: &str,
        req_headers: Option<&BTreeMap<String, String>>,
        body_preview: Option<&str>,
        spec: Option<&OriginProtocolExtractors>,
    ) -> String {
        let raw_target = url_or_path.trim();
        let no_frag = raw_target
            .split_once('#')
            .map(|(head, _)| head)
            .unwrap_or(raw_target);
        let (path_str, query_opt): (String, Option<String>) = if (no_frag.starts_with("http://")
            || no_frag.starts_with("https://"))
            && let Ok(parsed) = Url::parse(no_frag)
        {
            (
                parsed.path().to_string(),
                parsed.query().map(ToOwned::to_owned),
            )
        } else if let Some((p, q)) = no_frag.split_once('?') {
            (p.to_string(), Some(q.to_string()))
        } else {
            (no_frag.to_string(), None)
        };

        let parsed_json_obj = body_preview.and_then(|b| {
            let trimmed = b.trim();
            if trimmed.starts_with('{') && trimmed.len() <= 512 * 1024 {
                serde_json::from_str::<serde_json::Value>(trimmed).ok()
            } else {
                None
            }
        });

        let lookup_header = |want: &str| -> Option<&str> {
            let hdrs = req_headers?;
            hdrs.iter()
                .find(|(k, _)| k.trim().eq_ignore_ascii_case(want))
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty())
        };

        // 0. Verified per-origin `spec.operation_extractors` in deterministic slice order.
        if let Some(ext_spec) = spec {
            for rule in &ext_spec.operation_extractors {
                match rule {
                    OperationExtractorRule::Header { name } => {
                        let want = name.trim();
                        if !OperationExtractorRule::is_forbidden_auth_header(want)
                            && let Some(raw_val) = lookup_header(want)
                        {
                            let unquoted = raw_val.trim_matches(['"', '\'']);
                            if let Some(san) = sanitize_operation_atom(unquoted) {
                                return format!("hdr:{san}");
                            }
                        }
                    }
                    OperationExtractorRule::QueryParam { name } => {
                        let want = name.trim();
                        if let Some(ref query) = query_opt {
                            for pair in query.split('&') {
                                let Some((raw_k, raw_v)) = pair.split_once('=') else {
                                    continue;
                                };
                                let k = percent_decode_lossy(raw_k);
                                if k.trim().eq_ignore_ascii_case(want) {
                                    let decoded_v = percent_decode_lossy(raw_v);
                                    if let Some(san) = sanitize_operation_atom(&decoded_v) {
                                        return format!("act:{san}");
                                    }
                                }
                            }
                        }
                    }
                    OperationExtractorRule::JsonPointer { pointer } => {
                        if let Some(ref root) = parsed_json_obj
                            && let Some(val) = root.pointer(pointer)
                            && let Some(s) = val.as_str()
                            && let Some(san) = sanitize_operation_atom(s)
                        {
                            return format!("rpc:{san}");
                        }
                    }
                }
            }
        }

        // 1. Built-in standard RPC headers (`x-amz-target`, `x-rpc-method`, `x-action`, `soapaction`)
        //    plus `content-type: application/grpc*` path `Service/Method`.
        for std_hdr in ["x-amz-target", "x-rpc-method", "x-action", "soapaction"] {
            if let Some(raw_val) = lookup_header(std_hdr) {
                let unquoted = raw_val.trim_matches(['"', '\'']).trim();
                let cleaned = if std_hdr == "soapaction"
                    && (unquoted.starts_with("http://") || unquoted.starts_with("https://"))
                    && let Ok(u) = Url::parse(unquoted)
                {
                    u.path().trim_matches('/').to_string()
                } else {
                    unquoted.to_string()
                };
                if let Some(san) = sanitize_operation_atom(&cleaned) {
                    return format!("hdr:{san}");
                }
            }
        }
        if let Some(ct) = lookup_header("content-type") {
            let ct_lc = ct.to_ascii_lowercase();
            if ct_lc.starts_with("application/grpc") {
                let segs: Vec<&str> = path_str.split('/').filter(|s| !s.is_empty()).collect();
                if segs.len() >= 2 {
                    let svc_method = format!("{}/{}", segs[segs.len() - 2], segs[segs.len() - 1]);
                    if let Some(san) = sanitize_operation_atom(&svc_method) {
                        return format!("rpc:{san}");
                    }
                }
            }
        }

        // 2. URL/path query discriminator: `action`, `op`, `cmd`, or `method`.
        if let Some(ref query) = query_opt {
            for pair in query.split('&') {
                let Some((raw_k, raw_v)) = pair.split_once('=') else {
                    continue;
                };
                let k = percent_decode_lossy(raw_k);
                if matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "action" | "op" | "cmd" | "method"
                ) {
                    let decoded_v = percent_decode_lossy(raw_v);
                    if let Some(san) = sanitize_operation_atom(&decoded_v) {
                        return format!("act:{san}");
                    }
                }
            }
        }

        let path_lc = path_str.to_ascii_lowercase();
        let path_is_graphql = path_lc.contains("graphql");

        // 3. GraphQL operation extraction (`operationName` or first top-level selection field).
        if let Some(serde_json::Value::Object(ref map)) = parsed_json_obj {
            let op_name = map
                .get("operationName")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("null"));
            let gql_query_str = map.get("query").and_then(|v| v.as_str());
            let parsed_root_field = gql_query_str.and_then(extract_graphql_first_selection_field);

            if path_is_graphql || parsed_root_field.is_some() {
                if let Some(name) = op_name
                    && let Some(san) = sanitize_operation_atom(name)
                {
                    return format!("gql:{san}");
                }
                if let Some(field) = parsed_root_field
                    && let Some(san) = sanitize_operation_atom(&field)
                {
                    return format!("gql:{san}");
                }
            }
        } else if path_is_graphql {
            if let Some(raw_body) = body_preview
                && let Some(field) = extract_graphql_first_selection_field(raw_body)
                && let Some(san) = sanitize_operation_atom(&field)
            {
                return format!("gql:{san}");
            }
            if let Some(ref query) = query_opt {
                let mut gql_op_param: Option<String> = None;
                let mut gql_query_param: Option<String> = None;
                for pair in query.split('&') {
                    if let Some((rk, rv)) = pair.split_once('=') {
                        let k = percent_decode_lossy(rk);
                        if k.trim().eq_ignore_ascii_case("operationname") {
                            gql_op_param = Some(percent_decode_lossy(rv));
                        } else if k.trim().eq_ignore_ascii_case("query") {
                            gql_query_param = Some(percent_decode_lossy(rv));
                        }
                    }
                }
                if let Some(op_p) = gql_op_param
                    && !op_p.trim().eq_ignore_ascii_case("null")
                    && let Some(san) = sanitize_operation_atom(&op_p)
                {
                    return format!("gql:{san}");
                }
                if let Some(q_p) = gql_query_param
                    && let Some(field) = extract_graphql_first_selection_field(&q_p)
                    && let Some(san) = sanitize_operation_atom(&field)
                {
                    return format!("gql:{san}");
                }
            }
        }

        // 4. JSON-RPC or `/rpc` / `/gateway` method/action extraction.
        if let Some(serde_json::Value::Object(ref map)) = parsed_json_obj {
            let has_jsonrpc = map.contains_key("jsonrpc");
            let is_rpc_or_gateway_path = path_lc
                .split('/')
                .any(|seg| matches!(seg, "rpc" | "jsonrpc" | "gateway"))
                || path_lc.contains("/rpc")
                || path_lc.contains("/gateway");
            if has_jsonrpc || is_rpc_or_gateway_path {
                for key in ["method", "action"] {
                    if let Some(val) = map.get(key).and_then(|v| v.as_str())
                        && let Some(san) = sanitize_operation_atom(val)
                    {
                        return format!("rpc:{san}");
                    }
                }
            }
        }

        Self::DEFAULT_OPERATION.to_string()
    }

    /// Classify 5-D `PenetrationDepth` for a single observation, strictly evaluating
    /// `Soft404` and `response_envelope_deny_hint` BEFORE `2xx` business success.
    pub fn classify_penetration_depth(
        &self,
        is_origin_fault: bool,
        matches_canary: bool,
        has_www_authenticate: bool,
        in_unauth_401_cluster: bool,
    ) -> PenetrationDepth {
        if !self.on_wire
            || self.status.is_none()
            || matches!(
                self.signal,
                EndpointSignal::Discovered
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::TransportError
            )
        {
            return PenetrationDepth::Unprobed;
        }
        let status = self.status.unwrap_or(0);
        // 1. Always evaluate Soft404 FIRST: SPA catch-all shells NEVER advance to HandlerReached.
        if self.signal == EndpointSignal::Soft404 {
            return PenetrationDepth::OuterGated;
        }
        let is_authenticated = !is_synthetic_role(&self.role);
        let is_auth_403 = status == 403 && is_authenticated;
        // 2. OuterGated: Canary-matching pre-routing denials, WafBlock / WWW-Authenticate,
        //    >=3-route unauthenticated 401 / auth-missing envelope cluster, redirects/429,
        //    uniform origin fault baseline, or unauthenticated 401. Authenticated 403 is excluded!
        if !is_auth_403
            && (matches_canary
                || self.signal == EndpointSignal::WafBlock
                || has_www_authenticate
                || in_unauth_401_cluster
                || self.signal == EndpointSignal::Soft500
                || is_origin_fault
                || status == 429
                || (300..400).contains(&status)
                || (status == 401 && !is_authenticated))
        {
            return PenetrationDepth::OuterGated;
        }
        // 3. Evaluate response_envelope_deny_hint BEFORE 2xx business success!
        //    If it did not match Canary and is not in a >=3-route unauthenticated auth-missing
        //    envelope cluster, it is a route-specific handler-level business/authz denial.
        if (200..300).contains(&status) && self.response_envelope_deny_hint {
            return PenetrationDepth::HandlerReached;
        }
        // 4. SchemaRejected: non-OuterGated 400 / 422 application parameter/schema rejection.
        if matches!(status, 400 | 422) {
            return PenetrationDepth::SchemaRejected;
        }
        // 5. Real business 2xx or route-specific handler-level denial (authenticated 403, CSRF 403, 409, etc.).
        if (200..300).contains(&status)
            || status == 403
            || status == 401
            || status == 409
            || (500..600).contains(&status)
        {
            return PenetrationDepth::HandlerReached;
        }
        // Fallback for 404/405/410/other 4xx: pre-routing outer rejection unless concrete {id} object route.
        if matches!(status, 404 | 410) && is_authenticated && self.path != self.path_template {
            return PenetrationDepth::HandlerReached;
        }
        PenetrationDepth::OuterGated
    }

    pub fn effective_envelope_verdict(&self) -> EnvelopeVerdict {
        if let Some(v) = self.envelope_verdict {
            v
        } else if self.response_envelope_deny_hint {
            EnvelopeVerdict::BusinessDenied
        } else {
            EnvelopeVerdict::BusinessSuccess
        }
    }

    /// Physical structural JSON response envelope classifier (zero natural-language prose guessing).
    pub fn classify_envelope_physical(
        status: u16,
        content_type: Option<&str>,
        body: &[u8],
    ) -> (EnvelopeVerdict, Option<String>) {
        Self::classify_envelope_physical_with_code_pointer(status, content_type, body, None)
    }

    /// Protocol-spec-aware response envelope classifier (`WP8` `14.2`): extracts `business_code`
    /// via `spec.code_pointer` first (falling back to top-level code keys), runs the deterministic
    /// physical classifier, and applies `OriginEnvelopeCalibration` (`denied_codes` / `success_codes`)
    /// while strictly preserving the 3-state `EnvelopeVerdict`.
    pub fn classify_envelope_with_spec(
        status: u16,
        content_type: Option<&str>,
        body: &[u8],
        spec: Option<&OriginProtocolExtractors>,
        calibration: Option<&OriginEnvelopeCalibration>,
    ) -> (EnvelopeVerdict, Option<String>) {
        let code_ptr = spec.and_then(|s| s.code_pointer.as_deref());
        let (mut verdict, business_code) = Self::classify_envelope_physical_with_code_pointer(
            status,
            content_type,
            body,
            code_ptr,
        );
        if let Some(ref code) = business_code
            && let Some(cal) = calibration
        {
            if cal.denied_codes.contains(code) {
                verdict = EnvelopeVerdict::BusinessDenied;
            } else if verdict == EnvelopeVerdict::Ambiguous && cal.success_codes.contains_key(code)
            {
                verdict = EnvelopeVerdict::BusinessSuccess;
            }
        }
        (verdict, business_code)
    }

    fn extract_scalar_business_code(val: &serde_json::Value) -> Option<(Option<i64>, String)> {
        if let Some(n) = val.as_i64() {
            Some((Some(n), n.to_string()))
        } else if let Some(u) = val.as_u64() {
            Some((i64::try_from(u).ok(), u.to_string()))
        } else if let Some(s) = val.as_str() {
            let t = s.trim();
            if !t.is_empty() && t.len() <= 64 {
                Some((t.parse::<i64>().ok(), t.to_string()))
            } else {
                None
            }
        } else {
            None
        }
    }

    fn classify_envelope_physical_with_code_pointer(
        status: u16,
        content_type: Option<&str>,
        body: &[u8],
        code_pointer: Option<&str>,
    ) -> (EnvelopeVerdict, Option<String>) {
        const CODE_KEYS: [&str; 9] = [
            "code",
            "errno",
            "errcode",
            "errCode",
            "error_code",
            "status_code",
            "ret",
            "retCode",
            "return_code",
        ];
        const POSITIVE_PAYLOAD_KEYS: [&str; 10] = [
            "data",
            "result",
            "items",
            "list",
            "rows",
            "records",
            "user",
            "token",
            "access_token",
            "payload",
        ];
        const ERROR_KEYS: [&str; 4] = ["error", "err_msg", "errmsg", "errors"];
        const ENVELOPE_META_KEYS: [&str; 13] = [
            "code",
            "errno",
            "errcode",
            "errCode",
            "error_code",
            "status_code",
            "ret",
            "retCode",
            "return_code",
            "status",
            "msg",
            "message",
            "detail",
        ];

        if !(200..300).contains(&status) {
            return (EnvelopeVerdict::BusinessDenied, None);
        }
        let clean = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
        let trimmed = clean.trim_ascii();
        if trimmed.is_empty() || trimmed.len() > 512 * 1024 {
            return (EnvelopeVerdict::BusinessSuccess, None);
        }
        let ct_is_json = content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
        if !ct_is_json && !trimmed.starts_with(b"{") {
            return (EnvelopeVerdict::BusinessSuccess, None);
        }
        let Ok(root_val) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
            return (EnvelopeVerdict::BusinessSuccess, None);
        };
        let Some(map) = root_val.as_object() else {
            return (EnvelopeVerdict::BusinessSuccess, None);
        };

        let mut raw_code_i64: Option<i64> = None;
        let mut business_code: Option<String> = None;
        if let Some(ptr) = code_pointer
            && let Some(val) = root_val.pointer(ptr)
            && let Some((parsed_i64, code_str)) = Self::extract_scalar_business_code(val)
        {
            raw_code_i64 = parsed_i64;
            business_code = Some(code_str);
        }
        if business_code.is_none() {
            for key in CODE_KEYS {
                let Some(val) = map.get(key) else {
                    continue;
                };
                if let Some((parsed_i64, code_str)) = Self::extract_scalar_business_code(val) {
                    raw_code_i64 = parsed_i64;
                    business_code = Some(code_str);
                    break;
                }
            }
        }

        if business_code.is_none() {
            for fallback_ptr in [
                "/errors/0/extensions/code",
                "/error/code",
                "/error/errno",
                "/status/code",
            ] {
                if let Some(val) = root_val.pointer(fallback_ptr)
                    && let Some((parsed_i64, code_str)) = Self::extract_scalar_business_code(val)
                {
                    raw_code_i64 = parsed_i64;
                    business_code = Some(code_str);
                    break;
                }
            }
        }

        // 0. Non-zero gRPC-Web / custom JSON trailer `grpc_status` / `grpcStatus`.
        for grpc_key in ["grpc_status", "grpcStatus"] {
            if let Some(val) = map.get(grpc_key)
                && let Some((parsed_i64, code_str)) = Self::extract_scalar_business_code(val)
                && parsed_i64 != Some(0)
                && code_str != "0"
            {
                return (
                    EnvelopeVerdict::BusinessDenied,
                    business_code.or(Some(code_str)),
                );
            }
        }

        // 1. Explicit boolean denial.
        for bool_key in ["ok", "success", "authorized", "status"] {
            if map.get(bool_key) == Some(&serde_json::Value::Bool(false)) {
                return (EnvelopeVerdict::BusinessDenied, business_code);
            }
        }

        // 2. Explicit structural `status` denial token.
        if let Some(s) = map.get("status").and_then(|v| v.as_str()) {
            let lc = s.trim().to_ascii_lowercase();
            if matches!(
                lc.as_str(),
                "error"
                    | "fail"
                    | "failed"
                    | "denied"
                    | "forbidden"
                    | "unauthorized"
                    | "unauthenticated"
                    | "permission_denied"
                    | "access_denied"
            ) {
                return (EnvelopeVerdict::BusinessDenied, business_code);
            }
        }

        // 3. Explicit negative or HTTP-error numeric/string code (`< 0`, `400..=599`, `4000..=5999`,
        //    `40000..=59999`, or structural deny token — `WS1.4`).
        if let Some(n) = raw_code_i64
            && (n < 0
                || (400..=599).contains(&n)
                || (4_000..=5_999).contains(&n)
                || (40_000..=59_999).contains(&n))
        {
            return (EnvelopeVerdict::BusinessDenied, business_code);
        }
        if let Some(ref code_str) = business_code {
            let lc = code_str.to_ascii_lowercase();
            if matches!(
                lc.as_str(),
                "error"
                    | "fail"
                    | "failed"
                    | "denied"
                    | "forbidden"
                    | "unauthorized"
                    | "unauthenticated"
                    | "permission_denied"
                    | "access_denied"
                    | "not_authorized"
            ) {
                return (EnvelopeVerdict::BusinessDenied, business_code);
            }
        }

        let has_positive_payload = POSITIVE_PAYLOAD_KEYS
            .iter()
            .any(|k| map.get(*k).is_some_and(|v| !v.is_null()));

        // 4. Dedicated error keys non-null & non-empty without positive non-null payload.
        let has_dedicated_error = ERROR_KEYS.iter().any(|k| {
            map.get(*k).is_some_and(|v| match v {
                serde_json::Value::Null | serde_json::Value::Bool(false) => false,
                serde_json::Value::Bool(true) => true,
                serde_json::Value::Number(n) => n.as_i64() != Some(0) && n.as_u64() != Some(0),
                serde_json::Value::String(s) => !s.trim().is_empty(),
                serde_json::Value::Array(a) => !a.is_empty(),
                serde_json::Value::Object(o) => !o.is_empty(),
            })
        });
        if has_dedicated_error && !has_positive_payload {
            return (EnvelopeVerdict::BusinessDenied, business_code);
        }

        // 5. Explicit boolean success.
        for bool_key in ["ok", "success", "authorized"] {
            if map.get(bool_key) == Some(&serde_json::Value::Bool(true)) {
                return (EnvelopeVerdict::BusinessSuccess, business_code);
            }
        }

        // 6. Standard success code (`0 | 200 | 201 | 204` or `"0" | "200" | "201" | "204" | "ok" | "success" | "0000" | "00000"`).
        let is_standard_success_code = raw_code_i64
            .is_some_and(|n| matches!(n, 0 | 200 | 201 | 204))
            || business_code.as_deref().is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "0" | "200" | "201" | "204" | "ok" | "success" | "0000" | "00000"
                )
            });
        if is_standard_success_code {
            return (EnvelopeVerdict::BusinessSuccess, business_code);
        }

        // 7. Any other custom positive/alphanumeric business code (`code: 1`, `code: 10000`, `"S0000"`) -> Ambiguous.
        if business_code.is_some() {
            return (EnvelopeVerdict::Ambiguous, business_code);
        }

        // 8. No `code` and no `ok`/`success`/`authorized`:
        //    - Explicit `status: true | "ok" | "success"` -> BusinessSuccess.
        if let Some(st_val) = map.get("status")
            && (st_val == &serde_json::Value::Bool(true)
                || st_val.as_str().is_some_and(|s| {
                    matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "ok" | "success" | "200" | "0"
                    )
                }))
        {
            return (EnvelopeVerdict::BusinessSuccess, None);
        }
        //    - Empty JSON object `{}` or positive payload or any non-envelope domain key -> BusinessSuccess.
        if map.is_empty() || has_positive_payload {
            return (EnvelopeVerdict::BusinessSuccess, None);
        }
        let has_domain_key = map.keys().any(|k| {
            !ENVELOPE_META_KEYS.contains(&k.as_str())
                && !POSITIVE_PAYLOAD_KEYS.contains(&k.as_str())
                && !ERROR_KEYS.contains(&k.as_str())
        });
        if has_domain_key {
            return (EnvelopeVerdict::BusinessSuccess, None);
        }

        //    - Neutral prose-only envelope (`{"msg": "..."}`, `{"message": "..."}`, `{"detail": "..."}`, or with null `data`) -> Ambiguous.
        (EnvelopeVerdict::Ambiguous, None)
    }

    /// Detect application-level denial envelopes masked inside `2xx` JSON responses (`#106` FN2).
    pub fn detect_response_envelope_deny_hint(
        status: u16,
        content_type: Option<&str>,
        body: &[u8],
    ) -> bool {
        (200..300).contains(&status)
            && matches!(
                Self::classify_envelope_physical(status, content_type, body).0,
                EnvelopeVerdict::BusinessDenied
            )
    }

    /// Extract up to 32 sorted top-level JSON object keys from a request body (`#106`).
    pub fn extract_json_body_keys(body: Option<&str>) -> BTreeSet<String> {
        let Some(raw) = body else {
            return BTreeSet::new();
        };
        let trimmed = raw.trim();
        if !trimmed.starts_with('{') || trimmed.len() > 512 * 1024 {
            return BTreeSet::new();
        }
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return BTreeSet::new();
        };
        let sorted: BTreeSet<String> = map
            .keys()
            .filter(|k| !k.is_empty() && k.len() <= 128)
            .cloned()
            .collect();
        sorted.into_iter().take(32).collect()
    }

    /// Return lowercased custom/anti-CSRF request headers excluding standard transport, browser,
    /// and primary authentication headers (`#106` FN1 parity gate).
    pub fn non_credential_custom_headers(&self) -> BTreeSet<String> {
        self.req_header_names
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|lc| {
                !lc.is_empty()
                    && !matches!(
                        lc.as_str(),
                        "host"
                            | "user-agent"
                            | "accept"
                            | "accept-encoding"
                            | "accept-language"
                            | "connection"
                            | "content-length"
                            | "content-type"
                            | "cache-control"
                            | "pragma"
                            | "upgrade-insecure-requests"
                            | "sec-fetch-dest"
                            | "sec-fetch-mode"
                            | "sec-fetch-site"
                            | "sec-fetch-user"
                            | "sec-ch-ua"
                            | "sec-ch-ua-mobile"
                            | "sec-ch-ua-platform"
                            | "origin"
                            | "referer"
                            | "authorization"
                            | "cookie"
                            | "proxy-authorization"
                    )
            })
            .collect()
    }
}

/// Outcome of every request made to one endpoint vector under one role.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointRoleOutcome {
    pub status: Option<u16>,
    pub signal: EndpointSignal,
    /// False while every request for this role was self-reported by a script.
    pub on_wire: bool,
    pub request_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
    #[serde(default)]
    pub first_seen_revision: u64,
    pub last_seen_revision: u64,
    pub last_seen_at_ms: u64,
    #[serde(default)]
    pub last_body_len: u64,
    /// Consecutive requests on this `(method, vector, role)` returning the same status
    /// and near-identical body length (`<= 4` bytes delta).
    #[serde(default)]
    pub same_outcome_streak: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_business_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_content_type: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub last_envelope_deny_hint: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_physical_verdict: Option<EnvelopeVerdict>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointVectorCoverage {
    /// `""` is the plain path; other keys are `param:<name>` or `op:<operation>`.
    pub roles: BTreeMap<String, EndpointRoleOutcome>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointMethodCoverage {
    pub vectors: BTreeMap<String, EndpointVectorCoverage>,
    pub request_count: u32,
    pub last_status: Option<u16>,
    /// Distinct status codes seen, capped.
    pub statuses: Vec<u16>,
    /// True when confirmed via non-canary differential probe, OpenAPI/Sitemap schema, or traffic import (`v4.2.2` `P4.1`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub static_confirmed: bool,
}

/// Coverage of one `origin + path_template`, with methods as children and a
/// role matrix per vector. The planner reads it to see what has never been
/// requested and what has only been exercised under a single identity.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EndpointCoverageNode {
    pub key: String,
    pub origin: String,
    /// All in-scope origins associated with this `path_template` when aggregated (`#87`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
    pub path_template: String,
    pub first_seen_revision: u64,
    pub last_seen_revision: u64,
    /// `"*"` holds routes that are only known from a bundle or route list.
    pub methods: BTreeMap<String, EndpointMethodCoverage>,
    /// `runtime`, `proxy`, `script`, `discovered`.
    pub provenance: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub intent_ids: BTreeSet<String>,
    /// Ledger revisions of `EndpointsObserved` discovery batches that registered `Discovered`
    /// entries on this node (`#89`). Companion aggregation only pairs nodes sharing a discovery
    /// batch on a compatible host family, never collapsing unrelated hosts across a Case.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub discovery_revisions: BTreeSet<u64>,
    pub denied_attempts: u32,
}

impl EndpointCoverageNode {
    /// Method `"*"` marks a route that is known but was never requested.
    pub const DISCOVERED_METHOD: &'static str = "*";

    /// True once any real (non-denied, non-discovered) request left for `method`.
    pub fn method_probed(&self, method: &str) -> bool {
        if method == Self::DISCOVERED_METHOD {
            return false;
        }
        self.methods.get(method).is_some_and(|coverage| {
            coverage.vectors.values().any(|vector| {
                vector.roles.values().any(|outcome| {
                    !matches!(
                        outcome.signal,
                        EndpointSignal::Denied
                            | EndpointSignal::NeedsApproval
                            | EndpointSignal::Discovered
                    )
                })
            })
        })
    }

    /// True once a real request left for `method` and received a substantive (non-`Soft404`,
    /// non-`TransportError`) response (`#89`). An SPA `Soft404` fallback on a frontend origin
    /// must never clear `Discovered` endpoints on a companion API origin.
    pub fn method_probed_substantively(&self, method: &str) -> bool {
        if method == Self::DISCOVERED_METHOD {
            return false;
        }
        self.methods.get(method).is_some_and(|coverage| {
            coverage.vectors.values().any(|vector| {
                vector.roles.values().any(|outcome| {
                    !matches!(
                        outcome.signal,
                        EndpointSignal::Denied
                            | EndpointSignal::NeedsApproval
                            | EndpointSignal::Discovered
                            | EndpointSignal::Soft404
                            | EndpointSignal::Soft500
                            | EndpointSignal::TransportError
                    )
                })
            })
        })
    }

    /// True once any method on this node has received a substantive (non-`Soft404`,
    /// non-`TransportError`) response (`#89`).
    pub fn probed_substantively(&self) -> bool {
        self.methods
            .keys()
            .any(|method| self.method_probed_substantively(method))
    }

    /// Concrete HTTP methods known from frontend bundles / contracts that have never
    /// been requested yet (and were not denied by operator policy/bans).
    /// A `GET 404` on the same path template never hides an unprobed `DELETE`/`PATCH`/`PUT`.
    pub fn unprobed_methods(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (method, coverage) in &self.methods {
            if method == Self::DISCOVERED_METHOD || self.method_probed(method) {
                continue;
            }
            let has_discovered = coverage.vectors.values().any(|vector| {
                vector
                    .roles
                    .values()
                    .any(|outcome| outcome.signal == EndpointSignal::Discovered)
            });
            let any_denied = coverage.vectors.values().any(|vector| {
                vector
                    .roles
                    .values()
                    .any(|outcome| outcome.signal == EndpointSignal::Denied)
            });
            if has_discovered && !any_denied {
                out.push(method.clone());
            }
        }
        out
    }

    /// True once any request actually left for this endpoint. A refusal or static
    /// discovery is not a request: an endpoint that was only ever denied or discovered is unprobed.
    pub fn probed(&self) -> bool {
        self.methods.keys().any(|method| self.method_probed(method))
    }

    /// Known, never requested, and not under an operator ban: exactly the endpoints a
    /// planner should still schedule.
    pub fn unprobed(&self) -> bool {
        !self.probed() && self.denied_attempts == 0
    }

    /// True when every request was self-reported by a script (never seen on the wire).
    pub fn self_reported_only(&self) -> bool {
        let mut saw_any = false;
        for (method, coverage) in &self.methods {
            if method == Self::DISCOVERED_METHOD {
                continue;
            }
            for vector in coverage.vectors.values() {
                for role in vector.roles.values() {
                    if role.request_count > 0
                        && !matches!(
                            role.signal,
                            EndpointSignal::Denied
                                | EndpointSignal::NeedsApproval
                                | EndpointSignal::Discovered
                        )
                    {
                        saw_any = true;
                        if role.on_wire {
                            return false;
                        }
                    }
                }
            }
        }
        saw_any
    }

    /// Vectors that returned `Allowed` for exactly one authenticated role: the
    /// cross-role (IDOR/BOLA) comparison has never been made.
    pub fn single_role_vectors(&self) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for (method, coverage) in &self.methods {
            if method == Self::DISCOVERED_METHOD {
                continue;
            }
            for (vector, vc) in &coverage.vectors {
                let allowed: Vec<&str> = vc
                    .roles
                    .iter()
                    .filter(|(role, outcome)| {
                        outcome.signal == EndpointSignal::Allowed && !is_synthetic_role(role)
                    })
                    .map(|(role, _)| role.as_str())
                    .collect();
                let tried = vc
                    .roles
                    .iter()
                    .filter(|(role, outcome)| {
                        !is_synthetic_role(role)
                            && !matches!(
                                outcome.signal,
                                EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::TransportError
                                    | EndpointSignal::Discovered
                            )
                    })
                    .count();
                if !allowed.is_empty() && tried < 2 {
                    out.push((method.clone(), vector.clone(), allowed.join("+")));
                }
            }
        }
        out
    }
}

/// `none`, `verifier`, `proxy`, and `operator` are not identities from the credential vault.
pub fn is_synthetic_role(role: &str) -> bool {
    matches!(
        role,
        "none" | "verifier" | "proxy" | "operator" | "discovered"
    )
}

/// Cap on distinct endpoints tracked per Case.
pub const MAX_ENDPOINT_NODES: usize = 4096;
/// Cap on self-reported (`on_wire = false`) endpoints so directory brute-force receipts
/// can never starve on-wire endpoint observations (`#55.3`).
pub const MAX_SELF_REPORTED_ENDPOINT_NODES: usize = 1024;
/// Cap on observations carried by one `EndpointsObserved` event.
pub const MAX_ENDPOINT_OBSERVATIONS_PER_EVENT: usize = 500;
pub(crate) const MAX_ENDPOINT_VECTORS_PER_METHOD: usize = 32;
/// Independent per-method quota for `op:*` RPC/GraphQL/Action operation vectors (`WP8` `14.2`).
pub const MAX_OPERATION_VECTORS_PER_METHOD: usize = 256;
/// Overflow accumulator vector key when a single method exceeds `MAX_OPERATION_VECTORS_PER_METHOD`.
pub const OPERATION_VECTOR_OVERFLOW_KEY: &str = "op:__overflow__";
pub(crate) const MAX_ENDPOINT_ROLES_PER_VECTOR: usize = 32;
pub(crate) const MAX_ENDPOINT_STATUSES: usize = 12;
pub(crate) const MAX_ENDPOINT_INTENTS: usize = 16;

/// True for static assets (scripts, images, fonts, maps). They are fetched constantly
/// while mapping a site and would bury the API endpoints the ledger exists to track.
pub fn is_static_asset_path(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or("");
    let Some((_, ext)) = last.rsplit_once('.') else {
        return false;
    };
    if last.len() - ext.len() <= 1 {
        return false;
    }
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "mjs"
            | "css"
            | "map"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "ico"
            | "webp"
            | "avif"
            | "bmp"
            | "woff"
            | "woff2"
            | "ttf"
            | "eot"
            | "otf"
            | "mp3"
            | "mp4"
            | "webm"
            | "wasm"
            | "zip"
            | "gz"
            | "tgz"
            | "rar"
            | "7z"
            | "jar"
            | "class"
            | "pdf"
    )
}

/// Collapse object identifiers so `/orders/1002` and `/orders/1003` are one endpoint.
/// Numeric, long hex, UUID, and long opaque segments become `{id}`; words stay.
pub fn endpoint_path_template(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment_is_identifier(segment) {
                "{id}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub(super) fn segment_is_identifier(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    // Route template parameter syntax from frontend bundles or OpenAPI specs
    // (e.g. `:projectId`, `{id}`, `${projectId}`) unifies onto `{id}`.
    if (segment.starts_with(':')
        && segment.len() > 1
        && segment[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        || (segment.starts_with('{') && segment.ends_with('}') && segment.len() > 2)
        || (segment.starts_with("${") && segment.ends_with('}') && segment.len() > 3)
    {
        return true;
    }
    let bytes = segment.as_bytes();
    if bytes.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if bytes.len() == 36
        && bytes.iter().filter(|b| **b == b'-').count() == 4
        && bytes.iter().all(|b| b.is_ascii_hexdigit() || *b == b'-')
    {
        return true;
    }
    if bytes.len() >= 8
        && bytes.iter().all(|b| b.is_ascii_hexdigit())
        && bytes.iter().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    bytes.len() >= 20
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && bytes.iter().any(|b| b.is_ascii_digit())
}

fn is_id_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("id")
        || lower.ends_with("_no")
        || lower.ends_with("number")
        || lower.ends_with("_num")
        || lower.ends_with("code")
        || lower.ends_with("_sn")
        || lower.ends_with("uid")
}

/// Name of the GraphQL operation a JSON request body carries (`operationName`, else
/// the first root field of the document), prefixed for mutations and subscriptions.
pub fn graphql_root_field(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let document = value.get("query").and_then(|s| s.as_str())?.trim();
    if let Some(name) = value
        .get("operationName")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(name.to_string());
    }
    let (kind, rest) = if let Some(r) = document.strip_prefix("mutation") {
        ("mutation", r)
    } else if let Some(r) = document.strip_prefix("subscription") {
        ("subscription", r)
    } else if let Some(r) = document.strip_prefix("query") {
        ("query", r)
    } else {
        ("", document)
    };
    let after_brace = rest.split_once('{').map(|(_, r)| r).unwrap_or(rest);
    let field: String = after_brace
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if field.is_empty() || field == "__typename" {
        return None;
    }
    Some(if kind.is_empty() || kind == "query" {
        field
    } else {
        format!("{kind} {field}")
    })
}

/// What is worth testing separately on a path: a GraphQL operation, or an id-bearing
/// query parameter. Empty when the path alone is the unit.
pub fn endpoint_vector(path: &str, query: &str, body: Option<&str>) -> String {
    if path.to_ascii_lowercase().contains("graphql") {
        if let Some(op) = body.and_then(graphql_root_field) {
            return format!("op:{op}");
        }
        if body.is_some_and(|b| b.trim_start().starts_with('{')) {
            return "op:anonymous".into();
        }
    }
    let mut names: Vec<&str> = query
        .split('&')
        .filter_map(|pair| pair.split_once('=').map(|(k, _)| k))
        .filter(|k| is_id_param(k))
        .collect();
    names.sort_unstable();
    names
        .first()
        .map(|k| format!("param:{k}"))
        .unwrap_or_default()
}
