//! Veteran HTTP & WAF telemetry gates shared by `RuntimeBroker` and `EgressProxy`.
//!
//! Filters noisy raw HTTP responses into high-signal Attack Graph updates while
//! preventing two classic automated-scanner failure modes:
//! 1. **WAF / Rate-Limit Pollution**: distinguishes firewall/slider `403/429/503`
//!    blocks from genuine business `401/403` authentication walls, broadcasting
//!    a `waf-block:<host>` `DeadEnd` instead of flooding the graph with fake `Gap`s.
//! 2. **SPA Soft-404 Hallucinations**: flags `200 OK` HTML SPA catch-all shells
//!    returned on non-HTML/API paths so agents never mistake Vue/React fallback
//!    routing for exposed admin endpoints or sensitive files.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use holmes_kernel::{ActorRole, CaseStore, DeadEnd, Gap, GapStatus, Primitive};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HttpTelemetryOutcome {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_404_hint: Option<String>,
}

/// Detect active WAF blocks, CAPTCHA/JS challenges, and HTTP 429 rate-limiting
/// without false-positiving on normal application JSON `401/403` responses.
pub fn detect_waf_or_ratelimit(
    status: u16,
    headers: &BTreeMap<String, String>,
    body_preview: &str,
) -> Option<String> {
    if status == 429 {
        return Some(
            "HTTP 429 Too Many Requests (rate limit triggered). Back off immediately and avoid high-concurrency fuzzing."
                .into(),
        );
    }

    let hdr_lc: BTreeMap<String, String> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_ascii_lowercase()))
        .collect();
    let content_type = hdr_lc.get("content-type").map(String::as_str).unwrap_or("");
    let is_json = content_type.contains("json")
        || body_preview.trim_start().starts_with('{')
        || body_preview.trim_start().starts_with('[');

    if hdr_lc.contains_key("cf-mitigated") {
        return Some("Cloudflare WAF/Challenge mitigation active (`cf-mitigated`).".into());
    }
    if hdr_lc
        .keys()
        .any(|k| k.contains("x-waf") || k.contains("safeline"))
    {
        return Some(
            "Explicit WAF response header detected; payload or rate triggered firewall.".into(),
        );
    }

    if !matches!(status, 403 | 405 | 406 | 503) {
        return None;
    }

    let body_lc = body_preview
        .chars()
        .take(4096)
        .collect::<String>()
        .to_ascii_lowercase();

    // Check explicit vendor block page signatures.
    let vendor = if body_lc.contains("errors.aliyun.com")
        || body_lc.contains("aliyunwaf")
        || body_lc.contains("acw_sc__v2")
    {
        Some("Aliyun WAF / Slider Block")
    } else if body_lc.contains("attention required! | cloudflare")
        || (hdr_lc.contains_key("cf-ray")
            && (body_lc.contains("just a moment...")
                || body_lc.contains("cloudflare ray id")
                || body_lc.contains("cf-chl-")))
    {
        Some("Cloudflare WAF / JS Challenge")
    } else if body_lc.contains("safeline")
        || body_lc.contains("雷池")
        || body_lc.contains("chaitin")
    {
        Some("SafeLine (雷池) WAF")
    } else if body_lc.contains("waf.tencent")
        || body_lc.contains("eo-bot-ssid")
        || body_lc.contains("腾讯云") && body_lc.contains("拦截")
    {
        Some("Tencent Cloud WAF")
    } else if body_lc.contains("incapsula incident id")
        || (body_lc.contains("access denied") && body_lc.contains("edgesuite.net"))
        || body_lc.contains("request blocked by")
    {
        Some("Enterprise CDN/WAF Block")
    } else if !is_json
        && content_type.contains("html")
        && (body_lc.contains("web application firewall")
            || body_lc.contains("your request has been blocked")
            || body_lc.contains("请求被拦截"))
    {
        Some("Generic HTML WAF Block Page")
    } else {
        None
    };

    vendor.map(|v| {
        format!(
            "Detected {v} (HTTP {status}). STOP brute-forcing/spraying; slow down and pivot to semantic business-logic, JSON parameter mutation, or alternate endpoints."
        )
    })
}

/// Detect SPA frontend catch-all `200 OK` HTML shells (`<div id="app">`, `<div id="root">`, etc.)
/// returned on non-root / API / sensitive-file probe paths.
pub fn detect_spa_soft_404(
    status: u16,
    req_path: &str,
    headers: &BTreeMap<String, String>,
    body_preview: &str,
) -> Option<String> {
    if status != 200 {
        return None;
    }
    let path_trimmed = req_path.trim();
    if path_trimmed.is_empty()
        || path_trimmed == "/"
        || path_trimmed.ends_with(".html")
        || path_trimmed.ends_with(".htm")
    {
        return None;
    }

    let is_html_ct = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("text/html"));
    let body_lc = body_preview
        .chars()
        .take(4096)
        .collect::<String>()
        .to_ascii_lowercase();
    let looks_html = is_html_ct || body_lc.contains("<!doctype html") || body_lc.contains("<html");
    if !looks_html {
        return None;
    }

    let is_spa_shell = body_lc.contains("id=\"app\"")
        || body_lc.contains("id='app'")
        || body_lc.contains("id=\"root\"")
        || body_lc.contains("id='root'")
        || body_lc.contains("id=\"__nuxt\"")
        || body_lc.contains("we're sorry but")
        || body_lc.contains("you need to enable javascript to run this app");

    let looks_api_or_secret_probe = [
        "/api",
        "/v1",
        "/v2",
        "/v3",
        "/admin",
        "/actuator",
        "/graphql",
        "/.env",
        "/.git",
        "/swagger",
        "/openapi",
        "/config",
        "/backup",
    ]
    .iter()
    .any(|p| path_trimmed.to_ascii_lowercase().starts_with(p));

    if is_spa_shell || (looks_api_or_secret_probe && looks_html && body_preview.len() < 8192) {
        Some(format!(
            "Soft-404 / SPA Catch-All Warning: `{path_trimmed}` returned HTTP 200 with an HTML shell ({} bytes), NOT JSON/raw data. Do NOT report this as an exposed endpoint or file!",
            body_preview.len()
        ))
    } else {
        None
    }
}

/// Unified Input-Gated HTTP Telemetry Harvester invoked by both `RuntimeBroker::http_request`
/// and `EgressProxy` (`shell_exec` traffic).
#[allow(clippy::too_many_arguments)]
pub fn harvest_http_telemetry(
    store: &CaseStore,
    actor: ActorRole,
    actor_id: &str,
    method: &str,
    url_raw: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
    set_cookies: &[String],
    body_preview: &str,
    artifact_hash: Option<&str>,
) -> HttpTelemetryOutcome {
    let Ok(parsed) = Url::parse(url_raw) else {
        return HttpTelemetryOutcome::default();
    };
    let Some(host) = parsed.host_str() else {
        return HttpTelemetryOutcome::default();
    };
    let path = parsed.path();
    let waf_warning = detect_waf_or_ratelimit(status, headers, body_preview);
    let soft_404_hint = detect_spa_soft_404(status, path, headers, body_preview);

    let origin = match parsed.port() {
        Some(p) => format!("{}://{}:{}", parsed.scheme(), host, p),
        None => format!("{}://{}", parsed.scheme(), host),
    };
    let host_slug: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(24)
        .collect();

    let Ok(state) = store.read_arc() else {
        return HttpTelemetryOutcome {
            waf_warning,
            soft_404_hint,
        };
    };

    // Gate 0: WAF / Rate-Limit negative feedback! Never mistake a WAF 403 for a business Gap.
    if let Some(ref warn) = waf_warning {
        let fp = format!("waf-block:{host_slug}");
        if !state.dead_ends.contains_key(&fp) {
            let mut arts = BTreeSet::new();
            if let Some(h) = artifact_hash.filter(|h| h.len() == 64) {
                arts.insert(h.to_string());
            }
            let _ = store.record_dead_end(
                actor,
                actor_id,
                DeadEnd {
                    fingerprint: fp,
                    target: origin,
                    reason: warn.chars().take(240).collect(),
                    artifact_hashes: arts,
                    recorded_at_revision: 0,
                },
            );
        }
        return HttpTelemetryOutcome {
            waf_warning,
            soft_404_hint,
        };
    }

    // Gate 1: Forward `auth_session` Primitive ONLY on genuine authentication / token-issuance
    // exchanges (never on anonymous homepage `GET /`, `GET /login` form renders, failed login
    // password enumerations, or Flask `itsdangerous` `eyJ...` CSRF cookies — `#91` Item 1).
    if (200..400).contains(&status)
        && !set_cookies.is_empty()
        && !is_anonymous_or_failed_auth_response(status, headers, body_preview)
        && let Some(art_hash) = artifact_hash.filter(|h| h.len() == 64)
    {
        let method_upper = method.trim().to_ascii_uppercase();
        let path_lc = path.to_ascii_lowercase();
        let query_lc = parsed.query().unwrap_or("").to_ascii_lowercase();
        let is_auth_endpoint = [
            "login", "signin", "sign-in", "auth", "oauth", "sso", "cas", "saml", "callback",
            "token", "session", "verify", "passport",
        ]
        .iter()
        .any(|kw| path_lc.contains(kw));
        let is_sso_callback_get = matches!(method_upper.as_str(), "GET" | "HEAD")
            && (query_lc.contains("code=")
                || query_lc.contains("ticket=")
                || query_lc.contains("id_token=")
                || query_lc.contains("token=")
                || query_lc.contains("samlresponse="));
        let is_mutating_auth =
            !matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS") && is_auth_endpoint;

        let mut has_jwt_cookie = false;
        let auth_cookies: Vec<String> = set_cookies
            .iter()
            .filter_map(|raw| {
                let first_pair = raw.split(';').next()?.trim();
                let (name_raw, val_raw) = first_pair.split_once('=')?;
                let name = name_raw.trim();
                let val = val_raw.trim().trim_matches('"');
                if name.is_empty()
                    || val.is_empty()
                    || matches!(
                        val.to_ascii_lowercase().as_str(),
                        "deleted" | "null" | "none" | "false" | "0"
                    )
                {
                    return None;
                }
                let lc = name.to_ascii_lowercase();
                // Reject non-auth CSRF, tracking, locale, theme, and anonymous visitor cookies.
                if [
                    "csrf", "xsrf", "uuid", "lang", "locale", "theme", "pref", "anon", "guest",
                    "visitor", "track", "_ga", "_gid", "device", "trace", "captcha",
                ]
                .iter()
                .any(|noise| lc.contains(noise))
                {
                    return None;
                }
                if is_genuine_auth_jwt(val) {
                    has_jwt_cookie = true;
                }
                if ["sess", "sid", "token", "jwt", "sso", "auth"]
                    .iter()
                    .any(|k| lc.contains(k))
                {
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect();
        if !auth_cookies.is_empty() && (is_mutating_auth || is_sso_callback_get || has_jwt_cookie) {
            let prim_id = format!("auto-prim-auth-{host_slug}");
            // Keep `contains_key` even on invalidated primitives so revoked `auto-prim-auth-*`
            // are NEVER re-minted on subsequent traffic to the same host (`#91` Item 3).
            if !state.primitives.contains_key(&prim_id) {
                let _ = store.record_primitive(
                    actor,
                    actor_id,
                    Primitive {
                        id: prim_id,
                        kind: "auth_session".into(),
                        target: origin.clone(),
                        summary: format!(
                            "Issued session cookie(s) [{}] via {} {}",
                            auth_cookies.join(", "),
                            method,
                            path
                        ),
                        conditions: Vec::new(),
                        artifact_hashes: [art_hash.to_string()].into(),
                        reusable_tool_id: None,
                        // Passive telemetry stays unverified (`verified: false`) so it scopes
                        // strictly to its own origin until proven (`#91` Item 1).
                        verified: false,
                        invalidated: false,
                        invalidated_reason: None,
                        recorded_at_revision: 0,
                    },
                );
            }
        }
    }

    // Gate 2: Backward `auth_session` Gap on genuine business 401/403 (WAF already filtered out above!).
    // Coalesce per `(origin, auth_realm)` and skip canary/baseline-404/dead-end routes so pre-login
    // probing across N protected routes creates at most ONE realm auth gap instead of N autochains.
    if matches!(status, 401 | 403) && soft_404_hint.is_none() && state.gaps.len() < 64 {
        let path_lc = path.to_ascii_lowercase();
        let is_canary_or_calibration = [
            "holmes-canary",
            "__holmes",
            "canary",
            "nonexistent",
            "404-calibration",
            "does-not-exist",
        ]
        .iter()
        .any(|kw| path_lc.contains(kw));
        let matches_fault_or_404_baseline =
            state.matches_origin_fault_baseline(&origin, status, body_preview.len() as u64)
                || state
                    .origin_fault_baselines
                    .get(&origin)
                    .is_some_and(|sigs| {
                        sigs.iter().any(|s| {
                            s.status == 404
                                && !s.body_fingerprint.starts_with("calibrated:")
                                && body_preview.contains(&s.body_fingerprint)
                        })
                    });
        let tmpl = holmes_kernel::endpoint_path_template(path);
        let tmpl_lc = tmpl.to_ascii_lowercase();
        let auth_realm = if ["/admin", "/manage", "/internal"].iter().any(|p| {
            path_lc.starts_with(p)
                || path_lc.contains(&format!("/v1{p}"))
                || path_lc.contains(&format!("/api{p}"))
        }) {
            "admin"
        } else {
            "api"
        };
        let has_matching_dead_end = state.dead_ends.values().any(|de| {
            if !de.target.eq_ignore_ascii_case(&origin) {
                return false;
            }
            let fp_lc = de.fingerprint.to_ascii_lowercase();
            let reason_lc = de.reason.to_ascii_lowercase();
            fp_lc.contains(&tmpl_lc)
                || fp_lc.contains(&format!("auth-wall:{auth_realm}"))
                || (fp_lc.contains("auth") && fp_lc.contains("wall") && fp_lc.contains(auth_realm))
                || (reason_lc.contains(&tmpl_lc)
                    && (reason_lc.contains("401")
                        || reason_lc.contains("403")
                        || reason_lc.contains("404")))
        });
        let is_interesting = !is_canary_or_calibration
            && !matches_fault_or_404_baseline
            && !has_matching_dead_end
            && [
                "/api",
                "/admin",
                "/manage",
                "/internal",
                "/export",
                "/user",
                "/order",
                "/v1",
                "/v2",
                "/graphql",
            ]
            .iter()
            .any(|p| path_lc.contains(p));
        if is_interesting {
            let has_auth_prim = state.primitives.values().any(|p| {
                !p.invalidated
                    && p.target.eq_ignore_ascii_case(&origin)
                    && holmes_kernel::capability_matches(&p.kind, "auth_session")
            });
            if !has_auth_prim {
                let gap_id = format!("auto-gap-auth-{host_slug}-{auth_realm}");
                let already_has_realm_gap = state.gaps.contains_key(&gap_id)
                    || state.gaps.values().any(|g| {
                        g.target.eq_ignore_ascii_case(&origin)
                            && holmes_kernel::capability_matches(
                                "auth_session",
                                &g.required_capability,
                            )
                            && (auth_realm == "api" || g.id.contains(auth_realm))
                    });
                if !already_has_realm_gap {
                    let _ = store.upsert_gap(
                        actor,
                        actor_id,
                        Gap {
                            id: gap_id,
                            target: origin,
                            target_invariant_id: None,
                            description: format!(
                                "Protected {auth_realm} surface (e.g. {} {}) returned HTTP {} (auth wall)",
                                method, tmpl, status
                            ),
                            required_capability: "auth_session".into(),
                            status: GapStatus::Open,
                            bridged_by_primitive_ids: BTreeSet::new(),
                            updated_at_revision: 0,
                        },
                    );
                }
            }
        }
    }

    HttpTelemetryOutcome {
        waf_warning,
        soft_404_hint,
    }
}

fn decode_b64_segment(seg: &str) -> Option<Vec<u8>> {
    let trimmed = seg.trim().trim_end_matches('=');
    if trimmed.is_empty() {
        return None;
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .ok()
}

/// Verify that a cookie value is a genuine signed JWT carrying identity/session/expiry claims,
/// rejecting Flask `itsdangerous` signed CSRF cookies (`eyJ... . timestamp . sig`) and anonymous
/// visitor tokens (`#91` Item 1).
pub(crate) fn is_genuine_auth_jwt(token: &str) -> bool {
    if token.len() < 32 {
        return false;
    }
    let mut parts = token.split('.');
    let (Some(h_b64), Some(p_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if h_b64.is_empty() || p_b64.is_empty() || sig_b64.is_empty() {
        return false;
    }
    let Some(hdr_bytes) = decode_b64_segment(h_b64) else {
        return false;
    };
    let Ok(serde_json::Value::Object(hdr)) =
        serde_json::from_slice::<serde_json::Value>(&hdr_bytes)
    else {
        return false;
    };
    let Some(alg) = hdr.get("alg").and_then(serde_json::Value::as_str) else {
        return false;
    };
    if alg.trim().is_empty() || alg.trim().eq_ignore_ascii_case("none") {
        return false;
    }

    let Some(payload_bytes) = decode_b64_segment(p_b64) else {
        return false;
    };
    let Ok(serde_json::Value::Object(claims)) =
        serde_json::from_slice::<serde_json::Value>(&payload_bytes)
    else {
        return false;
    };

    for id_key in ["sub", "user", "username", "preferred_username", "role"] {
        if let Some(v) = claims.get(id_key).and_then(serde_json::Value::as_str) {
            let lc = v.trim().to_ascii_lowercase();
            if lc.is_empty() || matches!(lc.as_str(), "anonymous" | "anon" | "guest" | "none") {
                return false;
            }
        }
    }

    let has_identity_claim = [
        "sub",
        "uid",
        "user",
        "user_id",
        "userid",
        "username",
        "email",
        "preferred_username",
        "account",
        "tenant",
        "role",
        "roles",
        "scope",
        "scp",
        "sid",
        "session_id",
        "jti",
    ]
    .iter()
    .any(|k| match claims.get(*k) {
        Some(serde_json::Value::Null) | None => false,
        Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
        Some(serde_json::Value::Array(arr)) => !arr.is_empty(),
        Some(_) => true,
    });
    if claims.get("_fresh") == Some(&serde_json::Value::Bool(false)) && !has_identity_claim {
        return false;
    }
    let has_only_csrf = !has_identity_claim
        && (claims.contains_key("csrf_token")
            || claims.contains_key("_csrf")
            || claims.contains_key("csrf"));
    if has_only_csrf {
        return false;
    }

    has_identity_claim
        || claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .is_some()
}

/// Filter out HTTP responses that explicitly indicate an unauthenticated / failed login state
/// even when the server returns `200 OK` or `302` alongside a container `Set-Cookie: JSESSIONID=...`
/// (`#91` Item 1).
pub fn is_anonymous_or_failed_auth_response(
    status: u16,
    headers: &BTreeMap<String, String>,
    body_preview: &str,
) -> bool {
    for (k, v) in headers {
        let kl = k.trim().to_ascii_lowercase();
        let vt = v.trim();
        match kl.as_str() {
            "x-ausername" => {
                let vl = vt.to_ascii_lowercase();
                if matches!(vl.as_str(), "anonymous" | "anon" | "guest" | "") {
                    return true;
                }
            }
            "x-seraph-loginreason" => {
                let vu = vt.to_ascii_uppercase();
                if vu.contains("AUTHENTICATED_FAILED")
                    || vu.contains("AUTHENTICATION_DENIED")
                    || vu == "OUT"
                {
                    return true;
                }
            }
            "www-authenticate" if !vt.is_empty() => {
                return true;
            }
            "location" if (300..400).contains(&status) => {
                let vl = vt.to_ascii_lowercase();
                let is_login_redir = vl.contains("/login") || vl.contains("/signin");
                let has_err_marker = vl.contains("error")
                    || vl.contains("fail")
                    || vl.contains("invalid")
                    || vl.contains("denied")
                    || vl.contains("violation");
                if is_login_redir && has_err_marker {
                    return true;
                }
            }
            _ => {}
        }
    }

    if (200..300).contains(&status) {
        let body_lc = body_preview.to_ascii_lowercase();
        if body_lc.contains("<input")
            && (body_lc.contains("type=\"password\"")
                || body_lc.contains("type='password'")
                || body_lc.contains("type=password"))
        {
            return true;
        }
        let trimmed = body_preview.trim();
        if trimmed.starts_with('{')
            && let Ok(serde_json::Value::Object(obj)) =
                serde_json::from_str::<serde_json::Value>(trimmed)
        {
            let has_token = ["token", "access_token", "id_token", "session", "jwt"]
                .iter()
                .any(|k| match obj.get(*k) {
                    Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
                    Some(serde_json::Value::Object(m)) => !m.is_empty(),
                    _ => false,
                });
            if !has_token
                && (obj.get("authenticated") == Some(&serde_json::Value::Bool(false))
                    || obj.get("isAuthenticated") == Some(&serde_json::Value::Bool(false))
                    || obj.get("loginFailed") == Some(&serde_json::Value::Bool(true))
                    || obj.get("success") == Some(&serde_json::Value::Bool(false))
                    || obj
                        .get("errorMessages")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|a| !a.is_empty()))
            {
                return true;
            }
        }
    }

    false
}
