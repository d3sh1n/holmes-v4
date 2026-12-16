//! Dual-boundary `OriginSessionBus` (`v4.5` Wave 1C, `Review §4.6`).
//!
//! Explicitly separates:
//! 1. **Client session state** (per-slot Cookie jar + runtime-only ephemeral CSRF/nonce map,
//!    isolatable via Copy-on-Write `fork_slot_cow`), and
//! 2. **Server session / principal state** (`principal`, `credential_epoch`, and principal-wide
//!    revocation hazard classification on `/logout`, `/revoke`, `/password`, `/signout`),
//!    because cloning client cookies NEVER isolates server-side session revocation.
//!
//! Also implements the 4-signal hybrid login detector (`classify_hybrid_login_exchange`) so
//! high-entropy CSRF/nonce tokens are never misclassified as authenticated login sessions, and
//! mints Vault-safe `SecretMaterialRef` handles while keeping raw ephemeral tokens strictly in RAM.

use std::collections::BTreeMap;
use std::sync::Mutex;

use holmes_kernel::SecretMaterialRef;
use serde::{Deserialize, Serialize};

/// Dual-boundary server-side session isolation warning (`v4.5` Wave 1C `Review §4.6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerSessionScopeWarning {
    /// Unauthenticated or fresh independent client jar with no shared server principal.
    ClientOnlyIsolated,
    /// CoW child slot shares a server-side `principal` with its parent slot: client cookie writes
    /// are isolated, but server-side principal/account mutations remain shared.
    SharedServerPrincipalWarning {
        principal: String,
        parent_slot_id: String,
    },
    /// Target path mutates principal-wide auth lifecycle (`/logout`, `/revoke`, `/password`, etc.)
    /// which would invalidate the parent/sibling sessions on the server even inside a CoW slot.
    PrincipalWideRevocationRisk {
        principal: String,
        parent_slot_id: Option<String>,
        endpoint_path: String,
    },
}

/// 4-signal hybrid login classification (`v4.5` Wave 1C `Review §4.6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum HybridLoginVerdict {
    /// Exchange only carries CSRF/XSRF/nonce tokens or anonymous anti-bot cookies — NOT a login session.
    CsrfOrNonceRejected { reason: String },
    /// Not an auth issuance exchange.
    NotLoginExchange,
    /// Structural auth token/cookie issued on an auth protocol path (`>= 2` structural/context signals).
    TentativeSessionIssued {
        signal_count: u8,
        has_jwt_structure: bool,
        has_httponly_session_cookie: bool,
        has_expiry_or_audience: bool,
    },
    /// Confirmed on a subsequent protected non-login endpoint returning `2xx`.
    VerifiedAuthenticatedSession { verified_on_path: String },
}

#[derive(Clone, Debug)]
pub struct OriginSessionSlotState {
    pub origin_or_host: String,
    pub slot_id: String,
    pub principal: Option<String>,
    pub parent_slot_id: Option<String>,
    pub credential_epoch: u64,
    pub cookies: BTreeMap<String, String>,
    /// Runtime-only ephemeral CSRF/nonce material (`key_lc -> raw_secret`). NEVER persisted to `CaseState`.
    pub ephemeral_secrets: BTreeMap<String, String>,
    pub verified_authenticated: bool,
    pub verified_on_path: Option<String>,
    pub scope_warning: ServerSessionScopeWarning,
}

/// Runtime-only / Vault-backed `0-Token` credential renewal recipe (`v4.6.1` `VC4`).
/// Never written in cleartext to `events.jsonl`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRefreshRecipe {
    pub origin: String,
    pub profile_name: String,
    pub method: String,
    pub refresh_url: String,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub request_body: Option<String>,
    #[serde(default)]
    pub token_json_pointer: Option<String>,
}

#[derive(Default)]
pub struct OriginSessionBus {
    slots: Mutex<BTreeMap<String, OriginSessionSlotState>>,
    refresh_recipes: Mutex<BTreeMap<String, SessionRefreshRecipe>>,
    pinned_user_agents: Mutex<BTreeMap<String, String>>,
}

fn normalize_host_or_origin_key(host_or_origin: &str) -> String {
    let trimmed = host_or_origin.trim().to_ascii_lowercase();
    if let Ok(u) = url::Url::parse(&trimmed)
        && let Some(h) = u.host_str()
    {
        return h.to_ascii_lowercase();
    }
    trimmed
}

fn slot_map_key(host_or_origin: &str, slot_id: &str) -> String {
    format!(
        "{}:{}",
        normalize_host_or_origin_key(host_or_origin),
        slot_id.trim()
    )
}

pub fn is_csrf_or_nonce_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    [
        "csrf",
        "xsrf",
        "_csrf",
        "csrftoken",
        "xsrf-token",
        "x-csrf-token",
        "x-xsrf-token",
        "authenticity_token",
        "__requestverificationtoken",
        "nonce",
        "state",
        "pkce",
        "code_verifier",
    ]
    .iter()
    .any(|kw| lc == *kw || lc.contains("csrf") || lc.contains("xsrf") || lc.contains("nonce"))
}

pub fn is_principal_wide_revocation_path(path: &str) -> bool {
    let lc = path.trim().to_ascii_lowercase();
    [
        "/logout",
        "/signout",
        "/sign-out",
        "/log-out",
        "/revoke",
        "/sessions/revoke",
        "/token/revoke",
        "/oauth/revoke",
        "/password",
        "/passwd",
        "/change-password",
        "/reset-password",
        "/deactivate",
        "/delete-account",
    ]
    .iter()
    .any(|seg| lc.contains(seg))
}

/// Extract `exp` timestamp (in milliseconds) from a 3-segment JWT without signature verification (`v4.6.1` `VC4`).
pub fn extract_jwt_exp_ms(val: &str) -> Option<u64> {
    let raw = val
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| val.trim().strip_prefix("bearer "))
        .unwrap_or(val.trim());
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 3 || !raw.starts_with("eyJ") {
        return None;
    }
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(parts[1]))
        .ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let exp_raw = payload
        .get("exp")
        .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))?;
    // JWT `exp` is NumericDate (seconds since epoch); tolerate ms if already >= 1e12.
    if exp_raw >= 1_000_000_000_000 {
        Some(exp_raw)
    } else if exp_raw > 0 {
        Some(exp_raw.saturating_mul(1_000))
    } else {
        None
    }
}

fn looks_like_structured_jwt(val: &str) -> (bool, bool) {
    let raw = val
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| val.trim().strip_prefix("bearer "))
        .unwrap_or(val.trim());
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 3 || !raw.starts_with("eyJ") || parts[0].is_empty() || parts[1].len() < 8 {
        return (false, false);
    }
    use base64::Engine as _;
    let decode_seg = |seg: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(seg)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(seg))
    };
    let Ok(hdr_bytes) = decode_seg(parts[0]) else {
        return (false, false);
    };
    let Ok(serde_json::Value::Object(hdr)) =
        serde_json::from_slice::<serde_json::Value>(&hdr_bytes)
    else {
        return (false, false);
    };
    let has_valid_alg = hdr
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|a| !a.trim().is_empty() && !a.trim().eq_ignore_ascii_case("none"));
    if !has_valid_alg {
        return (false, false);
    }
    if let Ok(bytes) = decode_seg(parts[1])
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
    {
        let has_claims = v.get("exp").is_some()
            || v.get("aud").is_some()
            || v.get("sub").is_some()
            || v.get("iss").is_some();
        return (true, has_claims);
    }
    (false, false)
}

/// 4-signal hybrid login classification (`v4.5` Wave 1C `Review §4.6`).
///
/// Signals evaluated:
/// 1. Structural token/cookie format (3-part JWT or `HttpOnly` non-CSRF session cookie),
/// 2. Auth issuance path / protocol context (`/login`, `/auth`, `/token`, `/session`, `/signin`, SSO callback),
/// 3. Audience / expiry attributes (`Max-Age`, `Expires`, JWT `exp`/`aud`/`sub`),
/// 4. Explicit rejection when the ONLY high-entropy artifacts are CSRF/XSRF/nonce tokens.
pub fn classify_hybrid_login_exchange(
    path: &str,
    method: &str,
    status: u16,
    set_cookies: &[String],
    resp_body: &str,
) -> HybridLoginVerdict {
    if !(200..300).contains(&status) {
        return HybridLoginVerdict::NotLoginExchange;
    }
    let path_lc = path.to_ascii_lowercase();
    let on_auth_path = [
        "/login",
        "/signin",
        "/sign-in",
        "/auth",
        "/oauth",
        "/token",
        "/session",
        "/sso",
        "/callback",
    ]
    .iter()
    .any(|p| path_lc.contains(p));

    let mut has_session_cookie = false;
    let mut has_httponly_session_cookie = false;
    let mut has_cookie_expiry = false;
    let mut saw_only_csrf_cookies = !set_cookies.is_empty();

    for raw in set_cookies {
        let mut parts = raw.split(';');
        let Some(nv) = parts.next() else {
            continue;
        };
        let Some((ck, cv)) = nv.trim().split_once('=') else {
            continue;
        };
        let ck = ck.trim();
        let cv = cv.trim();
        if ck.is_empty() || cv.is_empty() {
            continue;
        }
        if is_csrf_or_nonce_name(ck)
            || (cv.starts_with("eyJ") && !crate::telemetry::is_genuine_auth_jwt(cv))
        {
            continue;
        }
        saw_only_csrf_cookies = false;
        let attrs: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
        if attrs
            .iter()
            .any(|a| a.starts_with("max-age=") && a != "max-age=0" || a.starts_with("expires="))
        {
            has_cookie_expiry = true;
        }
        let is_httponly = attrs.iter().any(|a| a == "httponly");
        let ck_lc = ck.to_ascii_lowercase();
        let session_named = [
            "session",
            "sess",
            "sid",
            "jwt",
            "token",
            "auth",
            "connect.sid",
            "phpsessid",
            "jsessionid",
        ]
        .iter()
        .any(|kw| ck_lc.contains(kw));
        if is_httponly || session_named {
            has_session_cookie = true;
            if is_httponly {
                has_httponly_session_cookie = true;
            }
        }
    }

    let mut has_jwt_structure = false;
    let mut has_jwt_claims = false;
    let mut has_json_auth_token = false;
    let mut saw_csrf_json_only = false;

    let trimmed = resp_body.trim();
    if trimmed.starts_with('{')
        && let Ok(root) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        fn walk_hybrid_json(
            val: &serde_json::Value,
            depth: usize,
            non_csrf_token_seen: &mut bool,
            csrf_key_seen: &mut bool,
            has_json_auth_token: &mut bool,
            has_jwt_structure: &mut bool,
            has_jwt_claims: &mut bool,
        ) {
            if depth > 3 {
                return;
            }
            let Some(map) = val.as_object() else {
                return;
            };
            if map.get("expires_in").is_some() || map.get("exp").is_some() {
                *has_jwt_claims = true;
            }
            for (k, v) in map {
                if is_csrf_or_nonce_name(k) {
                    if v.as_str().is_some_and(|s| !s.trim().is_empty()) {
                        *csrf_key_seen = true;
                    }
                    continue;
                }
                let kl = k.trim().to_ascii_lowercase().replace('-', "_");
                if let Some(s) = v.as_str() {
                    if matches!(
                        kl.as_str(),
                        "access_token"
                            | "accesstoken"
                            | "id_token"
                            | "idtoken"
                            | "token"
                            | "jwt"
                            | "session_token"
                            | "auth_token"
                            | "authtoken"
                            | "bearer_token"
                            | "bearer"
                    ) && s.trim().len() >= 16
                    {
                        *non_csrf_token_seen = true;
                        *has_json_auth_token = true;
                        let (is_jwt, has_claims) = looks_like_structured_jwt(s);
                        *has_jwt_structure |= is_jwt;
                        *has_jwt_claims |= has_claims;
                    }
                } else if v.is_object() {
                    walk_hybrid_json(
                        v,
                        depth + 1,
                        non_csrf_token_seen,
                        csrf_key_seen,
                        has_json_auth_token,
                        has_jwt_structure,
                        has_jwt_claims,
                    );
                }
            }
        }
        let mut non_csrf_token_seen = false;
        let mut csrf_key_seen = false;
        walk_hybrid_json(
            &root,
            0,
            &mut non_csrf_token_seen,
            &mut csrf_key_seen,
            &mut has_json_auth_token,
            &mut has_jwt_structure,
            &mut has_jwt_claims,
        );
        if csrf_key_seen && !non_csrf_token_seen {
            saw_csrf_json_only = true;
        }
    }

    if (saw_only_csrf_cookies || saw_csrf_json_only) && !has_session_cookie && !has_json_auth_token
    {
        return HybridLoginVerdict::CsrfOrNonceRejected {
            reason:
                "only CSRF/XSRF/nonce tokens observed without structural session or JWT credentials"
                    .into(),
        };
    }

    if !on_auth_path && !has_jwt_structure && !has_httponly_session_cookie {
        return HybridLoginVerdict::NotLoginExchange;
    }

    // Plain `GET` on `/login` that only sets an unverified cookie without SSO callback or JWT is often pre-login CSRF bootstrap.
    if method.eq_ignore_ascii_case("GET")
        && !has_jwt_structure
        && !path_lc.contains("callback")
        && !path_lc.contains("sso")
    {
        if !set_cookies.is_empty() && !has_json_auth_token {
            return HybridLoginVerdict::CsrfOrNonceRejected {
                reason: "pre-login GET bootstrap cookie without authenticated token issuance"
                    .into(),
            };
        }
        return HybridLoginVerdict::NotLoginExchange;
    }

    let has_expiry_or_audience = has_cookie_expiry || has_jwt_claims;
    let mut signals: u8 = 0;
    if on_auth_path {
        signals += 1;
    }
    if has_jwt_structure || has_httponly_session_cookie || has_session_cookie || has_json_auth_token
    {
        signals += 1;
    }
    if has_jwt_structure && has_httponly_session_cookie {
        signals += 1;
    }
    if has_expiry_or_audience {
        signals += 1;
    }

    if signals >= 2 && (has_session_cookie || has_json_auth_token) {
        HybridLoginVerdict::TentativeSessionIssued {
            signal_count: signals,
            has_jwt_structure,
            has_httponly_session_cookie,
            has_expiry_or_audience,
        }
    } else {
        HybridLoginVerdict::NotLoginExchange
    }
}

impl OriginSessionBus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read a clone of the client Cookie map for `(host_or_origin, slot_id)`.
    pub fn slot_cookies(
        &self,
        host_or_origin: &str,
        slot_id: &str,
    ) -> Option<BTreeMap<String, String>> {
        let key = slot_map_key(host_or_origin, slot_id);
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&key).map(|s| s.cookies.clone())
    }

    /// Store `Set-Cookie` headers into `(host_or_origin, slot_id)`, automatically recording any
    /// CSRF/nonce cookie values into `ephemeral_secrets` and returning Vault-safe `SecretMaterialRef`s.
    #[allow(clippy::too_many_arguments)]
    pub fn store_set_cookies(
        &self,
        origin: &str,
        slot_id: &str,
        principal: Option<&str>,
        credential_epoch: u64,
        set_cookies: &[String],
        execution_id: Option<&str>,
    ) -> Vec<SecretMaterialRef> {
        let key = slot_map_key(origin, slot_id);
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard.entry(key).or_insert_with(|| OriginSessionSlotState {
            origin_or_host: normalize_host_or_origin_key(origin),
            slot_id: slot_id.trim().to_string(),
            principal: principal.map(ToString::to_string),
            parent_slot_id: None,
            credential_epoch,
            cookies: BTreeMap::new(),
            ephemeral_secrets: BTreeMap::new(),
            verified_authenticated: false,
            verified_on_path: None,
            scope_warning: ServerSessionScopeWarning::ClientOnlyIsolated,
        });
        if slot.principal.is_none()
            && let Some(p) = principal
            && !p.trim().is_empty()
        {
            slot.principal = Some(p.trim().to_string());
        }
        slot.credential_epoch = credential_epoch;

        let eff_principal = slot
            .principal
            .clone()
            .unwrap_or_else(|| "anonymous".to_string());
        let mut minted_refs = Vec::new();

        for raw in set_cookies {
            let mut parts = raw.split(';');
            let Some(nv) = parts.next() else {
                continue;
            };
            let Some((ck, cv)) = nv.trim().split_once('=') else {
                continue;
            };
            let ck = ck.trim();
            let cv = cv.trim();
            if ck.is_empty() {
                continue;
            }
            let attrs_lc: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
            let expired = cv.is_empty()
                || attrs_lc
                    .iter()
                    .any(|a| a == "max-age=0" || a.starts_with("max-age=-"));
            if expired {
                slot.cookies.remove(ck);
                slot.ephemeral_secrets.remove(&ck.to_ascii_lowercase());
            } else {
                slot.cookies.insert(ck.to_string(), cv.to_string());
                if is_csrf_or_nonce_name(ck) {
                    slot.ephemeral_secrets
                        .insert(ck.to_ascii_lowercase(), cv.to_string());
                }
                minted_refs.push(SecretMaterialRef::from_raw_secret(
                    None,
                    Some(slot_id.trim().to_string()),
                    ck,
                    cv,
                    origin,
                    &eff_principal,
                    credential_epoch,
                    execution_id.map(ToString::to_string),
                    None,
                ));
            }
        }

        minted_refs
    }

    /// Store an ephemeral runtime-only CSRF/nonce value in RAM and return its Vault-safe
    /// `SecretMaterialRef` (whose fingerprint may safely enter `ParameterDataflowGraph`).
    #[allow(clippy::too_many_arguments)]
    pub fn store_ephemeral_secret(
        &self,
        origin: &str,
        slot_id: &str,
        principal: &str,
        credential_epoch: u64,
        key_name: &str,
        raw_secret: &str,
        execution_id: Option<&str>,
    ) -> SecretMaterialRef {
        let key = slot_map_key(origin, slot_id);
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard.entry(key).or_insert_with(|| OriginSessionSlotState {
            origin_or_host: normalize_host_or_origin_key(origin),
            slot_id: slot_id.trim().to_string(),
            principal: Some(principal.to_string()),
            parent_slot_id: None,
            credential_epoch,
            cookies: BTreeMap::new(),
            ephemeral_secrets: BTreeMap::new(),
            verified_authenticated: false,
            verified_on_path: None,
            scope_warning: ServerSessionScopeWarning::ClientOnlyIsolated,
        });
        slot.ephemeral_secrets
            .insert(key_name.trim().to_ascii_lowercase(), raw_secret.to_string());
        SecretMaterialRef::from_raw_secret(
            None,
            Some(slot_id.trim().to_string()),
            key_name,
            raw_secret,
            origin,
            principal,
            credential_epoch,
            execution_id.map(ToString::to_string),
            None,
        )
    }

    pub fn resolve_ephemeral_secret(
        &self,
        origin: &str,
        slot_id: &str,
        key_name: &str,
    ) -> Option<String> {
        let key = slot_map_key(origin, slot_id);
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&key)
            .and_then(|s| {
                s.ephemeral_secrets
                    .get(&key_name.trim().to_ascii_lowercase())
            })
            .cloned()
    }

    /// Copy-on-Write client session fork (`v4.5` Wave 1C `Review §4.6`).
    ///
    /// Clones client cookies & ephemeral CSRF state from `base_slot` into `child_slot` without
    /// mutating `base_slot`, while returning an explicit `ServerSessionScopeWarning` reminding
    /// callers/schedulers that server-side principal revocation is still shared.
    pub fn fork_slot_cow(
        &self,
        origin: &str,
        base_slot: &str,
        child_slot: &str,
    ) -> ServerSessionScopeWarning {
        let base_key = slot_map_key(origin, base_slot);
        let child_key = slot_map_key(origin, child_slot);
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let base_snap = guard.get(&base_key).cloned();

        let (cookies, ephemeral_secrets, principal, credential_epoch, verified_authenticated) =
            match base_snap {
                Some(b) => (
                    b.cookies,
                    b.ephemeral_secrets,
                    b.principal,
                    b.credential_epoch,
                    b.verified_authenticated,
                ),
                None => (BTreeMap::new(), BTreeMap::new(), None, 0, false),
            };

        let warning = match principal.as_deref() {
            Some(p) if !p.trim().is_empty() && !holmes_kernel::is_synthetic_role(p) => {
                ServerSessionScopeWarning::SharedServerPrincipalWarning {
                    principal: p.to_string(),
                    parent_slot_id: base_slot.trim().to_string(),
                }
            }
            _ => ServerSessionScopeWarning::ClientOnlyIsolated,
        };

        guard.insert(
            child_key,
            OriginSessionSlotState {
                origin_or_host: normalize_host_or_origin_key(origin),
                slot_id: child_slot.trim().to_string(),
                principal,
                parent_slot_id: Some(base_slot.trim().to_string()),
                credential_epoch,
                cookies,
                ephemeral_secrets,
                verified_authenticated,
                verified_on_path: None,
                scope_warning: warning.clone(),
            },
        );

        warning
    }

    /// Assess dual-boundary server revocation hazard before sending a request on `slot_id`.
    pub fn evaluate_mutation_hazard(
        &self,
        origin: &str,
        slot_id: &str,
        endpoint_path: &str,
    ) -> ServerSessionScopeWarning {
        let key = slot_map_key(origin, slot_id);
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = guard.get(&key) else {
            return ServerSessionScopeWarning::ClientOnlyIsolated;
        };
        if is_principal_wide_revocation_path(endpoint_path)
            && let Some(ref p) = slot.principal
            && !holmes_kernel::is_synthetic_role(p)
        {
            return ServerSessionScopeWarning::PrincipalWideRevocationRisk {
                principal: p.clone(),
                parent_slot_id: slot.parent_slot_id.clone(),
                endpoint_path: endpoint_path.to_string(),
            };
        }
        slot.scope_warning.clone()
    }

    /// Promote a slot to `verified_authenticated = true` once a protected non-login endpoint
    /// returns `2xx` using that slot's session material (`Review §4.6` Signal 4).
    pub fn record_protected_endpoint_2xx(
        &self,
        origin: &str,
        slot_id: &str,
        endpoint_path: &str,
    ) -> bool {
        if is_principal_wide_revocation_path(endpoint_path) {
            return false;
        }
        let path_lc = endpoint_path.to_ascii_lowercase();
        if ["/login", "/signin", "/auth", "/public", "/health", "/ping"]
            .iter()
            .any(|p| path_lc.starts_with(p))
        {
            return false;
        }
        let key = slot_map_key(origin, slot_id);
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = guard.get_mut(&key)
            && !slot.cookies.is_empty()
        {
            slot.verified_authenticated = true;
            slot.verified_on_path = Some(endpoint_path.to_string());
            return true;
        }
        false
    }

    pub fn slot_snapshot(&self, origin: &str, slot_id: &str) -> Option<OriginSessionSlotState> {
        let key = slot_map_key(origin, slot_id);
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&key).cloned()
    }

    pub fn register_refresh_recipe(&self, recipe: SessionRefreshRecipe) {
        let key = format!(
            "{}:{}",
            normalize_host_or_origin_key(&recipe.origin),
            recipe.profile_name.trim().to_ascii_lowercase()
        );
        self.refresh_recipes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, recipe);
    }

    pub fn lookup_refresh_recipe(
        &self,
        origin_or_url: &str,
        profile_name: &str,
    ) -> Option<SessionRefreshRecipe> {
        let host_key = normalize_host_or_origin_key(origin_or_url);
        let prof_lc = profile_name.trim().to_ascii_lowercase();
        let exact = format!("{host_key}:{prof_lc}");
        let wildcard = format!("{host_key}:*");
        let guard = self
            .refresh_recipes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(&exact).or_else(|| guard.get(&wildcard)).cloned()
    }

    pub fn pin_slot_user_agent(&self, origin_or_url: &str, slot_id: &str, ua: &str) {
        let trimmed = ua.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = slot_map_key(origin_or_url, slot_id);
        self.pinned_user_agents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, trimmed.to_string());
    }

    pub fn slot_pinned_user_agent(&self, origin_or_url: &str, slot_id: &str) -> Option<String> {
        let key = slot_map_key(origin_or_url, slot_id);
        self.pinned_user_agents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
    }
}
