//! First-class deterministic JWT cryptographic inspection (`JwtCryptoFacts`) shared by
//! Truth Gate #2 (`BlindJudgePacket`) and finding proposal/triage gates.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::blind_judge_packet::clip_str_utf8;

/// Deterministic cryptographic properties extracted from a JWT-bearing credential header.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtCryptoFacts {
    pub in_vault: bool,
    pub alg_none_unsigned: bool,
    pub empty_secret_hs256_forged: bool,
    pub extracted_claims: BTreeSet<String>,
}

impl JwtCryptoFacts {
    /// Render the canonical Blind Judge credential annotation tags.
    pub fn crypto_tags(&self) -> Vec<&'static str> {
        let mut tags = Vec::new();
        if !self.in_vault {
            tags.push("in_vault=false");
        }
        if self.alg_none_unsigned {
            tags.push("alg_none_unsigned=true");
        }
        if self.empty_secret_hs256_forged {
            tags.push("empty_secret_hs256_forged=true");
        }
        tags
    }
}

fn decode_b64url_bytes(segment: &str) -> Option<Vec<u8>> {
    if segment.len() > 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(segment.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in segment.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn hmac_sha256_empty_key(msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut inner = Sha256::new();
    inner.update([0x36u8; 64]);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update([0x5cu8; 64]);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Detect `(alg_none_unsigned, empty_secret_hs256_forged)` across any JWT tokens in `raw`.
pub fn detect_unkeyed_or_empty_secret_jwt(raw: &str) -> (bool, bool) {
    let mut alg_none = false;
    let mut empty_hs256 = false;
    for tok in raw.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '=' | '"')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && let Some(hdr_bytes) = decode_b64url_bytes(parts[0])
            && let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes)
        {
            let alg = hdr_json
                .get("alg")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if alg.eq_ignore_ascii_case("none") || parts[2].is_empty() {
                alg_none = true;
            } else if alg.eq_ignore_ascii_case("HS256")
                && let Some(sig_bytes) = decode_b64url_bytes(parts[2])
            {
                let signing_input = format!("{}.{}", parts[0], parts[1]);
                if sig_bytes.as_slice() == hmac_sha256_empty_key(signing_input.as_bytes()) {
                    empty_hs256 = true;
                }
            }
        }
    }
    (alg_none, empty_hs256)
}

/// Extract desensitized identity claims (`sub`, `id`, `userId`, `orgId`, `email`, `role`, etc.)
/// from any JWT payload segments in `raw` without exposing raw secret tokens.
pub fn extract_jwt_identity_claims(raw: &str, out: &mut BTreeSet<String>) {
    for tok in raw.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '=' | '"')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && let Some(decoded) = decode_b64url_bytes(parts[1])
            && let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&decoded)
            && let Some(obj) = claims.as_object()
        {
            for claim_key in [
                "sub",
                "id",
                "userId",
                "user_id",
                "orgId",
                "org_id",
                "tenantId",
                "tenant_id",
                "email",
                "username",
                "role",
            ] {
                if out.len() >= 12 {
                    break;
                }
                if let Some(val) = obj.get(claim_key) {
                    let rendered = match val {
                        serde_json::Value::String(s) if !s.trim().is_empty() => {
                            Some(clip_str_utf8(s.trim(), 96))
                        }
                        serde_json::Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    };
                    if let Some(r) = rendered {
                        out.insert(format!("{claim_key}={r}"));
                    }
                }
            }
        }
    }
}

/// Inspect a credential header value (`Authorization`, `Cookie`, `X-Auth-Token`, etc.) for
/// deterministic JWT cryptographic facts (`in_vault`, `alg:none`, empty-key `HS256`, claims).
///
/// Returns `None` when `header_val` contains no 3-part JWT with a valid JSON header segment.
pub fn inspect_credential_header_crypto_facts(
    header_val: &str,
    vault_literals: &BTreeSet<String>,
) -> Option<JwtCryptoFacts> {
    let mut found_jwt = false;
    let mut token_in_vault = false;
    for tok in header_val.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '=' | '"')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && let Some(hdr_bytes) = decode_b64url_bytes(parts[0])
            && let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes)
            && hdr_json.is_object()
        {
            found_jwt = true;
            if tok.len() >= 12
                && vault_literals
                    .iter()
                    .any(|lit| lit.len() >= 12 && (tok.contains(lit.as_str()) || lit.contains(tok)))
            {
                token_in_vault = true;
            }
        }
    }
    if !found_jwt {
        return None;
    }
    let in_vault = token_in_vault
        || vault_literals
            .iter()
            .any(|lit| lit.len() >= 12 && header_val.contains(lit.as_str()));
    let (alg_none_unsigned, empty_secret_hs256_forged) =
        detect_unkeyed_or_empty_secret_jwt(header_val);
    let mut extracted_claims = BTreeSet::new();
    extract_jwt_identity_claims(header_val, &mut extracted_claims);

    Some(JwtCryptoFacts {
        in_vault,
        alg_none_unsigned,
        empty_secret_hs256_forged,
        extracted_claims,
    })
}
