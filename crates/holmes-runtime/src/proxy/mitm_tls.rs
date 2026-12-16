//! HTTPS `CONNECT` tunnel validation, TLS-handshake smuggling guard, and upstream HTTP/SOCKS5/TLS chaining.
//!
//! Note (`v4.6.3` `BP4`): `CONNECT` tunnels act as opaque end-to-end encrypted TLS passthrough
//! without MITM interception; neither `CONNECT` tunnel payloads nor raw TCP streams are rewritten
//! by `AmbientWirePipeline` (only plaintext `http://` forwarding in `listener.rs` and direct
//! `RuntimeBroker` requests are rewritten).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use holmes_kernel::{ActorRole, DenialKind, ExecutionRecord, ExecutionStatus};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{HEADER_READ_TIMEOUT, ProxyState, UPSTREAM_CONNECT_TIMEOUT};
use crate::{RuntimeEvent, now_ms};

/// Returns `true` when `(host, port)` is covered in `case.targets` exclusively by plaintext
/// `http://` targets (or non-TLS `HostPort` HTTP targets), meaning a raw `CONNECT` tunnel has no
/// legitimate TLS purpose and would bypass HTTP path-level guardrails (`#73`).
pub(super) fn is_plaintext_only_http_scope_target(
    case: &holmes_kernel::CaseState,
    host: &str,
    port: u16,
) -> bool {
    let mut matched_plaintext = false;
    for t in case.targets.values() {
        if !t.matches_network(host, Some(port)) {
            continue;
        }
        match t {
            holmes_kernel::TargetSpec::WebOrigin { origin, .. } => {
                let lc = origin.trim().to_ascii_lowercase();
                if lc.starts_with("https://") {
                    return false;
                }
                if lc.starts_with("http://") {
                    matched_plaintext = true;
                } else {
                    return false;
                }
            }
            holmes_kernel::TargetSpec::HostPort {
                protocol: Some(proto),
                ..
            } => {
                let lc = proto.trim().to_ascii_lowercase();
                if lc == "http" {
                    matched_plaintext = true;
                } else {
                    return false;
                }
            }
            _ => {
                return false;
            }
        }
    }
    matched_plaintext
}

/// Inspect the very first client byte entering an established `CONNECT` tunnel (`#73`):
/// genuine TLS 1.0–1.3 handshakes ALWAYS begin with `ContentType::Handshake` (`0x16`).
/// If a sandboxed script attempts to smuggle plaintext HTTP (`GET `, `POST`, `DELETE`, `PRI *`)
/// over `CONNECT` on a `HostPort` / wildcard / CIDR target, abort BEFORE forwarding a single byte
/// to `upstream` and record a `Denied` execution on the ledger.
pub(super) async fn relay_tls_only_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    state: &Arc<ProxyState>,
    exec_id: &str,
    host: &str,
    port: u16,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    upstream: &mut S,
) -> std::io::Result<()> {
    let mut first_buf = [0u8; 4096];
    let first_read =
        tokio::time::timeout(HEADER_READ_TIMEOUT, client_stream.read(&mut first_buf)).await;
    let n = match first_read {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(()),
    };
    if first_buf[0] != 0x16 {
        let store = state.store.clone();
        let events = state.events.clone();
        let eid = exec_id.to_string();
        let tgt = format!("{host}:{port}");
        let preview = format!("CONNECT {host}:{port}");
        let task_hint = crate::broker::current_active_attempt_id();
        let _ = tokio::task::spawn_blocking(move || {
            if !store.directory().join("events.jsonl").is_file() {
                return;
            }
            let mut rec = ExecutionRecord {
                id: eid,
                actor: ActorRole::Worker,
                actor_id: "egress-proxy".into(),
                tool: "proxy_connect".into(),
                target: Some(tgt),
                args_preview: preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: std::collections::BTreeSet::new(),
                started_at_ms,
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(
                    "non-TLS plaintext payload rejected inside CONNECT tunnel (expected TLS ClientHello 0x16)"
                        .into(),
                ),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            };
            super::capture::stamp_proxy_execution_attempt_with_hint(&store, task_hint, &mut rec);
            if let Ok(updated) = store.record_execution(rec) {
                let _ = events.send(RuntimeEvent::CaseUpdated {
                    case_id: updated.case_id.clone(),
                    revision: updated.revision,
                });
            }
        })
        .await;
        if first_buf[0].is_ascii_alphabetic() {
            let body = "plaintext HTTP inside CONNECT tunnel is forbidden; use HTTP proxy requests";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nX-Holmes-Proxy-Blocked: 1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = client_stream.write_all(resp.as_bytes()).await;
        }
        return Ok(());
    }
    upstream.write_all(&first_buf[..n]).await?;
    upstream.flush().await?;
    let _ = tokio::io::copy_bidirectional(client_stream, upstream).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_via_upstream_proxy(
    state: &Arc<ProxyState>,
    exec_id: &str,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    up_cfg: &holmes_kernel::UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    pinned_addrs: &[SocketAddr],
) -> std::result::Result<(), String> {
    let up_host = up_cfg.clean_host();
    if up_host.is_empty() {
        return Err("upstream proxy missing host".into());
    }
    let up_port = up_cfg.port;
    let sch = up_cfg.normalized_scheme();

    let tcp = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((up_host.as_str(), up_port)),
    )
    .await
    .map_err(|_| "upstream proxy TCP connect timed out".to_string())?
    .map_err(|e| format!("upstream proxy connect error: {e}"))?;

    let proxy_auth_hdr = match up_cfg.auth_mode {
        holmes_kernel::UpstreamProxyAuthMode::None => None,
        holmes_kernel::UpstreamProxyAuthMode::Basic => {
            let u = up_cfg.username.as_deref().unwrap_or("");
            let p = up_cfg.password.as_deref().unwrap_or("");
            if !u.is_empty() || !p.is_empty() {
                let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                Some(format!("Basic {b64}"))
            } else {
                None
            }
        }
        holmes_kernel::UpstreamProxyAuthMode::CustomHeader => up_cfg
            .custom_auth_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
            .map(ToOwned::to_owned),
    };

    match sch.as_str() {
        "http" => {
            let mut stream = tcp;
            http_connect_tunnel(
                state,
                exec_id,
                started_at_ms,
                client_stream,
                &mut stream,
                target_host,
                target_port,
                proxy_auth_hdr.as_deref(),
            )
            .await
        }
        "https" => {
            let tls_connector = build_upstream_tls_connector(up_cfg.tls_insecure)?;
            let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(up_host)
                .map_err(|e| format!("invalid upstream TLS server name: {e}"))?;
            let mut tls_stream = tokio::time::timeout(
                UPSTREAM_CONNECT_TIMEOUT,
                tls_connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| "upstream proxy TLS handshake timed out".to_string())?
            .map_err(|e| format!("upstream proxy TLS handshake failed: {e}"))?;
            http_connect_tunnel(
                state,
                exec_id,
                started_at_ms,
                client_stream,
                &mut tls_stream,
                target_host,
                target_port,
                proxy_auth_hdr.as_deref(),
            )
            .await
        }
        "socks5" | "socks5h" => {
            let mut stream = tcp;
            let socks_target_ip = if sch == "socks5" && !up_cfg.trust_proxy_dns {
                pinned_addrs.first().map(SocketAddr::ip)
            } else {
                None
            };
            let socks_creds = if up_cfg.auth_mode == holmes_kernel::UpstreamProxyAuthMode::Basic {
                let u = up_cfg.username.as_deref().unwrap_or("");
                let p = up_cfg.password.as_deref().unwrap_or("");
                (!u.is_empty() || !p.is_empty()).then_some((u, p))
            } else {
                None
            };
            socks5_connect_tunnel(
                state,
                exec_id,
                started_at_ms,
                client_stream,
                &mut stream,
                target_host,
                target_port,
                socks_target_ip,
                socks_creds,
            )
            .await
        }
        other => Err(format!("unsupported upstream proxy scheme '{other}'")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn http_connect_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    state: &Arc<ProxyState>,
    exec_id: &str,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    upstream: &mut S,
    host: &str,
    port: u16,
    proxy_auth_header_val: Option<&str>,
) -> std::result::Result<(), String> {
    let host_authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut connect_req = format!(
        "CONNECT {host_authority} HTTP/1.1\r\nHost: {host_authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth_val) = proxy_auth_header_val {
        connect_req.push_str(&format!("Proxy-Authorization: {auth_val}\r\n"));
    }
    connect_req.push_str("\r\n");

    upstream
        .write_all(connect_req.as_bytes())
        .await
        .map_err(|e| format!("upstream proxy CONNECT write failed: {e}"))?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_done = tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        while resp_buf.len() < 8192 {
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<Option<usize>, std::io::Error>(Some(pos + 4));
            }
        }
        Ok(None)
    })
    .await
    .map_err(|_| "upstream proxy CONNECT response timed out".to_string())?
    .map_err(|e| format!("upstream proxy CONNECT read failed: {e}"))?;

    let Some(hdr_end) = header_done else {
        return Err("upstream proxy closed connection before CONNECT response".into());
    };
    let status_line = String::from_utf8_lossy(&resp_buf[..hdr_end]);
    if !status_line
        .lines()
        .next()
        .is_some_and(|l| l.contains(" 200"))
    {
        return Err(format!(
            "upstream proxy CONNECT rejected: {}",
            status_line.lines().next().unwrap_or("non-200")
        ));
    }
    client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    if hdr_end < resp_buf.len() {
        client_stream
            .write_all(&resp_buf[hdr_end..])
            .await
            .map_err(|e| e.to_string())?;
    }
    let _ = relay_tls_only_tunnel(
        state,
        exec_id,
        host,
        port,
        started_at_ms,
        client_stream,
        upstream,
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn socks5_connect_tunnel(
    state: &Arc<ProxyState>,
    exec_id: &str,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    upstream: &mut TcpStream,
    host: &str,
    port: u16,
    pinned_ip: Option<IpAddr>,
    creds: Option<(&str, &str)>,
) -> std::result::Result<(), String> {
    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, async {
        if creds.is_some() {
            upstream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            upstream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut method_reply = [0u8; 2];
        upstream.read_exact(&mut method_reply).await?;
        if method_reply[0] != 0x05 || method_reply[1] == 0xff {
            return Err(std::io::Error::other(
                "SOCKS5 proxy rejected authentication methods",
            ));
        }
        if method_reply[1] == 0x02 {
            let Some((u, p)) = creds else {
                return Err(std::io::Error::other(
                    "SOCKS5 proxy requires username/password authentication",
                ));
            };
            if u.len() > 255 || p.len() > 255 {
                return Err(std::io::Error::other("SOCKS5 credentials exceed 255 bytes"));
            }
            let mut auth_pkt = Vec::with_capacity(3 + u.len() + p.len());
            auth_pkt.push(0x01);
            auth_pkt.push(u.len() as u8);
            auth_pkt.extend_from_slice(u.as_bytes());
            auth_pkt.push(p.len() as u8);
            auth_pkt.extend_from_slice(p.as_bytes());
            upstream.write_all(&auth_pkt).await?;
            let mut auth_reply = [0u8; 2];
            upstream.read_exact(&mut auth_reply).await?;
            if auth_reply[1] != 0x00 {
                return Err(std::io::Error::other("SOCKS5 authentication failed"));
            }
        } else if method_reply[1] != 0x00 {
            return Err(std::io::Error::other(format!(
                "unsupported SOCKS5 auth method 0x{:02x}",
                method_reply[1]
            )));
        }

        let clean_host = host.trim_matches(['[', ']']);
        let mut req = vec![0x05, 0x01, 0x00];
        if let Some(IpAddr::V4(v4)) = pinned_ip {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        } else if let Some(IpAddr::V6(v6)) = pinned_ip {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        } else if let Ok(v4) = clean_host.parse::<Ipv4Addr>() {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        } else if let Ok(v6) = clean_host.parse::<std::net::Ipv6Addr>() {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        } else {
            if clean_host.len() > 255 {
                return Err(std::io::Error::other("SOCKS5 domain exceeds 255 bytes"));
            }
            req.push(0x03);
            req.push(clean_host.len() as u8);
            req.extend_from_slice(clean_host.as_bytes());
        }
        req.extend_from_slice(&port.to_be_bytes());
        upstream.write_all(&req).await?;

        let mut head = [0u8; 4];
        upstream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(std::io::Error::other(format!(
                "SOCKS5 CONNECT failed with reply code 0x{:02x}",
                head[1]
            )));
        }
        match head[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                upstream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                upstream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                upstream.read_exact(&mut dlen).await?;
                let mut skip = vec![0u8; dlen[0] as usize + 2];
                upstream.read_exact(&mut skip).await?;
            }
            other => {
                return Err(std::io::Error::other(format!(
                    "SOCKS5 unknown ATYP 0x{other:02x}"
                )));
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| "SOCKS5 handshake timed out".to_string())?
    .map_err(|e| e.to_string())?;

    client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let _ = relay_tls_only_tunnel(
        state,
        exec_id,
        host,
        port,
        started_at_ms,
        client_stream,
        upstream,
    )
    .await;
    Ok(())
}

#[derive(Debug)]
struct InsecureUpstreamCertVerifier(Arc<tokio_rustls::rustls::crypto::CryptoProvider>);

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for InsecureUpstreamCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::ServerCertVerified,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn load_pem_certs_from_file(
    path: &str,
) -> Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>> {
    let Ok(pem_text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut certs = Vec::new();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut rest = pem_text.as_str();
    while let Some(s_idx) = rest.find(begin) {
        let after_begin = &rest[s_idx + begin.len()..];
        let Some(e_idx) = after_begin.find(end) else {
            break;
        };
        let b64_clean: String = after_begin[..e_idx]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&b64_clean) {
            certs.push(tokio_rustls::rustls::pki_types::CertificateDer::from(der));
        }
        rest = &after_begin[e_idx + end.len()..];
    }
    certs
}

fn build_upstream_tls_connector(
    cfg_tls_insecure: bool,
) -> std::result::Result<tokio_rustls::TlsConnector, String> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let insecure = cfg_tls_insecure
        || std::env::var("HOLMES_UPSTREAM_TLS_INSECURE")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });
    if insecure {
        let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureUpstreamCertVerifier(provider)))
            .with_no_client_auth();
        return Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)));
    }
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(ca_path) = std::env::var("HOLMES_UPSTREAM_CA_BUNDLE")
        && !ca_path.trim().is_empty()
    {
        for cert in load_pem_certs_from_file(ca_path.trim()) {
            let _ = roots.add(cert);
        }
    }
    let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}
