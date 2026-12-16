//! Low-level wire race transport (`WS2.1` & `R3`):
//! - **RFC 9113 `H2SinglePacket`**: Single-connection frame-multiplexed HTTP/2 race gate
//!   (TLS ALPN `h2` or cleartext `h2c` prior-knowledge). Pre-stages all `2..=20` stream
//!   `HEADERS` and `body[..len - 1]` `DATA` frames, absorbs network RTT jitter for `settle_ms`,
//!   and flushes all terminal `DATA (END_STREAM = 1)` frames inside **one contiguous buffer**
//!   via **one single `write_all` syscall** (`<= 200` bytes total, fitting a single TLS Record
//!   and single TCP MSS).
//! - **HTTP/1.1 `H1LastByte`**: Multi-socket pinned TCP/TLS last-byte gate. Pre-stages all
//!   request bytes except the final `1` byte across `N` dedicated `TCP_NODELAY` connections,
//!   soaks `settle_ms`, and releases the final byte simultaneously across a `tokio::sync::Barrier`.
//! - **Honest Protocol Degradation (`R3`)**: If a target requested under `H2SinglePacket` only
//!   negotiates HTTP/1.1 (or spans multiple origins), transparently degrades to `H1LastByte`
//!   and explicitly reports `degraded_from = Some("h2_single_packet")` and
//!   `negotiated_protocol = "http/1.1"` in [`HttpCohortTelemetry`]. Client-side single-packet
//!   release never claims server-side simultaneous transaction execution without persistent
//!   readback (`verify_steps`).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use holmes_kernel::{ActorRole, EndpointSignal, ExecutionRecord, ExecutionStatus};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use url::Url;
use uuid::Uuid;

use crate::broker::http_client::wire_observation_with_state;
use crate::broker::{
    HttpBatchItemOutcome, HttpBatchResponse, HttpCohortResponse, HttpCohortTelemetry,
    HttpProbeRequest, MAX_HTTP_CAPTURE_BYTES, RuntimeBroker, detect_binary_response,
};
use crate::{Result, RuntimeError, now_ms};

const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const H2_FRAME_DATA: u8 = 0x0;
const H2_FRAME_HEADERS: u8 = 0x1;
const H2_FRAME_RST_STREAM: u8 = 0x3;
const H2_FRAME_SETTINGS: u8 = 0x4;
const H2_FRAME_PING: u8 = 0x6;
const H2_FRAME_GOAWAY: u8 = 0x7;
const H2_FRAME_WINDOW_UPDATE: u8 = 0x8;
const H2_FRAME_CONTINUATION: u8 = 0x9;

const H2_FLAG_END_STREAM: u8 = 0x1;
const H2_FLAG_ACK: u8 = 0x1;
const H2_FLAG_END_HEADERS: u8 = 0x4;
const H2_FLAG_PADDED: u8 = 0x8;
const H2_FLAG_PRIORITY: u8 = 0x20;

const RAW_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RAW_IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct PreparedRaceStream {
    pub index: usize,
    pub label: Option<String>,
    pub req: HttpProbeRequest,
    pub parsed_url: Url,
    pub method_upper: String,
    pub role: String,
    pub sent_headers: BTreeMap<String, String>,
    pub pinned_addr: SocketAddr,
    pub tls_insecure: bool,
}

#[derive(Debug)]
struct RawWireExchange {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    started_at_ms: u64,
}

enum RawRaceIo {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for RawRaceIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RawRaceIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
struct InsecureRaceCertVerifier(Arc<tokio_rustls::rustls::crypto::CryptoProvider>);

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for InsecureRaceCertVerifier {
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

fn build_race_tls_connector(
    tls_insecure: bool,
    alpn_protocols: &[&[u8]],
) -> std::result::Result<tokio_rustls::TlsConnector, String> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let env_insecure = std::env::var("HOLMES_UPSTREAM_TLS_INSECURE")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let mut cfg = if tls_insecure || env_insecure {
        tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureRaceCertVerifier(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

async fn connect_pinned_io(
    addr: SocketAddr,
    host: &str,
    is_tls: bool,
    alpn: &[&[u8]],
    tls_insecure: bool,
) -> std::result::Result<(RawRaceIo, Option<String>), String> {
    let tcp = tokio::time::timeout(RAW_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connect timeout to {addr}"))?
        .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
    let _ = tcp.set_nodelay(true);
    if !is_tls {
        return Ok((RawRaceIo::Plain(tcp), None));
    }
    let connector = build_race_tls_connector(tls_insecure, alpn)?;
    let clean_host = host.trim_matches(['[', ']']).to_string();
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(clean_host)
        .map_err(|e| format!("invalid TLS ServerName '{host}': {e}"))?;
    let tls = tokio::time::timeout(RAW_CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| format!("TLS handshake timeout to {host} ({addr})"))?
        .map_err(|e| format!("TLS handshake to {host} ({addr}) failed: {e}"))?;
    let negotiated = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string());
    Ok((RawRaceIo::Tls(Box::new(tls)), negotiated))
}

// ---------------------------------------------------------------------------
// RFC 7541 HPACK Static Table, Huffman Decoder & Literal Header Codec
// ---------------------------------------------------------------------------

const HPACK_STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

const HPACK_HUFFMAN_TABLE: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

#[derive(Default)]
struct HuffmanNode {
    children: [usize; 2],
    symbol: Option<u16>,
}

fn huffman_trie() -> &'static Vec<HuffmanNode> {
    static TRIE: OnceLock<Vec<HuffmanNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffmanNode::default()];
        for (sym, &(code, bits)) in HPACK_HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for shift in (0..bits).rev() {
                let bit = ((code >> shift) & 1) as usize;
                if nodes[cur].children[bit] == 0 {
                    let next_idx = nodes.len();
                    nodes.push(HuffmanNode::default());
                    nodes[cur].children[bit] = next_idx;
                }
                cur = nodes[cur].children[bit];
            }
            nodes[cur].symbol = Some(sym as u16);
        }
        nodes
    })
}

pub(crate) fn hpack_huffman_decode(src: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut cur = 0usize;
    let mut rem_bits = 0u8;
    let mut all_ones = true;
    for &byte in src {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = trie[cur].children[bit];
            if next == 0 {
                return Err("invalid HPACK Huffman bit sequence".into());
            }
            cur = next;
            rem_bits += 1;
            all_ones = all_ones && bit == 1;
            if let Some(sym) = trie[cur].symbol {
                if sym == 256 {
                    return Err("unexpected EOS symbol in HPACK Huffman stream".into());
                }
                out.push(sym as u8);
                cur = 0;
                rem_bits = 0;
                all_ones = true;
            }
        }
    }
    if cur != 0 && (rem_bits > 7 || !all_ones) {
        return Err("truncated or non-1-padded HPACK Huffman tail".into());
    }
    Ok(out)
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, high_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(high_mask | (val as u8));
        return;
    }
    out.push(high_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn hpack_encode_raw_str(out: &mut Vec<u8>, bytes: &[u8]) {
    hpack_encode_int(out, 7, 0x00, bytes.len());
    out.extend_from_slice(bytes);
}

fn hpack_encode_literal_without_indexing(out: &mut Vec<u8>, name_lc: &str, value: &str) {
    out.push(0x00);
    hpack_encode_raw_str(out, name_lc.as_bytes());
    hpack_encode_raw_str(out, value.as_bytes());
}

#[derive(Default)]
struct HpackDecoder {
    dynamic_table: VecDeque<(String, String)>,
    dynamic_size: usize,
    max_dynamic_size: usize,
}

impl HpackDecoder {
    fn new() -> Self {
        Self {
            dynamic_table: VecDeque::new(),
            dynamic_size: 0,
            max_dynamic_size: 4096,
        }
    }

    fn evict_to_fit(&mut self) {
        while self.dynamic_size > self.max_dynamic_size {
            let Some((k, v)) = self.dynamic_table.pop_back() else {
                self.dynamic_size = 0;
                break;
            };
            self.dynamic_size = self.dynamic_size.saturating_sub(k.len() + v.len() + 32);
        }
    }

    fn insert_dynamic(&mut self, name: String, value: String) {
        let entry_sz = name.len() + value.len() + 32;
        if entry_sz > self.max_dynamic_size {
            self.dynamic_table.clear();
            self.dynamic_size = 0;
            return;
        }
        self.dynamic_table.push_front((name, value));
        self.dynamic_size += entry_sz;
        self.evict_to_fit();
    }

    fn lookup_index(&self, idx: usize) -> std::result::Result<(String, String), String> {
        if idx == 0 {
            return Err("HPACK index 0 is invalid".into());
        }
        if idx <= HPACK_STATIC_TABLE.len() {
            let (k, v) = HPACK_STATIC_TABLE[idx - 1];
            return Ok((k.to_string(), v.to_string()));
        }
        let dyn_idx = idx - HPACK_STATIC_TABLE.len() - 1;
        self.dynamic_table
            .get(dyn_idx)
            .cloned()
            .ok_or_else(|| format!("HPACK dynamic index {idx} out of bounds"))
    }

    fn decode_int(
        buf: &[u8],
        pos: &mut usize,
        prefix_bits: u8,
    ) -> std::result::Result<usize, String> {
        if *pos >= buf.len() {
            return Err("unexpected EOF decoding HPACK int".into());
        }
        let max_prefix = (1usize << prefix_bits) - 1;
        let mut val = (buf[*pos] as usize) & max_prefix;
        *pos += 1;
        if val < max_prefix {
            return Ok(val);
        }
        let mut shift = 0u32;
        loop {
            if *pos >= buf.len() {
                return Err("unexpected EOF in HPACK varint continuation".into());
            }
            let b = buf[*pos];
            *pos += 1;
            val = val
                .checked_add(((b & 0x7f) as usize) << shift)
                .ok_or("HPACK integer overflow")?;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
            if shift > 28 {
                return Err("HPACK integer shift overflow".into());
            }
        }
        Ok(val)
    }

    fn decode_str(buf: &[u8], pos: &mut usize) -> std::result::Result<String, String> {
        if *pos >= buf.len() {
            return Err("unexpected EOF decoding HPACK string".into());
        }
        let is_huffman = (buf[*pos] & 0x80) != 0;
        let len = Self::decode_int(buf, pos, 7)?;
        if *pos + len > buf.len() {
            return Err("HPACK string exceeds header block bounds".into());
        }
        let raw = &buf[*pos..*pos + len];
        *pos += len;
        let bytes = if is_huffman {
            hpack_huffman_decode(raw)?
        } else {
            raw.to_vec()
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn decode_block(&mut self, block: &[u8]) -> std::result::Result<Vec<(String, String)>, String> {
        let mut pos = 0usize;
        let mut headers = Vec::new();
        while pos < block.len() {
            let first = block[pos];
            if (first & 0x80) != 0 {
                let idx = Self::decode_int(block, &mut pos, 7)?;
                headers.push(self.lookup_index(idx)?);
            } else if (first & 0x40) != 0 {
                let idx = Self::decode_int(block, &mut pos, 6)?;
                let name = if idx == 0 {
                    Self::decode_str(block, &mut pos)?
                } else {
                    self.lookup_index(idx)?.0
                };
                let value = Self::decode_str(block, &mut pos)?;
                self.insert_dynamic(name.clone(), value.clone());
                headers.push((name, value));
            } else if (first & 0x20) != 0 {
                let new_max = Self::decode_int(block, &mut pos, 5)?;
                self.max_dynamic_size = new_max.min(65_536);
                self.evict_to_fit();
            } else {
                let idx = Self::decode_int(block, &mut pos, 4)?;
                let name = if idx == 0 {
                    Self::decode_str(block, &mut pos)?
                } else {
                    self.lookup_index(idx)?.0
                };
                let value = Self::decode_str(block, &mut pos)?;
                headers.push((name, value));
            }
        }
        Ok(headers)
    }
}

// ---------------------------------------------------------------------------
// RFC 9113 HTTP/2 Raw Frame Serializer & Single-Packet Multiplexer
// ---------------------------------------------------------------------------

pub(crate) fn append_h2_frame(
    out: &mut Vec<u8>,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    let sid = stream_id & 0x7fff_ffff;
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
}

fn build_client_h2_preface_and_settings() -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(H2_CLIENT_PREFACE);
    // SETTINGS: ENABLE_PUSH (0x2) = 0, INITIAL_WINDOW_SIZE (0x4) = 1_048_576.
    let mut settings_payload = Vec::with_capacity(12);
    settings_payload.extend_from_slice(&2u16.to_be_bytes());
    settings_payload.extend_from_slice(&0u32.to_be_bytes());
    settings_payload.extend_from_slice(&4u16.to_be_bytes());
    settings_payload.extend_from_slice(&1_048_576u32.to_be_bytes());
    append_h2_frame(&mut buf, H2_FRAME_SETTINGS, 0, 0, &settings_payload);
    // Connection-level WINDOW_UPDATE (+15 MiB).
    append_h2_frame(
        &mut buf,
        H2_FRAME_WINDOW_UPDATE,
        0,
        0,
        &15_728_640u32.to_be_bytes(),
    );
    buf
}

fn authority_for_url(parsed: &Url) -> String {
    let host = parsed.host_str().unwrap_or("localhost");
    match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

fn path_and_query(parsed: &Url) -> String {
    let p = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    match parsed.query() {
        Some(q) => format!("{p}?{q}"),
        None => p.to_string(),
    }
}

fn encode_h2_request_header_block(stream: &PreparedRaceStream, body_len: usize) -> Vec<u8> {
    let mut block = Vec::with_capacity(256);
    let authority = authority_for_url(&stream.parsed_url);
    let pq = path_and_query(&stream.parsed_url);
    hpack_encode_literal_without_indexing(&mut block, ":method", &stream.method_upper);
    hpack_encode_literal_without_indexing(&mut block, ":scheme", stream.parsed_url.scheme());
    hpack_encode_literal_without_indexing(&mut block, ":authority", &authority);
    hpack_encode_literal_without_indexing(&mut block, ":path", &pq);

    let mut has_cl = false;
    let mut has_ua = false;
    for (k, v) in &stream.sent_headers {
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty()
            || kl.starts_with(':')
            || matches!(
                kl.as_str(),
                "host"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
            )
        {
            continue;
        }
        if kl == "content-length" {
            has_cl = true;
        }
        if kl == "user-agent" {
            has_ua = true;
        }
        hpack_encode_literal_without_indexing(&mut block, &kl, v);
    }
    if !has_cl && (body_len > 0 || matches!(stream.method_upper.as_str(), "POST" | "PUT" | "PATCH"))
    {
        hpack_encode_literal_without_indexing(&mut block, "content-length", &body_len.to_string());
    }
    if !has_ua {
        hpack_encode_literal_without_indexing(
            &mut block,
            "user-agent",
            crate::broker::DEFAULT_BROWSER_USER_AGENT,
        );
    }
    block
}

#[derive(Default)]
struct H2StreamAccum {
    header_block: Vec<u8>,
    headers_complete: bool,
    decoded_headers: Vec<(String, String)>,
    status: Option<u16>,
    body: Vec<u8>,
    done: bool,
    error: Option<String>,
}

async fn read_exact_h2_frame<R: AsyncRead + Unpin>(
    io: &mut R,
    prefetched_hdr: &mut Option<[u8; 9]>,
) -> std::result::Result<(u8, u8, u32, Vec<u8>), String> {
    let hdr = match prefetched_hdr.take() {
        Some(h) => h,
        None => {
            let mut h = [0u8; 9];
            io.read_exact(&mut h)
                .await
                .map_err(|e| format!("H2 frame header read failed: {e}"))?;
            h
        }
    };
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    if len > 1_048_576 {
        return Err(format!("H2 frame payload too large ({len} bytes)"));
    }
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; len];
    if len > 0 {
        io.read_exact(&mut payload)
            .await
            .map_err(|e| format!("H2 frame payload read failed: {e}"))?;
    }
    Ok((frame_type, flags, stream_id, payload))
}

async fn execute_h2_single_packet_on_io(
    mut io: RawRaceIo,
    mut prefetched_first_hdr: Option<[u8; 9]>,
    preface_already_sent: bool,
    negotiated_proto: String,
    streams: &[PreparedRaceStream],
    settle_ms: u64,
) -> std::result::Result<
    (
        Vec<std::result::Result<RawWireExchange, String>>,
        u64,
        u64,
        usize,
        String,
    ),
    String,
> {
    if !preface_already_sent {
        let preface = build_client_h2_preface_and_settings();
        io.write_all(&preface)
            .await
            .map_err(|e| format!("H2 client preface write failed: {e}"))?;
        io.flush()
            .await
            .map_err(|e| format!("H2 client preface flush failed: {e}"))?;
    }

    // Consume initial server SETTINGS frame and acknowledge it before staging streams.
    let (ft0, fl0, sid0, _pl0) = tokio::time::timeout(
        Duration::from_secs(3),
        read_exact_h2_frame(&mut io, &mut prefetched_first_hdr),
    )
    .await
    .map_err(|_| "timed out awaiting server HTTP/2 SETTINGS frame".to_string())??;
    if ft0 != H2_FRAME_SETTINGS || sid0 != 0 {
        return Err(format!(
            "expected initial H2 SETTINGS frame on stream 0, got type={ft0} stream={sid0}"
        ));
    }
    if (fl0 & H2_FLAG_ACK) == 0 {
        let mut ack = Vec::with_capacity(9);
        append_h2_frame(&mut ack, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, &[]);
        io.write_all(&ack)
            .await
            .map_err(|e| format!("H2 SETTINGS ACK write failed: {e}"))?;
    }

    // Phase 1: Pre-stage HEADERS (END_STREAM = 0) + body[..len - 1] across all N streams.
    let mut prestage_buf = Vec::with_capacity(streams.len() * 256);
    let mut final_gate_frames: Vec<(u32, Option<u8>)> = Vec::with_capacity(streams.len());
    let mut accum_map: BTreeMap<u32, H2StreamAccum> = BTreeMap::new();

    for (i, st) in streams.iter().enumerate() {
        let sid = (2 * i + 1) as u32;
        accum_map.insert(sid, H2StreamAccum::default());
        let body_bytes = st.req.body.as_deref().unwrap_or("").as_bytes();
        let hblock = encode_h2_request_header_block(st, body_bytes.len());
        append_h2_frame(
            &mut prestage_buf,
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS,
            sid,
            &hblock,
        );
        if body_bytes.len() > 1 {
            let prefix = &body_bytes[..body_bytes.len() - 1];
            for chunk in prefix.chunks(16_384) {
                append_h2_frame(&mut prestage_buf, H2_FRAME_DATA, 0, sid, chunk);
            }
            final_gate_frames.push((sid, Some(body_bytes[body_bytes.len() - 1])));
        } else if body_bytes.len() == 1 {
            final_gate_frames.push((sid, Some(body_bytes[0])));
        } else {
            final_gate_frames.push((sid, None));
        }
    }

    io.write_all(&prestage_buf)
        .await
        .map_err(|e| format!("H2 Phase-1 prestage write failed: {e}"))?;
    io.flush()
        .await
        .map_err(|e| format!("H2 Phase-1 prestage flush failed: {e}"))?;

    if settle_ms > 0 {
        tokio::time::sleep(Duration::from_millis(settle_ms)).await;
    }

    // Phase 2: Coalesce ALL N terminal DATA(END_STREAM=1) frames into ONE single contiguous buffer
    // (`<= 200` bytes for 20 streams) and flush in ONE single `write_all` syscall!
    let mut coalesced_release = Vec::with_capacity(final_gate_frames.len() * 10);
    for &(sid, last_byte_opt) in &final_gate_frames {
        match last_byte_opt {
            Some(b) => {
                append_h2_frame(
                    &mut coalesced_release,
                    H2_FRAME_DATA,
                    H2_FLAG_END_STREAM,
                    sid,
                    &[b],
                );
            }
            None => {
                append_h2_frame(
                    &mut coalesced_release,
                    H2_FRAME_DATA,
                    H2_FLAG_END_STREAM,
                    sid,
                    &[],
                );
            }
        }
    }
    let coalesced_len = coalesced_release.len();
    let started_ms = now_ms();
    let release_t0 = Instant::now();
    io.write_all(&coalesced_release)
        .await
        .map_err(|e| format!("H2 Phase-2 single-packet release write failed: {e}"))?;
    io.flush()
        .await
        .map_err(|e| format!("H2 Phase-2 single-packet release flush failed: {e}"))?;
    let local_write_spread_us = release_t0.elapsed().as_micros() as u64;

    // Phase 3: Demultiplex all N HTTP/2 responses.
    let mut hpack_dec = HpackDecoder::new();
    let mut first_done_inst: Option<Instant> = None;
    let mut last_done_inst: Option<Instant> = None;
    let mut continuation_sid: Option<u32> = None;

    let read_loop = async {
        while accum_map.values().any(|a| !a.done) {
            let (ft, flags, sid, payload) = read_exact_h2_frame(&mut io, &mut None).await?;
            if let Some(expected_sid) = continuation_sid
                && (ft != H2_FRAME_CONTINUATION || sid != expected_sid)
            {
                return Err(format!(
                    "expected H2 CONTINUATION on stream {expected_sid}, got type={ft} stream={sid}"
                ));
            }
            match ft {
                H2_FRAME_SETTINGS => {
                    if (flags & H2_FLAG_ACK) == 0 {
                        let mut ack = Vec::with_capacity(9);
                        append_h2_frame(&mut ack, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, &[]);
                        let _ = io.write_all(&ack).await;
                        let _ = io.flush().await;
                    }
                }
                H2_FRAME_PING => {
                    if (flags & H2_FLAG_ACK) == 0 && payload.len() == 8 {
                        let mut pong = Vec::with_capacity(17);
                        append_h2_frame(&mut pong, H2_FRAME_PING, H2_FLAG_ACK, 0, &payload);
                        let _ = io.write_all(&pong).await;
                        let _ = io.flush().await;
                    }
                }
                H2_FRAME_WINDOW_UPDATE => {}
                H2_FRAME_GOAWAY => {
                    for acc in accum_map.values_mut() {
                        if !acc.done {
                            acc.done = true;
                            if acc.status.is_none() {
                                acc.error = Some("server sent HTTP/2 GOAWAY".into());
                            }
                        }
                    }
                    break;
                }
                H2_FRAME_RST_STREAM => {
                    if let Some(acc) = accum_map.get_mut(&sid) {
                        acc.done = true;
                        let err_code = if payload.len() >= 4 {
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        } else {
                            0
                        };
                        if acc.status.is_none() {
                            acc.error = Some(format!("HTTP/2 RST_STREAM (code={err_code})"));
                        }
                        let now_i = Instant::now();
                        if first_done_inst.is_none() {
                            first_done_inst = Some(now_i);
                        }
                        last_done_inst = Some(now_i);
                    }
                }
                H2_FRAME_HEADERS => {
                    let mut slice = payload.as_slice();
                    if (flags & H2_FLAG_PADDED) != 0 {
                        if slice.is_empty() {
                            return Err("malformed padded H2 HEADERS frame".into());
                        }
                        let pad_len = slice[0] as usize;
                        if 1 + pad_len > slice.len() {
                            return Err("H2 HEADERS padding exceeds payload".into());
                        }
                        slice = &slice[1..slice.len() - pad_len];
                    }
                    if (flags & H2_FLAG_PRIORITY) != 0 {
                        if slice.len() < 5 {
                            return Err("malformed priority H2 HEADERS frame".into());
                        }
                        slice = &slice[5..];
                    }
                    if let Some(acc) = accum_map.get_mut(&sid) {
                        acc.header_block.extend_from_slice(slice);
                        if (flags & H2_FLAG_END_HEADERS) != 0 {
                            let decoded = hpack_dec.decode_block(&acc.header_block)?;
                            acc.header_block.clear();
                            for (hk, hv) in decoded {
                                if hk == ":status" {
                                    if let Ok(st_u16) = hv.trim().parse::<u16>() {
                                        acc.status = Some(st_u16);
                                    }
                                } else if !hk.starts_with(':') {
                                    acc.decoded_headers.push((hk, hv));
                                }
                            }
                            acc.headers_complete = true;
                            continuation_sid = None;
                        } else {
                            continuation_sid = Some(sid);
                        }
                        if (flags & H2_FLAG_END_STREAM) != 0 {
                            acc.done = true;
                            let now_i = Instant::now();
                            if first_done_inst.is_none() {
                                first_done_inst = Some(now_i);
                            }
                            last_done_inst = Some(now_i);
                        }
                    }
                }
                H2_FRAME_CONTINUATION => {
                    if let Some(acc) = accum_map.get_mut(&sid) {
                        acc.header_block.extend_from_slice(&payload);
                        if (flags & H2_FLAG_END_HEADERS) != 0 {
                            let decoded = hpack_dec.decode_block(&acc.header_block)?;
                            acc.header_block.clear();
                            for (hk, hv) in decoded {
                                if hk == ":status" {
                                    if let Ok(st_u16) = hv.trim().parse::<u16>() {
                                        acc.status = Some(st_u16);
                                    }
                                } else if !hk.starts_with(':') {
                                    acc.decoded_headers.push((hk, hv));
                                }
                            }
                            acc.headers_complete = true;
                            continuation_sid = None;
                        }
                    }
                }
                H2_FRAME_DATA => {
                    let raw_len = payload.len() as u32;
                    let mut slice = payload.as_slice();
                    if (flags & H2_FLAG_PADDED) != 0 {
                        if slice.is_empty() {
                            return Err("malformed padded H2 DATA frame".into());
                        }
                        let pad_len = slice[0] as usize;
                        if 1 + pad_len > slice.len() {
                            return Err("H2 DATA padding exceeds payload".into());
                        }
                        slice = &slice[1..slice.len() - pad_len];
                    }
                    if raw_len > 0 {
                        let mut wu = Vec::with_capacity(26);
                        append_h2_frame(
                            &mut wu,
                            H2_FRAME_WINDOW_UPDATE,
                            0,
                            0,
                            &raw_len.to_be_bytes(),
                        );
                        if (flags & H2_FLAG_END_STREAM) == 0 {
                            append_h2_frame(
                                &mut wu,
                                H2_FRAME_WINDOW_UPDATE,
                                0,
                                sid,
                                &raw_len.to_be_bytes(),
                            );
                        }
                        let _ = io.write_all(&wu).await;
                        let _ = io.flush().await;
                    }
                    if let Some(acc) = accum_map.get_mut(&sid) {
                        let rem = MAX_HTTP_CAPTURE_BYTES.saturating_sub(acc.body.len());
                        if rem > 0 {
                            acc.body.extend_from_slice(&slice[..slice.len().min(rem)]);
                        }
                        if (flags & H2_FLAG_END_STREAM) != 0 {
                            acc.done = true;
                            let now_i = Instant::now();
                            if first_done_inst.is_none() {
                                first_done_inst = Some(now_i);
                            }
                            last_done_inst = Some(now_i);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok::<(), String>(())
    };

    tokio::time::timeout(RAW_IO_TIMEOUT, read_loop)
        .await
        .map_err(|_| "H2 single-packet response collection timed out after 15s".to_string())??;

    let response_spread_ms = match (first_done_inst, last_done_inst) {
        (Some(a), Some(b)) => b.saturating_duration_since(a).as_millis() as u64,
        _ => 0,
    };

    let mut out = Vec::with_capacity(streams.len());
    for i in 0..streams.len() {
        let sid = (2 * i + 1) as u32;
        let acc = accum_map.remove(&sid).unwrap_or_default();
        if let Some(st_code) = acc.status {
            out.push(Ok(RawWireExchange {
                status: st_code,
                headers: acc.decoded_headers,
                body: acc.body,
                started_at_ms: started_ms,
            }));
        } else {
            out.push(Err(acc
                .error
                .unwrap_or_else(|| "missing HTTP/2 :status".into())));
        }
    }
    Ok((
        out,
        local_write_spread_us,
        response_spread_ms,
        coalesced_len,
        negotiated_proto,
    ))
}

// ---------------------------------------------------------------------------
// HTTP/1.1 Multi-Socket Last-Byte Gate (`H1LastByte`)
// ---------------------------------------------------------------------------

fn build_h1_request_bytes(st: &PreparedRaceStream) -> Vec<u8> {
    let authority = authority_for_url(&st.parsed_url);
    let pq = path_and_query(&st.parsed_url);
    let body_bytes = st.req.body.as_deref().unwrap_or("").as_bytes();

    let mut req = Vec::with_capacity(256 + body_bytes.len());
    req.extend_from_slice(format!("{} {} HTTP/1.1\r\n", st.method_upper, pq).as_bytes());
    req.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());

    let mut has_cl = false;
    let mut has_ua = false;
    let mut has_conn = false;
    for (k, v) in &st.sent_headers {
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty() || kl == "host" || kl == "transfer-encoding" {
            continue;
        }
        if kl == "content-length" {
            has_cl = true;
        }
        if kl == "user-agent" {
            has_ua = true;
        }
        if kl == "connection" {
            has_conn = true;
        }
        let clean_v = v.replace(['\r', '\n'], " ");
        req.extend_from_slice(format!("{}: {clean_v}\r\n", k.trim()).as_bytes());
    }
    if !has_cl
        && (!body_bytes.is_empty() || matches!(st.method_upper.as_str(), "POST" | "PUT" | "PATCH"))
    {
        req.extend_from_slice(format!("Content-Length: {}\r\n", body_bytes.len()).as_bytes());
    }
    if !has_ua {
        req.extend_from_slice(
            format!(
                "User-Agent: {}\r\n",
                crate::broker::DEFAULT_BROWSER_USER_AGENT
            )
            .as_bytes(),
        );
    }
    if !has_conn {
        req.extend_from_slice(b"Connection: close\r\n");
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body_bytes);
    req
}

fn decode_h1_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&raw[pos..pos + rel]);
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel + 2;
        if sz == 0 {
            break;
        }
        let avail = raw.len().saturating_sub(pos).min(sz);
        let cap_rem = MAX_HTTP_CAPTURE_BYTES.saturating_sub(out.len());
        if cap_rem > 0 {
            out.extend_from_slice(&raw[pos..pos + avail.min(cap_rem)]);
        }
        pos += avail;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    out
}

async fn read_h1_response<R: AsyncRead + Unpin>(
    io: &mut R,
    method_upper: &str,
    started_at_ms: u64,
) -> std::result::Result<RawWireExchange, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 65_536 {
            return Err("HTTP/1.1 response headers exceeded 64 KiB".into());
        }
        let n = io
            .read(&mut tmp)
            .await
            .map_err(|e| format!("HTTP/1.1 header read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP/1.1 response headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP/1.1 status line '{status_line}'"))?;

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim().to_string();
            let vt = v.trim().to_string();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<usize>().ok();
            } else if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((kt, vt));
        }
    }

    if method_upper == "HEAD" || matches!(status, 100..=199 | 204 | 304) {
        return Ok(RawWireExchange {
            status,
            headers,
            body: Vec::new(),
            started_at_ms,
        });
    }

    let mut raw_body = buf[hdr_end..].to_vec();
    if let Some(cl) = content_len {
        let target_len = cl.min(MAX_HTTP_CAPTURE_BYTES);
        while raw_body.len() < target_len {
            let n = io
                .read(&mut tmp)
                .await
                .map_err(|e| format!("HTTP/1.1 body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        raw_body.truncate(target_len);
    } else {
        while raw_body.len() < MAX_HTTP_CAPTURE_BYTES {
            if is_chunked && raw_body.windows(5).any(|w| w == b"0\r\n\r\n") {
                break;
            }
            let n = io
                .read(&mut tmp)
                .await
                .map_err(|e| format!("HTTP/1.1 stream body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        raw_body.truncate(MAX_HTTP_CAPTURE_BYTES);
    }

    let body = if is_chunked {
        decode_h1_chunked(&raw_body)
    } else {
        raw_body
    };
    Ok(RawWireExchange {
        status,
        headers,
        body,
        started_at_ms,
    })
}

async fn execute_h1_last_byte_cohort(
    streams: &[PreparedRaceStream],
    settle_ms: u64,
) -> std::result::Result<
    (
        Vec<std::result::Result<RawWireExchange, String>>,
        u64,
        u64,
        usize,
    ),
    String,
> {
    let n = streams.len();
    let prestage_barrier = Arc::new(Barrier::new(n));
    let release_barrier = Arc::new(Barrier::new(n));
    let mut handles = Vec::with_capacity(n);

    for st in streams.iter().cloned() {
        let b_pre = Arc::clone(&prestage_barrier);
        let b_rel = Arc::clone(&release_barrier);
        handles.push(tokio::spawn(async move {
            let is_tls = st.parsed_url.scheme() == "https";
            let host = st.parsed_url.host_str().unwrap_or("localhost").to_string();
            let (mut io, _) = connect_pinned_io(
                st.pinned_addr,
                &host,
                is_tls,
                &[b"http/1.1"],
                st.tls_insecure,
            )
            .await?;
            let req_bytes = build_h1_request_bytes(&st);
            let split_at = req_bytes.len().saturating_sub(1);
            if split_at > 0 {
                io.write_all(&req_bytes[..split_at])
                    .await
                    .map_err(|e| format!("H1 last-byte prestage write failed: {e}"))?;
                io.flush()
                    .await
                    .map_err(|e| format!("H1 last-byte prestage flush failed: {e}"))?;
            }

            b_pre.wait().await;
            if settle_ms > 0 {
                tokio::time::sleep(Duration::from_millis(settle_ms)).await;
            }
            b_rel.wait().await;

            let started_ms = now_ms();
            let dispatch_ts = Instant::now();
            // Ignore BrokenPipe/ConnectionReset on the final byte ONLY if an eager server/mock
            // already responded immediately upon seeing the request prefix.
            let write_res = io.write_all(&req_bytes[split_at..]).await;
            if write_res.is_ok() {
                let _ = io.flush().await;
            }
            let exch_res = tokio::time::timeout(
                RAW_IO_TIMEOUT,
                read_h1_response(&mut io, &st.method_upper, started_ms),
            )
            .await
            .map_err(|_| "HTTP/1.1 response read timed out after 15s".to_string())
            .and_then(|r| match (r, write_res) {
                (Ok(ok_exch), _) => Ok(ok_exch),
                (Err(read_err), Err(w_err)) => Err(format!(
                    "H1 final-byte write ({w_err}) and read ({read_err}) failed"
                )),
                (Err(read_err), Ok(())) => Err(read_err),
            });
            let done_ts = Instant::now();
            Ok::<_, String>((st.index, dispatch_ts, done_ts, exch_res))
        }));
    }

    let mut rows = Vec::with_capacity(n);
    for h in handles {
        let joined = h
            .await
            .map_err(|e| format!("H1 cohort task join failure: {e}"))??;
        rows.push(joined);
    }
    rows.sort_by_key(|t| t.0);
    let min_d = rows.iter().map(|t| t.1).min();
    let max_d = rows.iter().map(|t| t.1).max();
    let min_f = rows.iter().map(|t| t.2).min();
    let max_f = rows.iter().map(|t| t.2).max();
    let write_spread_us = match (min_d, max_d) {
        (Some(a), Some(b)) => b.saturating_duration_since(a).as_micros() as u64,
        _ => 0,
    };
    let resp_spread_ms = match (min_f, max_f) {
        (Some(a), Some(b)) => b.saturating_duration_since(a).as_millis() as u64,
        _ => 0,
    };
    let exchanges = rows.into_iter().map(|t| t.3).collect();
    Ok((exchanges, write_spread_us, resp_spread_ms, n))
}

impl RuntimeBroker {
    pub(crate) async fn execute_raw_wire_race_cohort(
        &self,
        actor: ActorRole,
        actor_id: &str,
        want_h2_single_packet: bool,
        settle_ms: u64,
        started: Instant,
        streams: Vec<PreparedRaceStream>,
    ) -> Result<HttpCohortResponse> {
        let stream_count = streams.len();
        let first = &streams[0];
        let same_origin_and_addr = streams.iter().all(|s| {
            s.parsed_url.scheme() == first.parsed_url.scheme()
                && s.parsed_url.host_str() == first.parsed_url.host_str()
                && s.parsed_url.port_or_known_default() == first.parsed_url.port_or_known_default()
                && s.pinned_addr == first.pinned_addr
        });

        let mut degraded_from: Option<String> = None;
        let (
            exchanges,
            local_write_spread_us,
            response_spread_ms,
            coalesced_bytes,
            single_syscall,
            negotiated_protocol,
            mode_str,
        ) = if want_h2_single_packet && same_origin_and_addr {
            let is_tls = first.parsed_url.scheme() == "https";
            let host = first.parsed_url.host_str().unwrap_or("localhost");
            if is_tls {
                let (io, negotiated) = connect_pinned_io(
                    first.pinned_addr,
                    host,
                    true,
                    &[b"h2", b"http/1.1"],
                    first.tls_insecure,
                )
                .await
                .map_err(RuntimeError::Denied)?;
                if negotiated.as_deref() == Some("h2") {
                    let (ex, ws, rs, cb, proto) = execute_h2_single_packet_on_io(
                        io,
                        None,
                        false,
                        "h2".into(),
                        &streams,
                        settle_ms,
                    )
                    .await
                    .map_err(RuntimeError::Denied)?;
                    (ex, ws, rs, cb, true, proto, "h2_single_packet")
                } else {
                    drop(io);
                    degraded_from = Some("h2_single_packet".into());
                    let (ex, ws, rs, cb) = execute_h1_last_byte_cohort(&streams, settle_ms)
                        .await
                        .map_err(RuntimeError::Denied)?;
                    (ex, ws, rs, cb, false, "http/1.1".into(), "h1_last_byte")
                }
            } else {
                // Cleartext `http://`: probe `h2c` prior-knowledge preface; if target speaks
                // HTTP/1.1, degrade transparently to `H1LastByte` with honest telemetry (`R3`).
                let (mut probe_io, _) =
                    connect_pinned_io(first.pinned_addr, host, false, &[], false)
                        .await
                        .map_err(RuntimeError::Denied)?;
                let preface = build_client_h2_preface_and_settings();
                let probe_h2c_hdr: Option<[u8; 9]> = if probe_io.write_all(&preface).await.is_ok()
                    && probe_io.flush().await.is_ok()
                {
                    let mut h = [0u8; 9];
                    match tokio::time::timeout(
                        Duration::from_millis(600),
                        probe_io.read_exact(&mut h),
                    )
                    .await
                    {
                        Ok(Ok(_))
                            if !h.starts_with(b"HTTP/")
                                && h[3] == H2_FRAME_SETTINGS
                                && (u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff)
                                    == 0 =>
                        {
                            Some(h)
                        }
                        _ => None,
                    }
                } else {
                    None
                };

                if let Some(first_hdr) = probe_h2c_hdr {
                    let (ex, ws, rs, cb, proto) = execute_h2_single_packet_on_io(
                        probe_io,
                        Some(first_hdr),
                        true,
                        "h2c".into(),
                        &streams,
                        settle_ms,
                    )
                    .await
                    .map_err(RuntimeError::Denied)?;
                    (ex, ws, rs, cb, true, proto, "h2_single_packet")
                } else {
                    drop(probe_io);
                    degraded_from = Some("h2_single_packet".into());
                    let (ex, ws, rs, cb) = execute_h1_last_byte_cohort(&streams, settle_ms)
                        .await
                        .map_err(RuntimeError::Denied)?;
                    (ex, ws, rs, cb, false, "http/1.1".into(), "h1_last_byte")
                }
            }
        } else {
            if want_h2_single_packet {
                degraded_from = Some("h2_single_packet".into());
            }
            let (ex, ws, rs, cb) = execute_h1_last_byte_cohort(&streams, settle_ms)
                .await
                .map_err(RuntimeError::Denied)?;
            (ex, ws, rs, cb, false, "http/1.1".into(), "h1_last_byte")
        };

        let mut outcomes = Vec::with_capacity(stream_count);
        let mut status_histogram: BTreeMap<String, usize> = BTreeMap::new();
        let mut sent = 0usize;

        for (st, ex_res) in streams.into_iter().zip(exchanges.into_iter()) {
            match ex_res {
                Ok(exch) => {
                    sent += 1;
                    *status_histogram.entry(exch.status.to_string()).or_insert(0) += 1;
                    let persisted = self.persist_raw_race_exchange(actor, actor_id, &st, exch)?;
                    outcomes.push(persisted);
                }
                Err(err_msg) => {
                    *status_histogram.entry("error".to_string()).or_insert(0) += 1;
                    outcomes.push(HttpBatchItemOutcome {
                        index: st.index,
                        label: st.label,
                        method: st.method_upper,
                        url: st.req.url,
                        role: st.role,
                        status: None,
                        signal: EndpointSignal::TransportError,
                        body_len: 0,
                        artifact_hash: None,
                        execution_id: None,
                        body_preview: None,
                        redirect_location: None,
                        error: Some(err_msg),
                    });
                }
            }
        }

        Ok(HttpCohortResponse {
            batch: HttpBatchResponse {
                outcomes,
                sent,
                stopped_early: None,
                duration_ms: started.elapsed().as_millis() as u64,
            },
            telemetry: HttpCohortTelemetry {
                coordination_mode: mode_str.to_string(),
                stream_count,
                local_write_spread_us,
                response_spread_ms,
                status_histogram,
                negotiated_protocol,
                coalesced_final_record_bytes: coalesced_bytes,
                single_syscall_release: single_syscall,
                degraded_from,
                client_dispatch_only: true,
            },
        })
    }

    fn persist_raw_race_exchange(
        &self,
        actor: ActorRole,
        actor_id: &str,
        st: &PreparedRaceStream,
        exch: RawWireExchange,
    ) -> Result<HttpBatchItemOutcome> {
        let exec_id = format!("exec-{}", Uuid::new_v4().simple());
        let mut resp_headers = BTreeMap::new();
        let mut set_cookies = Vec::new();
        let mut redirect_location = None;
        let mut content_type = None;
        for (hk, hv) in &exch.headers {
            if hk.eq_ignore_ascii_case("set-cookie") {
                set_cookies.push(hv.clone());
            } else {
                if hk.eq_ignore_ascii_case("location") && redirect_location.is_none() {
                    redirect_location = Some(hv.clone());
                }
                if hk.eq_ignore_ascii_case("content-type") && content_type.is_none() {
                    content_type = Some(hv.chars().take(128).collect());
                }
                resp_headers
                    .entry(hk.to_ascii_lowercase())
                    .and_modify(|cur: &mut String| {
                        cur.push_str(", ");
                        cur.push_str(hv);
                    })
                    .or_insert_with(|| hv.clone());
            }
        }

        let is_binary = detect_binary_response(&resp_headers, &exch.body);
        let body_len = exch.body.len();
        let body_full = if is_binary {
            format!("[binary response: {body_len} bytes]")
        } else {
            String::from_utf8_lossy(&exch.body).into_owned()
        };

        let capture = serde_json::json!({
            "request": {
                "method": st.method_upper,
                "url": st.req.url,
                "headers": st.sent_headers,
                "body": st.req.body,
                "follow_redirects": false,
                "race_stream_index": st.index,
            },
            "response": {
                "status": exch.status,
                "final_url": st.req.url,
                "redirect_location": redirect_location,
                "headers": resp_headers,
                "set_cookies": set_cookies,
                "is_binary": is_binary,
                "body_len": body_len,
                "body": body_full,
            }
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("{} {}", st.method_upper, st.parsed_url.path()),
            &serde_json::to_vec_pretty(&capture)?,
        )?;

        let body_preview: String = body_full.chars().take(16_000).collect();
        let telemetry = crate::telemetry::harvest_http_telemetry(
            &self.store,
            actor,
            actor_id,
            &st.method_upper,
            st.parsed_url.as_str(),
            exch.status,
            &resp_headers,
            &set_cookies,
            &body_preview,
            Some(&meta.hash),
        );

        let latest_state = self.store.read_arc()?;
        let eff_origin = holmes_kernel::normalize_web_origin_url(st.parsed_url.as_str())
            .unwrap_or_else(|| st.parsed_url.origin().ascii_serialization());
        let hard_soft_404 = !is_binary
            && crate::telemetry::is_calibrated_hard_spa_soft_404(
                &latest_state,
                &eff_origin,
                exch.status,
                st.parsed_url.path(),
                &resp_headers,
                &exch.body,
            );
        let signal = EndpointSignal::classify(
            Some(exch.status),
            telemetry.waf_warning.is_some(),
            hard_soft_404,
        );
        let endpoint = wire_observation_with_state(
            Some(&latest_state),
            &exec_id,
            &st.method_upper,
            &st.parsed_url,
            st.req.auth_role.as_deref(),
            &st.sent_headers,
            st.req.body.as_deref(),
            st.req.intent_id.clone(),
            actor,
            Some(exch.status),
            signal,
            content_type,
            body_len as u64,
            if is_binary { &[] } else { &exch.body },
            Some(meta.hash.clone()),
        );

        let recorded_obs = endpoint.clone();
        let host = st.parsed_url.host_str().unwrap_or("localhost").to_string();
        let pattern_key = format!("{} {}", st.method_upper, st.parsed_url.as_str());
        let updated = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "http_request".into(),
            target: Some(host),
            args_preview: pattern_key,
            status: ExecutionStatus::Succeeded,
            exit_code: Some(exch.status as i32),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms: exch.started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: st.req.intent_id.clone(),
            error: None,
            endpoint,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })?;

        if let Some(ref obs) = recorded_obs
            && updated.is_obs_default_business_success(obs)
        {
            let _ = self.harvest_passive_fixtures_and_login_session(
                &updated,
                obs,
                &st.parsed_url,
                &st.method_upper,
                st.req.auth_role.as_deref(),
                &st.sent_headers,
                st.req.body.as_deref(),
                exch.status,
                &resp_headers,
                &set_cookies,
                if is_binary { "" } else { &body_full },
                &body_preview,
                &meta.hash,
            );
        }

        Ok(HttpBatchItemOutcome {
            index: st.index,
            label: st.label.clone(),
            method: st.method_upper.clone(),
            url: st.req.url.clone(),
            role: st.role.clone(),
            status: Some(exch.status),
            signal,
            body_len,
            artifact_hash: Some(meta.hash),
            execution_id: Some(exec_id),
            body_preview: Some(body_preview),
            redirect_location,
            error: None,
        })
    }
}
