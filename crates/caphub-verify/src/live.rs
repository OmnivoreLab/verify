//! Live attestation fetch for `caphub verify box` and the watcher (SPEC "Watchers: Live box").
//!
//! `GET https://<host>/.well-known/attestation?nonce=<b64u 32 bytes>` over TLS 1.3 with
//! X25519MLKEM768 only (quantum-safe key exchange; anything else is refused). The server
//! certificate's chain is NOT what we trust: the attestation document is. We verify the TLS
//! handshake signature with the certificate's key and return the SHA-256 of that certificate's
//! SubjectPublicKeyInfo, which `verify_attestation` must find in the attested `user_data`. A
//! man in the middle with its own certificate can relay the box's real attestation, but its SPKI
//! will not match, so the check refuses.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use pb_formats::attestation::AttestationResponse;
use pb_formats::common::{B64u, Hash32};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// Largest response we read (FORMATS: responses are small; this bounds a hostile server).
pub const MAX_RESPONSE_BYTES: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum LiveError {
    #[error("bad host or port: {0}")]
    Address(String),
    #[error("connect: {0}")]
    Connect(std::io::Error),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("key exchange was not X25519MLKEM768")]
    NotQuantumSafe,
    #[error("the box did not answer within the deadline")]
    Timeout,
    #[error("HTTP: {0}")]
    Http(String),
    #[error("response is not a valid AttestationResponse: {0}")]
    Body(String),
}

/// Accepts any certificate chain (the attestation is the trust anchor) but verifies the TLS 1.3
/// handshake signature with the presented certificate's key. TLS 1.2 is never offered.
#[derive(Debug)]
struct AttestationAnchored {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AttestationAnchored {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn client_config() -> Result<rustls::ClientConfig, LiveError> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let algs = provider.signature_verification_algorithms;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| LiveError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AttestationAnchored { algs }))
        .with_no_client_auth();
    Ok(cfg)
}

/// SHA-256 of the certificate's SubjectPublicKeyInfo (DER).
pub fn spki_sha256(cert_der: &[u8]) -> Option<Hash32> {
    let (_, c) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    Some(Hash32::of(c.tbs_certificate.subject_pki.raw))
}

/// Splits an HTTP/1.1 response into (status, headers lowercased, body), de-chunking if needed.
/// (status, lowercased headers, body).
pub type HttpParts = (u16, Vec<(String, String)>, Vec<u8>);

pub(crate) fn parse_http(raw: &[u8]) -> Result<HttpParts, LiveError> {
    let bad = |m: &str| LiveError::Http(m.to_string());
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("no header end"))?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| bad("non-UTF-8 header"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| bad("empty"))?;
    let mut parts = status_line.splitn(3, ' ');
    if !matches!(parts.next(), Some("HTTP/1.1") | Some("HTTP/1.0")) {
        return Err(bad("not HTTP/1.x"));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("status"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let body = &raw[end + 4..];
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
    let body = if chunked {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let nl = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or_else(|| bad("chunk size"))?;
            let size_str = std::str::from_utf8(&rest[..nl]).map_err(|_| bad("chunk size"))?;
            let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| bad("chunk size"))?;
            rest = &rest[nl + 2..];
            if size == 0 {
                break;
            }
            // Bounded by the bytes actually read (each caller caps the raw response: 1 MiB for the
            // box, the caller's `max` for CT and the ledger's 8 MiB pages), never by a fixed cap
            // of its own: a Go server writes a whole JSON page as ONE chunk, so a fixed 1 MiB
            // chunk cap refused 1–8 MiB ledger pages (staging, 2026-12-10). A hostile size cannot
            // overflow (checked add) or index past the data.
            let end = size
                .checked_add(2)
                .filter(|e| *e <= rest.len())
                .ok_or_else(|| bad("truncated chunk"))?;
            if &rest[size..end] != b"\r\n" {
                return Err(bad("truncated chunk"));
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
        out
    } else if let Some((_, len)) = headers.iter().find(|(k, _)| k == "content-length") {
        let n: usize = len.parse().map_err(|_| bad("content-length"))?;
        if body.len() < n {
            return Err(bad("truncated body"));
        }
        body[..n].to_vec()
    } else {
        body.to_vec()
    };
    Ok((status, headers, body))
}

/// What one live request returned.
pub struct Fetched {
    pub response: AttestationResponse,
    /// SHA-256 of the SPKI of the certificate presented on this same connection.
    pub connection_spki_sha256: Hash32,
}

/// One open TLS 1.3 + X25519MLKEM768 connection, its socket, the whole exchange's deadline and
/// the SPKI hash of the certificate the server presented.
struct Open {
    conn: rustls::ClientConnection,
    sock: TcpStream,
    deadline: std::time::Instant,
    spki: Hash32,
}

/// Dials `host:port` (or `connect_to`), completes the handshake under `cfg` and refuses anything
/// but TLS 1.3 with X25519MLKEM768. SNI is `host`.
fn open(
    host: &str,
    port: u16,
    connect_to: Option<&str>,
    cfg: rustls::ClientConfig,
    timeout: Duration,
) -> Result<Open, LiveError> {
    let name =
        ServerName::try_from(host.to_string()).map_err(|_| LiveError::Address(host.into()))?;
    let target = connect_to
        .map(str::to_string)
        .unwrap_or_else(|| format!("{host}:{port}"));
    let addr = target
        .to_socket_addrs()
        .map_err(|e| LiveError::Address(e.to_string()))?
        .next()
        .ok_or_else(|| LiveError::Address(target.clone()))?;
    let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(LiveError::Connect)?;
    sock.set_read_timeout(Some(timeout))
        .map_err(LiveError::Connect)?;
    sock.set_write_timeout(Some(timeout))
        .map_err(LiveError::Connect)?;

    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name)
        .map_err(|e| LiveError::Tls(e.to_string()))?;
    // One deadline for the whole exchange: a peer dripping bytes cannot keep us waiting forever
    // (the watcher must report "the box doesn't answer").
    let deadline = std::time::Instant::now() + timeout;
    while conn.is_handshaking() {
        left(&sock, deadline)?;
        conn.complete_io(&mut sock)
            .map_err(|e| LiveError::Tls(e.to_string()))?;
    }
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(LiveError::Tls("not TLS 1.3".into()));
    }
    if conn.negotiated_key_exchange_group().map(|g| g.name())
        != Some(aws_lc_rs::kx_group::X25519MLKEM768.name())
    {
        return Err(LiveError::NotQuantumSafe);
    }
    let cert = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| LiveError::Tls("no server certificate".into()))?;
    let spki =
        spki_sha256(cert).ok_or_else(|| LiveError::Tls("unparseable server certificate".into()))?;
    Ok(Open {
        conn,
        sock,
        deadline,
        spki,
    })
}

fn left(sock: &TcpStream, deadline: std::time::Instant) -> Result<(), LiveError> {
    let rem = deadline.saturating_duration_since(std::time::Instant::now());
    if rem.is_zero() {
        return Err(LiveError::Timeout);
    }
    sock.set_read_timeout(Some(rem))
        .map_err(LiveError::Connect)?;
    sock.set_write_timeout(Some(rem))
        .map_err(LiveError::Connect)
}

/// Writes `req` (a complete HTTP/1.1 request with `Connection: close`) and reads the answer, at
/// most `MAX_RESPONSE_BYTES`.
fn exchange(o: &mut Open, req: &[u8]) -> Result<HttpParts, LiveError> {
    let deadline = o.deadline;
    let mut tls = rustls::Stream::new(&mut o.conn, &mut o.sock);
    tls.write_all(req)
        .map_err(|e| LiveError::Tls(e.to_string()))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        left(tls.sock, deadline)?;
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RESPONSE_BYTES {
                    return Err(LiveError::Http("response larger than 1 MiB".into()));
                }
            }
            // A peer that closes without close_notify after a complete response: parse what we have.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(LiveError::Tls(e.to_string())),
        }
    }
    parse_http(&raw)
}

/// Fetches the attestation from `host:port` with our `nonce`. `connect_to` overrides the address
/// dialled (for tests and local stacks); SNI and the Host header stay `host`.
pub fn fetch_attestation(
    host: &str,
    port: u16,
    connect_to: Option<&str>,
    nonce: &[u8; 32],
    timeout: Duration,
) -> Result<Fetched, LiveError> {
    let mut o = open(host, port, connect_to, client_config()?, timeout)?;
    let req = format!(
        "GET /.well-known/attestation?nonce={} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        B64u::encode(nonce).0
    );
    let (status, _, body) = exchange(&mut o, req.as_bytes())?;
    if status != 200 {
        return Err(LiveError::Http(format!("status {status}")));
    }
    let response: AttestationResponse = pb_formats::canonical::from_slice_checked(&body)
        .map_err(|e| LiveError::Body(e.to_string()))?;
    Ok(Fetched {
        response,
        connection_spki_sha256: o.spki,
    })
}

/// Accepts only a certificate whose SPKI hash is the attested one, and verifies the TLS 1.3
/// handshake signature with its key: nothing is sent to any other server.
#[derive(Debug)]
struct Pinned {
    spki: Hash32,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match spki_sha256(end_entity) {
            Some(h) if h == self.spki => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::General(
                "the server's TLS key is not the attested key".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn pinned_config(spki: &Hash32) -> Result<rustls::ClientConfig, LiveError> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let algs = provider.signature_verification_algorithms;
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| LiveError::Tls(e.to_string()))
        .map(|b| {
            b.dangerous()
                .with_custom_certificate_verifier(Arc::new(Pinned {
                    spki: spki.clone(),
                    algs,
                }))
                .with_no_client_auth()
        })
}

/// POSTs `body` (JSON) to `path` on `host:port`, over a connection whose server key must be
/// `pinned_spki` (the attested TLS key): the handshake fails before any byte of `body` is sent
/// otherwise. Returns (status, body). The request bytes are wiped after sending.
pub fn post_pinned(
    host: &str,
    port: u16,
    connect_to: Option<&str>,
    pinned_spki: &Hash32,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), LiveError> {
    let mut o = open(host, port, connect_to, pinned_config(pinned_spki)?, timeout)?;
    // Defence in depth: the verifier already refused any other key.
    if &o.spki != pinned_spki {
        return Err(LiveError::Tls(
            "the server's TLS key is not the attested key".into(),
        ));
    }
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    let r = exchange(&mut o, &req);
    zeroize::Zeroize::zeroize(&mut req);
    let (status, _, answer) = r?;
    Ok((status, answer))
}

#[cfg(test)]
mod tests {
    use super::parse_http;

    #[test]
    fn spec_formats_10_http_parsing_content_length_chunked_and_errors() {
        let (s, _, b) = parse_http(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}junk").unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"{}"[..]));
        let (_, _, b) = parse_http(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(b, b"{}");
        assert!(parse_http(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}").is_err());
        assert!(
            parse_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err()
        );
        assert!(parse_http(b"SSH-2.0 hello\r\n\r\n").is_err());
        assert!(parse_http(b"no header end").is_err());
    }

    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    fn chunked(body: &[u8]) -> Vec<u8> {
        [CHUNKED, body].concat()
    }

    #[test]
    fn spec_formats_10_http_chunk_extensions_multiple_chunks_and_trailers() {
        let (_, _, b) = parse_http(&chunked(
            b"1;name=val\r\n{\r\n1 ; x\r\n}\r\n0;last\r\nX-Trailer: t\r\n\r\n",
        ))
        .unwrap();
        assert_eq!(b, b"{}");
        // Upper-case hex size, and the header name/value are case-insensitive.
        let (_, h, b) = parse_http(
            b"HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: Chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(b, b"0123456789");
        assert!(h.iter().any(|(k, _)| k == "transfer-encoding"));
    }

    #[test]
    fn spec_formats_10_http_malformed_chunks_are_errors() {
        for body in [
            &b"2\r\n{}"[..],          // missing CRLF after data
            b"2\r\n{}XX0\r\n\r\n",    // wrong terminator after data
            b"5\r\n{}\r\n0\r\n\r\n",  // size larger than data
            b"-1\r\n{}\r\n0\r\n\r\n", // negative size
            b"\r\n{}\r\n",            // empty size
            b"2\r\n{}\r\n",           // no last chunk
            b"",                      // nothing at all
        ] {
            assert!(
                parse_http(&chunked(body)).is_err(),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// Regression: a hostile chunk size near usize::MAX made `size + 2` overflow (a panic in debug,
    /// a slice-index panic in release), so a server could crash `caphub verify box` / the watcher
    /// instead of getting an `Err`. Also: a chunk larger than the bytes read is refused.
    #[test]
    fn spec_formats_10_http_huge_chunk_size_is_an_error_not_a_panic() {
        for size in ["ffffffffffffffff", "fffffffffffffffe", "100001"] {
            let raw = chunked(format!("{size}\r\nab\r\n0\r\n\r\n").as_bytes());
            let r = std::panic::catch_unwind(|| parse_http(&raw).is_err());
            assert_eq!(r.ok(), Some(true), "chunk size {size} must be an Err");
        }
    }

    /// Live regression (staging watcher, 2026-12-10, "HTTP: chunk too large"): pb-ledger writes a
    /// whole records page with one `json.NewEncoder(w).Encode`, so Go sends it as ONE chunk. A
    /// single chunk larger than 1 MiB (here 3 MiB, inside the ledger's 8 MiB page cap) decodes,
    /// as do several chunks; the caller's raw-size cap is what bounds the response.
    #[test]
    fn a_single_chunk_over_1_mib_decodes() {
        let body = vec![b'x'; 3 << 20];
        let mut raw = chunked(format!("{:x}\r\n", body.len()).as_bytes());
        raw.extend_from_slice(&body);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let (s, _, b) = parse_http(&raw).unwrap();
        assert_eq!((s, b.len()), (200, 3 << 20));
        // One byte short of what the size line promises: still refused.
        raw.truncate(raw.len() - 8);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        assert!(parse_http(&raw).is_err());
    }

    #[test]
    fn spec_formats_10_http_chunk_size_that_does_not_fit_usize_is_an_error() {
        assert!(parse_http(&chunked(b"10000000000000000\r\nab\r\n0\r\n\r\n")).is_err());
    }

    #[test]
    fn spec_formats_10_http_status_line_and_content_length_edge_cases() {
        // HTTP/1.0 is accepted; the status is returned for the caller to judge.
        let (s, _, b) = parse_http(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!((s, b.len()), (404, 0));
        // No Content-Length and not chunked: everything until close is the body.
        let (_, _, b) = parse_http(b"HTTP/1.1 200 OK\r\n\r\n{\"a\":1}").unwrap();
        assert_eq!(b, b"{\"a\":1}");
        for raw in [
            &b"HTTP/2 200\r\n\r\n"[..],
            b"HTTP/1.1 abc OK\r\n\r\n",
            b"HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: two\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n{}",
            b"HTTP/1.1 200 \xff\r\n\r\n",
        ] {
            assert!(
                parse_http(raw).is_err(),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }
}
