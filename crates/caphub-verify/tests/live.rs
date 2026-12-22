//! Live fetch end to end against an in-process TLS 1.3 server. The TLS key on
//! the same connection must equal the attested one; the transport is X25519MLKEM768 only.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use caphub_verify::attestation::{verify_attestation, AttestRefusal, Expect, PCR_LEN};
use caphub_verify::live::{fetch_attestation, spki_sha256, LiveError};
use ciborium::value::Value;
use pb_formats::attestation::AttestationResponse;
use pb_formats::common::{B64u, Hash32};
use rustls::crypto::aws_lc_rs as provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const AT_MS: u64 = 1_796_600_000_000;
const P: [[u8; PCR_LEN]; 3] = [[0xa1; PCR_LEN], [0xb2; PCR_LEN], [0xc3; PCR_LEN]];

fn cbor(v: &Value) -> Vec<u8> {
    let mut o = Vec::new();
    ciborium::ser::into_writer(v, &mut o).unwrap();
    o
}

/// Ephemeral attestation root + leaf; returns (root DER, a document builder).
struct Nsm {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_key: EcdsaKeyPair,
}

impl Nsm {
    fn new() -> Self {
        let root_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut rp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        rp.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        rp.not_before = rcgen::date_time_ymd(2026, 1, 1);
        rp.not_after = rcgen::date_time_ymd(2028, 1, 1);
        let root = rp.self_signed(&root_kp).unwrap();
        let issuer = rcgen::Issuer::new(rp, root_kp);
        let leaf_key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let leaf_rc = rcgen::KeyPair::try_from(leaf_key.to_pkcs8v1().unwrap().as_ref()).unwrap();
        let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        lp.is_ca = rcgen::IsCa::ExplicitNoCa;
        lp.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        lp.not_before = rcgen::date_time_ymd(2026, 1, 1);
        lp.not_after = rcgen::date_time_ymd(2027, 6, 1);
        let leaf = lp.signed_by(&leaf_rc, &issuer).unwrap();
        Nsm {
            root_der: root.der().to_vec(),
            leaf_der: leaf.der().to_vec(),
            leaf_key,
        }
    }

    /// The attestation a box would serve for `nonce`, binding `tls_spki_sha256`.
    fn response(&self, nonce: &[u8], tls_spki_sha256: &Hash32) -> AttestationResponse {
        let record_key = vec![7u8; 1952];
        let mut ud = hex::decode(&tls_spki_sha256.0).unwrap();
        ud.extend(hex::decode(Hash32::of(&record_key).0).unwrap());
        let payload = cbor(&Value::Map(vec![
            (
                Value::Text("module_id".into()),
                Value::Text("i-test-enc".into()),
            ),
            (Value::Text("digest".into()), Value::Text("SHA384".into())),
            (
                Value::Text("timestamp".into()),
                Value::Integer(AT_MS.into()),
            ),
            (
                Value::Text("pcrs".into()),
                Value::Map(
                    (0..3)
                        .map(|i| {
                            (
                                Value::Integer(i.into()),
                                Value::Bytes(P[i as usize].to_vec()),
                            )
                        })
                        .collect(),
                ),
            ),
            (
                Value::Text("certificate".into()),
                Value::Bytes(self.leaf_der.clone()),
            ),
            (
                Value::Text("cabundle".into()),
                Value::Array(vec![Value::Bytes(self.root_der.clone())]),
            ),
            (Value::Text("public_key".into()), Value::Null),
            (Value::Text("user_data".into()), Value::Bytes(ud)),
            (Value::Text("nonce".into()), Value::Bytes(nonce.to_vec())),
        ]));
        let protected = cbor(&Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-35).into()),
        )]));
        let tbs = cbor(&Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(payload.clone()),
        ]));
        let sig = self.leaf_key.sign(&SystemRandom::new(), &tbs).unwrap();
        let doc = cbor(&Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(sig.as_ref().to_vec()),
        ]));
        AttestationResponse {
            v: 1,
            nonce: B64u::encode(nonce),
            document: B64u::encode(&doc),
            tls_spki_sha256: tls_spki_sha256.clone(),
            record_key_id: Hash32::of(&record_key),
            record_public_key: B64u::encode(&record_key),
            attestation_root_sha256: Hash32::of(&self.root_der),
        }
    }
}

struct TlsCert {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn tls_cert() -> TlsCert {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let c = rcgen::CertificateParams::new(vec!["keys.capcore.dev".to_string()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    TlsCert {
        der: c.der().clone(),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
    }
}

/// Serves one request. `answer` gets the request's nonce and returns the JSON body.
fn serve_once(
    cert: TlsCert,
    kx: &'static dyn rustls::crypto::SupportedKxGroup,
    answer: impl FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static,
) -> u16 {
    serve_raw(cert, kx, true, move |nonce| {
        let body = answer(nonce);
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        [head.into_bytes(), body].concat()
    })
}

/// Serves one request with the raw HTTP bytes `answer` returns (status line, headers and body),
/// then closes with or without a TLS close_notify.
fn serve_raw(
    cert: TlsCert,
    kx: &'static dyn rustls::crypto::SupportedKxGroup,
    close_notify: bool,
    answer: impl FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static,
) -> u16 {
    let mut p = provider::default_provider();
    p.kx_groups = vec![kx];
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der], cert.key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let line = String::from_utf8_lossy(&req)
            .lines()
            .next()
            .unwrap()
            .to_string();
        let nonce_b64 = line
            .split("nonce=")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .to_string();
        let raw = answer(B64u(nonce_b64).decode().unwrap());
        let _ = tls.write_all(&raw);
        if close_notify {
            tls.conn.send_close_notify();
        }
        let _ = tls.flush();
        // Dropping the socket here closes TCP; without close_notify the client sees a bare EOF.
    });
    port
}

fn check(
    nsm: &Nsm,
    f: &caphub_verify::live::Fetched,
    nonce: &[u8; 32],
) -> Result<caphub_verify::attestation::Attested, AttestRefusal> {
    let roots = vec![nsm.root_der.clone()];
    verify_attestation(
        &f.response,
        &Expect {
            roots: &roots,
            nonce,
            pcrs: &P,
            connection_spki_sha256: Some(&f.connection_spki_sha256),
            at_ms: AT_MS,
        },
    )
}

#[test]
fn spec_formats_10_live_fetch_binds_attestation_to_the_same_connection() {
    let nsm = Arc::new(Nsm::new());
    let cert = tls_cert();
    let spki = spki_sha256(&cert.der).unwrap();
    let n2 = nsm.clone();
    let port = serve_once(cert, provider::kx_group::X25519MLKEM768, move |nonce| {
        serde_json::to_vec(&n2.response(&nonce, &spki)).unwrap()
    });
    let nonce = [5u8; 32];
    let f = fetch_attestation(
        "keys.capcore.dev",
        443,
        Some(&format!("127.0.0.1:{port}")),
        &nonce,
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(check(&nsm, &f, &nonce).is_ok());
}

#[test]
fn spec_formats_10_relayed_attestation_through_another_tls_key_is_refused() {
    // A man in the middle terminates TLS with its own certificate and relays the box's genuine
    // attestation (which binds the box's TLS key, not the relay's).
    let nsm = Arc::new(Nsm::new());
    let box_spki = spki_sha256(&tls_cert().der).unwrap();
    let n2 = nsm.clone();
    let port = serve_once(
        tls_cert(),
        provider::kx_group::X25519MLKEM768,
        move |nonce| serde_json::to_vec(&n2.response(&nonce, &box_spki)).unwrap(),
    );
    let nonce = [6u8; 32];
    let f = fetch_attestation(
        "keys.capcore.dev",
        443,
        Some(&format!("127.0.0.1:{port}")),
        &nonce,
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(
        check(&nsm, &f, &nonce),
        Err(AttestRefusal::TlsKeyConnection)
    );
}

#[test]
fn spec_transport_classical_only_server_is_refused() {
    let port = serve_once(tls_cert(), provider::kx_group::X25519, |_| b"{}".to_vec());
    let r = fetch_attestation(
        "keys.capcore.dev",
        443,
        Some(&format!("127.0.0.1:{port}")),
        &[1u8; 32],
        Duration::from_secs(10),
    );
    assert!(matches!(r, Err(LiveError::Tls(_))), "{:?}", r.err());
}

#[test]
fn spec_formats_10_non_contract_body_is_refused() {
    let port = serve_once(tls_cert(), provider::kx_group::X25519MLKEM768, |_| {
        br#"{"v":1,"extra":true}"#.to_vec()
    });
    let r = fetch_attestation(
        "keys.capcore.dev",
        443,
        Some(&format!("127.0.0.1:{port}")),
        &[1u8; 32],
        Duration::from_secs(10),
    );
    assert!(matches!(r, Err(LiveError::Body(_))));
}

#[test]
fn spec_watchers_live_box_unreachable_is_an_error_not_a_pass() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let r = fetch_attestation(
        "keys.capcore.dev",
        443,
        Some(&format!("127.0.0.1:{port}")),
        &[1u8; 32],
        Duration::from_secs(2),
    );
    assert!(matches!(r, Err(LiveError::Connect(_))));
}

// ---------- HTTP edge cases over a real TLS connection ----------

fn fetch(port: u16, nonce: &[u8; 32]) -> Result<caphub_verify::live::Fetched, LiveError> {
    fetch_attestation(
        "keys.capcore.dev",
        443,
        Some(&format!("127.0.0.1:{port}")),
        nonce,
        Duration::from_secs(10),
    )
}

/// A box answering `head` + its genuine attestation (JSON) for the request's nonce.
fn serve_attestation(
    close_notify: bool,
    head: impl FnOnce(usize) -> String + Send + 'static,
    body: impl FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static,
) -> (Arc<Nsm>, u16) {
    let nsm = Arc::new(Nsm::new());
    let cert = tls_cert();
    let spki = spki_sha256(&cert.der).unwrap();
    let n2 = nsm.clone();
    let port = serve_raw(
        cert,
        provider::kx_group::X25519MLKEM768,
        close_notify,
        move |nonce| {
            let json = serde_json::to_vec(&n2.response(&nonce, &spki)).unwrap();
            [head(json.len()).into_bytes(), body(json)].concat()
        },
    );
    (nsm, port)
}

#[test]
fn spec_formats_10_live_complete_response_without_close_notify_is_accepted() {
    let (nsm, port) = serve_attestation(
        false,
        |n| format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n"),
        |j| j,
    );
    let nonce = [11u8; 32];
    let f = fetch(port, &nonce).unwrap();
    assert!(check(&nsm, &f, &nonce).is_ok());
}

#[test]
fn spec_formats_10_live_truncated_response_without_close_notify_is_refused() {
    // The server promises more than it sends, then drops TCP: a truncation must not parse.
    let (_, port) = serve_attestation(
        false,
        |n| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", n + 10),
        |j| j,
    );
    let r = fetch(port, &[12u8; 32]);
    assert!(matches!(r, Err(LiveError::Http(_))), "{:?}", r.err());
}

#[test]
fn spec_formats_10_live_chunked_response_with_extensions_is_accepted() {
    let (nsm, port) = serve_attestation(
        true,
        |_| "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".into(),
        |j| {
            let (a, b) = j.split_at(j.len() / 2);
            let mut out = format!("{:x};ext=1\r\n", a.len()).into_bytes();
            out.extend_from_slice(a);
            out.extend_from_slice(format!("\r\n{:X}\r\n", b.len()).as_bytes());
            out.extend_from_slice(b);
            out.extend_from_slice(b"\r\n0\r\n\r\n");
            out
        },
    );
    let nonce = [13u8; 32];
    let f = fetch(port, &nonce).unwrap();
    assert!(check(&nsm, &f, &nonce).is_ok());
}

#[test]
fn spec_watchers_live_box_non_200_status_is_refused_even_with_a_valid_body() {
    for status in ["500 Internal Server Error", "404 Not Found", "302 Found"] {
        let st = status.to_string();
        let (_, port) = serve_attestation(
            true,
            move |n| format!("HTTP/1.1 {st}\r\nContent-Length: {n}\r\n\r\n"),
            |j| j,
        );
        let r = fetch(port, &[14u8; 32]);
        let code = status.split(' ').next().unwrap();
        assert!(
            matches!(&r, Err(LiveError::Http(m)) if m.contains(code)),
            "{status}: {:?}",
            r.err()
        );
    }
}

#[test]
fn spec_formats_10_live_response_over_1_mib_is_refused() {
    let big = caphub_verify::live::MAX_RESPONSE_BYTES + 1;
    let (_, port) = serve_attestation(
        true,
        move |_| format!("HTTP/1.1 200 OK\r\nContent-Length: {big}\r\n\r\n"),
        move |_| vec![b' '; big],
    );
    let r = fetch(port, &[15u8; 32]);
    assert!(
        matches!(&r, Err(LiveError::Http(m)) if m.contains("1 MiB")),
        "{:?}",
        r.err()
    );
}

#[test]
fn spec_watchers_live_box_bad_host_is_an_address_error() {
    let r = fetch_attestation(
        "not a host name",
        443,
        Some("127.0.0.1:1"),
        &[1u8; 32],
        Duration::from_secs(2),
    );
    assert!(matches!(r, Err(LiveError::Address(_))));
    let r = fetch_attestation(
        "keys.capcore.dev",
        443,
        Some("no-port-here"),
        &[1u8; 32],
        Duration::from_secs(2),
    );
    assert!(matches!(r, Err(LiveError::Address(_))));
}

/// A box that completes TLS, then drips an endless response one byte every 50 ms for `for_ms`.
fn serve_drip(for_ms: u64) -> u16 {
    let cert = tls_cert();
    let mut p = provider::default_provider();
    p.kx_groups = vec![provider::kx_group::X25519MLKEM768];
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der], cert.key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let start = std::time::Instant::now();
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n";
        for b in head.iter().chain(std::iter::repeat(&b' ')) {
            if start.elapsed() > Duration::from_millis(for_ms) {
                return;
            }
            if tls.write_all(&[*b]).and_then(|_| tls.flush()).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    port
}

#[test]
fn spec_watchers_live_box_dripping_server_hits_one_overall_deadline() {
    // Every read succeeds within the per-read timeout, so only an overall deadline stops it.
    let port = serve_drip(15_000);
    let start = std::time::Instant::now();
    let r = fetch_attestation(
        "keys.capcore.dev",
        443,
        Some(&format!("127.0.0.1:{port}")),
        &[16u8; 32],
        Duration::from_secs(1),
    );
    let took = start.elapsed();
    assert!(
        matches!(r, Err(LiveError::Timeout) | Err(LiveError::Tls(_))),
        "{:?}",
        r.err()
    );
    assert!(took < Duration::from_secs(4), "took {took:?}");
}
