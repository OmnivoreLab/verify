//! Box attestation check (SPEC "Checks the box runs" 1, "Watchers: Live box").
//!
//! Accept an `AttestationResponse` only if:
//! - the document is a COSE_Sign1 (untagged or tag 18) whose protected header is exactly ES384,
//!   signed with the leaf certificate's P-384 key over `["Signature1", protected, h'', payload]`;
//! - the leaf chains, through the document's `cabundle`, to one of the caller's PINNED roots at the
//!   given time (the bundle's own root is never trusted);
//! - the caller's nonce equals both the response's and the document's nonce;
//! - PCR0–2 are present, 48 bytes each, not all zeros, and equal the activated release;
//! - `user_data` is exactly 64 bytes: `[0..32] == tls_spki_sha256` (and equals the SPKI hash of the
//!   certificate on the same connection, when the caller has one) and
//!   `[32..64] == record_key_id == SHA-256(record_public_key)`.

use std::collections::BTreeMap;

use ciborium::value::Value;
use pb_formats::attestation::AttestationResponse;
use pb_formats::common::{Hash32, FORMAT_VERSION};
use rustls_pki_types::{CertificateDer, UnixTime};
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};

pub const PCR_LEN: usize = 48;
pub const NONCE_LEN: usize = 32;
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// COSE algorithm id for ES384.
const COSE_ES384: i64 = -35;
/// COSE_Sign1 CBOR tag.
const COSE_SIGN1_TAG: u64 = 18;

#[derive(Clone, Debug, thiserror::Error, PartialEq)]
pub enum AttestRefusal {
    #[error("unknown response format version {0}")]
    Version(u16),
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("protected header is not exactly ES384")]
    Algorithm,
    #[error("certificate chain does not reach a pinned root: {0}")]
    Chain(String),
    #[error("COSE signature does not verify with the leaf key")]
    Signature,
    #[error("nonce does not match ours")]
    Nonce,
    #[error("PCR{0} missing or not 48 bytes")]
    PcrMissing(u8),
    #[error("PCR{0} is all zeros (debug-mode or unmeasured enclave)")]
    PcrZero(u8),
    #[error("PCR{0} differs from the activated release")]
    PcrMismatch(u8),
    #[error("user_data is not 64 bytes")]
    UserDataLen,
    #[error("TLS key hash does not match user_data")]
    TlsKey,
    #[error("TLS key on this connection differs from the attested one")]
    TlsKeyConnection,
    #[error("record key does not match user_data / record_key_id")]
    RecordKey,
    /// The box reports (outside the signed document) a different attestation root than the one
    /// we verified it against: its measured config is not the config we bound.
    #[error("the box reports attestation root {0}, not the root we verified against")]
    RootClaim(String),
}

/// What the caller requires.
pub struct Expect<'a> {
    /// Pinned roots (DER): the attestation root of the signed box config (
    /// default the AWS Nitro Enclaves root).
    pub roots: &'a [Vec<u8>],
    /// Our own random nonce for this request.
    pub nonce: &'a [u8; NONCE_LEN],
    /// PCR0–2 of the activated release (from the release log).
    pub pcrs: &'a [[u8; PCR_LEN]; 3],
    /// SHA-256 of the SPKI of the TLS certificate seen on the same connection, when live.
    pub connection_spki_sha256: Option<&'a Hash32>,
    /// Time for certificate validity, Unix ms.
    pub at_ms: u64,
}

/// What a verified attestation establishes.
#[derive(Clone, Debug, PartialEq)]
pub struct Attested {
    pub module_id: String,
    pub timestamp_ms: u64,
    pub pcrs: [[u8; PCR_LEN]; 3],
    pub tls_spki_sha256: Hash32,
    /// Pin `record_key_id -> record_public_key` for this box version.
    pub record_key_id: Hash32,
    pub record_public_key: Vec<u8>,
}

fn malformed(what: &'static str) -> AttestRefusal {
    AttestRefusal::Malformed(what)
}

fn get<'v>(map: &'v [(Value, Value)], key: &str) -> Option<&'v Value> {
    let mut found = None;
    for (k, v) in map {
        if k.as_text() == Some(key) {
            if found.is_some() {
                return None; // duplicate key: treat as missing (malformed)
            }
            found = Some(v);
        }
    }
    found
}

fn bytes<'v>(map: &'v [(Value, Value)], key: &'static str) -> Result<&'v [u8], AttestRefusal> {
    get(map, key)
        .and_then(Value::as_bytes)
        .map(Vec::as_slice)
        .ok_or(malformed(key))
}

/// The COSE Sig_structure for COSE_Sign1 with empty external AAD.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let v = Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.to_vec()),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).expect("static cbor");
    out
}

fn is_es384_header(protected: &[u8]) -> bool {
    let Ok(Value::Map(m)) = ciborium::de::from_reader::<Value, _>(protected) else {
        return false;
    };
    m.len() == 1
        && m[0].0.as_integer().map(i128::from) == Some(1)
        && m[0].1.as_integer().map(i128::from) == Some(COSE_ES384 as i128)
}

fn decode_b64(b: &pb_formats::common::B64u, what: &'static str) -> Result<Vec<u8>, AttestRefusal> {
    b.decode().map_err(|_| malformed(what))
}

/// Checks the chain from `leaf` through `intermediates` to one of `roots` at `at_ms`.
fn verify_chain(
    leaf: &[u8],
    intermediates: &[Vec<u8>],
    roots: &[Vec<u8>],
    at_ms: u64,
) -> Result<(), AttestRefusal> {
    let root_ders: Vec<CertificateDer<'_>> = roots
        .iter()
        .map(|r| CertificateDer::from(r.as_slice()))
        .collect();
    let anchors = root_ders
        .iter()
        .map(|r| {
            anchor_from_trusted_cert(r)
                .map_err(|e| AttestRefusal::Chain(format!("pinned root: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let inter: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let leaf_der = CertificateDer::from(leaf);
    let ee = EndEntityCert::try_from(&leaf_der)
        .map_err(|e| AttestRefusal::Chain(format!("leaf: {e}")))?;
    let time = UnixTime::since_unix_epoch(std::time::Duration::from_millis(at_ms));
    // Nitro certificates carry no EKU; one that does must allow client auth.
    ee.verify_for_usage(
        &[
            webpki::aws_lc_rs::ECDSA_P384_SHA384,
            webpki::aws_lc_rs::ECDSA_P256_SHA256,
            webpki::aws_lc_rs::ECDSA_P384_SHA256,
            webpki::aws_lc_rs::ECDSA_P256_SHA384,
        ],
        &anchors,
        &inter,
        time,
        KeyUsage::client_auth(),
        None,
        None,
    )
    .map_err(|e| AttestRefusal::Chain(e.to_string()))?;
    Ok(())
}

/// Raw uncompressed P-384 public key of the leaf.
fn leaf_p384_key(leaf: &[u8]) -> Result<Vec<u8>, AttestRefusal> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(leaf).map_err(|_| malformed("leaf certificate"))?;
    Ok(cert.public_key().subject_public_key.data.to_vec())
}

/// Payload keys a Nitro attestation document carries; any other key is refused (vectors).
const PAYLOAD_KEYS: [&str; 9] = [
    "module_id",
    "digest",
    "timestamp",
    "pcrs",
    "certificate",
    "cabundle",
    "public_key",
    "user_data",
    "nonce",
];

/// When certificate validity is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckTime {
    /// A live check: now (Unix ms).
    At(u64),
    /// A stored document: its own signed `timestamp` (Nitro leaves live hours).
    DocumentTimestamp,
}

/// A verified attestation document's signed content.
#[derive(Clone, Debug, PartialEq)]
pub struct Document {
    pub module_id: String,
    pub timestamp_ms: u64,
    /// Every PCR in the document, index -> 48 bytes.
    pub pcrs: BTreeMap<u8, [u8; PCR_LEN]>,
    pub user_data: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
}

/// Decodes exactly one CBOR item; trailing bytes are refused.
fn cbor_exact(bytes: &[u8], what: &'static str) -> Result<Value, AttestRefusal> {
    let mut cur = std::io::Cursor::new(bytes);
    let v: Value = ciborium::de::from_reader(&mut cur).map_err(|_| malformed(what))?;
    if cur.position() as usize != bytes.len() {
        return Err(malformed(what));
    }
    Ok(v)
}

fn opt_bytes(map: &[(Value, Value)], key: &'static str) -> Result<Option<Vec<u8>>, AttestRefusal> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bytes(b)) => Ok(Some(b.clone())),
        Some(_) => Err(malformed(key)),
    }
}

/// Verifies a COSE_Sign1 Nitro attestation document: structure, ES384 signature by the leaf, and
/// the chain leaf -> cabundle -> one of `roots` (cabundle[0] must itself be a pinned root), at
/// `when`. PCR0-2 must be present and not all zeros. Independent of box-attest-seal.
pub fn verify_document(
    doc: &[u8],
    roots: &[Vec<u8>],
    when: CheckTime,
) -> Result<Document, AttestRefusal> {
    // COSE_Sign1: [protected: bstr, unprotected: map, payload: bstr, signature: bstr]
    let v = match cbor_exact(doc, "document CBOR")? {
        Value::Tag(COSE_SIGN1_TAG, inner) => *inner,
        Value::Tag(..) => return Err(malformed("document tag")),
        other => other,
    };
    let Value::Array(parts) = v else {
        return Err(malformed("COSE_Sign1"));
    };
    let [Value::Bytes(protected), Value::Map(_), Value::Bytes(payload), Value::Bytes(signature)] =
        parts.as_slice()
    else {
        return Err(malformed("COSE_Sign1"));
    };
    if !is_es384_header(protected) {
        return Err(AttestRefusal::Algorithm);
    }
    if signature.len() != 96 {
        return Err(AttestRefusal::Signature);
    }
    let Value::Map(p) = cbor_exact(payload, "payload CBOR")? else {
        return Err(malformed("payload"));
    };
    let mut seen = std::collections::HashSet::new();
    for (k, _) in &p {
        let Some(name) = k.as_text().filter(|n| PAYLOAD_KEYS.contains(n)) else {
            return Err(malformed("unknown payload key"));
        };
        if !seen.insert(name) {
            return Err(malformed("duplicate payload key"));
        }
    }

    let module_id = get(&p, "module_id")
        .and_then(Value::as_text)
        .filter(|s| !s.is_empty())
        .ok_or(malformed("module_id"))?;
    if get(&p, "digest").and_then(Value::as_text) != Some("SHA384") {
        return Err(malformed("digest"));
    }
    let timestamp_ms = get(&p, "timestamp")
        .and_then(Value::as_integer)
        .and_then(|i| u64::try_from(i).ok())
        .ok_or(malformed("timestamp"))?;
    let leaf = bytes(&p, "certificate")?;
    let cabundle: Vec<Vec<u8>> = match get(&p, "cabundle") {
        Some(Value::Array(a)) if !a.is_empty() => a
            .iter()
            .map(|c| c.as_bytes().cloned().ok_or(malformed("cabundle")))
            .collect::<Result<_, _>>()?,
        _ => return Err(malformed("cabundle")),
    };
    if !roots.contains(&cabundle[0]) {
        return Err(AttestRefusal::Chain(
            "cabundle[0] is not a pinned root".into(),
        ));
    }

    // Chain first, then the signature with the now-trusted leaf key.
    let at_ms = match when {
        CheckTime::At(ms) => ms,
        CheckTime::DocumentTimestamp => timestamp_ms,
    };
    verify_chain(leaf, &cabundle, roots, at_ms)?;
    let leaf_key = leaf_p384_key(leaf)?;
    aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED,
        &leaf_key,
    )
    .verify(&sig_structure(protected, payload), signature)
    .map_err(|_| AttestRefusal::Signature)?;

    let Some(Value::Map(pcr_map)) = get(&p, "pcrs") else {
        return Err(malformed("pcrs"));
    };
    let mut pcrs = BTreeMap::new();
    for (k, v) in pcr_map {
        let idx = k
            .as_integer()
            .and_then(|i| u8::try_from(i).ok())
            .filter(|i| *i < 32)
            .ok_or(malformed("pcr index"))?;
        let b: [u8; PCR_LEN] = v
            .as_bytes()
            .and_then(|b| b.as_slice().try_into().ok())
            .ok_or(AttestRefusal::PcrMissing(idx))?;
        if pcrs.insert(idx, b).is_some() {
            return Err(malformed("duplicate PCR index"));
        }
    }
    for i in 0..3u8 {
        let b = pcrs.get(&i).ok_or(AttestRefusal::PcrMissing(i))?;
        if b.iter().all(|x| *x == 0) {
            return Err(AttestRefusal::PcrZero(i));
        }
    }
    Ok(Document {
        module_id: module_id.to_string(),
        timestamp_ms,
        pcrs,
        user_data: opt_bytes(&p, "user_data")?,
        nonce: opt_bytes(&p, "nonce")?,
        public_key: opt_bytes(&p, "public_key")?,
    })
}

/// Live check of an `AttestationResponse`: the document per `verify_document` at
/// `exp.at_ms`, plus our nonce, the activated PCR0-2, the TLS key and the record key bindings.
pub fn verify_attestation(
    resp: &AttestationResponse,
    exp: &Expect<'_>,
) -> Result<Attested, AttestRefusal> {
    if resp.v != FORMAT_VERSION {
        return Err(AttestRefusal::Version(resp.v));
    }
    if decode_b64(&resp.nonce, "response nonce")? != exp.nonce {
        return Err(AttestRefusal::Nonce);
    }
    let doc = verify_document(
        &decode_b64(&resp.document, "document")?,
        exp.roots,
        CheckTime::At(exp.at_ms),
    )?;
    if doc.nonce.as_deref() != Some(exp.nonce.as_slice()) {
        return Err(AttestRefusal::Nonce);
    }
    let mut pcrs = [[0u8; PCR_LEN]; 3];
    for i in 0..3u8 {
        pcrs[i as usize] = doc.pcrs[&i];
        if pcrs[i as usize] != exp.pcrs[i as usize] {
            return Err(AttestRefusal::PcrMismatch(i));
        }
    }
    let user_data = doc.user_data.as_deref().ok_or(AttestRefusal::UserDataLen)?;
    if user_data.len() != 64 {
        return Err(AttestRefusal::UserDataLen);
    }
    let tls = Hash32(hex::encode(&user_data[..32]));
    if tls != resp.tls_spki_sha256 {
        return Err(AttestRefusal::TlsKey);
    }
    if let Some(conn) = exp.connection_spki_sha256 {
        if conn != &tls {
            return Err(AttestRefusal::TlsKeyConnection);
        }
    }
    let record_public_key = decode_b64(&resp.record_public_key, "record_public_key")?;
    let rk = Hash32(hex::encode(&user_data[32..]));
    if record_public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN
        || rk != resp.record_key_id
        || Hash32::of(&record_public_key) != rk
    {
        return Err(AttestRefusal::RecordKey);
    }
    root_claim_matches(resp, exp.roots)?;
    Ok(Attested {
        module_id: doc.module_id,
        timestamp_ms: doc.timestamp_ms,
        pcrs,
        tls_spki_sha256: tls,
        record_key_id: rk,
        record_public_key,
    })
}

/// The response's `attestation_root_sha256` is never trusted (the document is verified against
/// OUR pinned roots); a claim naming another root means the box runs some other config: refuse.
pub fn root_claim_matches(
    resp: &AttestationResponse,
    roots: &[Vec<u8>],
) -> Result<(), AttestRefusal> {
    if roots
        .iter()
        .any(|r| Hash32::of(r) == resp.attestation_root_sha256)
    {
        return Ok(());
    }
    Err(AttestRefusal::RootClaim(crate::cli::clean(
        resp.attestation_root_sha256
            .0
            .chars()
            .take(64)
            .collect::<String>(),
    )))
}

/// SHA-256 over the DER of the AWS Nitro Enclaves Root-G1 certificate, as AWS publishes it
/// (docs.aws.amazon.com/enclaves/latest/user/verify-root.html). The zip it ships in hashes to
/// 8cf60e2b...faff7c (the value in aws-nitro-enclaves-nsm-api docs); that is the zip, not the cert.
pub const AWS_NITRO_ROOT_G1_SHA256: &str =
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
const AWS_NITRO_ROOT_G1_PEM: &str = include_str!("../roots/aws-nitro-enclaves-root-g1.pem");

/// DER of a single-certificate PEM.
pub fn pem_to_der(pem: &[u8]) -> Option<Vec<u8>> {
    let (rest, p) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let rest_is_blank = rest.iter().all(|b| b.is_ascii_whitespace());
    (p.label == "CERTIFICATE" && rest_is_blank).then_some(p.contents)
}

/// The pinned AWS root for release boxes. Fails closed if the embedded file was altered.
pub fn aws_nitro_root_der() -> Result<Vec<u8>, AttestRefusal> {
    let der = pem_to_der(AWS_NITRO_ROOT_G1_PEM.as_bytes()).ok_or(malformed("embedded AWS root"))?;
    if Hash32::of(&der).0 != AWS_NITRO_ROOT_G1_SHA256 {
        return Err(AttestRefusal::Chain(
            "embedded AWS root does not match its pinned fingerprint".into(),
        ));
    }
    Ok(der)
}
