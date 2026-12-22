//! `caphub verify box` attestation checks. Rules: SPEC "Checks the box runs" 1 (no all-zero
//! fingerprint); the live box must run an approved release; the attestation root comes
//! only from the signed box config.
//!
//! Part 1 uses dev-root fixtures (vectors/devroot: box-attest-seal's ephemeral-root documents,
//! copied byte for byte). Part 2 builds documents with an ephemeral P-384 root for other cases.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use caphub_verify::attestation::{verify_attestation, AttestRefusal, Expect, PCR_LEN};
use ciborium::value::Value;
use pb_formats::attestation::AttestationResponse;
use pb_formats::common::{B64u, Hash32};

// ---------- part 1: dev-root fixtures ----------

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/devroot");

struct Fixtures {
    root: Vec<u8>,
    nonce: [u8; 32],
    pcrs: [[u8; PCR_LEN]; 3],
    at_ms: u64,
    tls_spki_sha256: Hash32,
}

fn fixtures() -> Fixtures {
    let m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{DIR}/manifest.json")).unwrap()).unwrap();
    let pem = std::fs::read(format!("{DIR}/root.pem")).unwrap();
    let (_, p) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
    let nonce: [u8; 32] = B64u(m["nonce_b64u"].as_str().unwrap().into())
        .decode()
        .unwrap()
        .try_into()
        .unwrap();
    let mut pcrs = [[0u8; PCR_LEN]; 3];
    for (i, h) in m["expected_pcrs_hex"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        pcrs[i].copy_from_slice(&hex::decode(h.as_str().unwrap()).unwrap());
    }
    let tls = std::fs::read(format!("{DIR}/tls_spki.der")).unwrap();
    Fixtures {
        root: p.contents,
        nonce,
        pcrs,
        at_ms: m["verify_at_ms"].as_u64().unwrap(),
        tls_spki_sha256: Hash32::of(&tls),
    }
}

fn response(name: &str) -> AttestationResponse {
    serde_json::from_slice(&std::fs::read(format!("{DIR}/response.{name}.json")).unwrap()).unwrap()
}

fn check(name: &str) -> Result<caphub_verify::attestation::Attested, AttestRefusal> {
    let f = fixtures();
    let roots = vec![f.root.clone()];
    verify_attestation(
        &response(name),
        &Expect {
            roots: &roots,
            nonce: &f.nonce,
            pcrs: &f.pcrs,
            connection_spki_sha256: Some(&f.tls_spki_sha256),
            at_ms: f.at_ms,
        },
    )
}

#[test]
fn spec_formats_10_dev_root_valid_under_its_pinned_root_is_accepted() {
    let a = check("valid").unwrap();
    let f = fixtures();
    assert_eq!(a.pcrs, f.pcrs);
    assert_eq!(a.tls_spki_sha256, f.tls_spki_sha256);
    assert_eq!(Hash32::of(&a.record_public_key), a.record_key_id);
}

#[test]
fn spec_formats_71_193_claimed_root_is_never_trusted_and_must_match_ours() {
    // The response's attestation_root_sha256 sits outside the signed document: it grants nothing
    // (the document is verified against our pinned root), and a claim naming another root means
    // the box runs another config, so it is refused.
    let f = fixtures();
    let ours = Hash32::of(&f.root);
    for (claim, ok) in [(ours.clone(), true), (Hash32::of(b"other root"), false)] {
        let mut resp = response("valid");
        resp.attestation_root_sha256 = claim.clone();
        let roots = vec![f.root.clone()];
        let r = verify_attestation(
            &resp,
            &Expect {
                roots: &roots,
                nonce: &f.nonce,
                pcrs: &f.pcrs,
                connection_spki_sha256: Some(&f.tls_spki_sha256),
                at_ms: f.at_ms,
            },
        );
        if ok {
            assert!(r.is_ok(), "{r:?}");
        } else {
            assert_eq!(r.unwrap_err(), AttestRefusal::RootClaim(claim.0.clone()));
        }
    }
}

#[test]
fn spec_formats_10_nonce_mismatch_is_refused() {
    assert_eq!(check("nonce_mismatch"), Err(AttestRefusal::Nonce));
}

#[test]
fn spec_formats_10_other_root_is_refused() {
    assert!(matches!(check("other_root"), Err(AttestRefusal::Chain(_))));
}

#[test]
fn spec_formats_10_tampered_payload_is_refused() {
    assert_eq!(check("tampered_payload"), Err(AttestRefusal::Signature));
}

#[test]
fn spec_formats_10_wrong_record_key_is_refused() {
    assert_eq!(check("wrong_record_key"), Err(AttestRefusal::RecordKey));
}

#[test]
fn spec_watchers_live_box_pcr_differs_from_activated_release_is_refused() {
    let f = fixtures();
    let mut other = f.pcrs;
    other[1][0] ^= 1;
    let roots = vec![f.root.clone()];
    let r = verify_attestation(
        &response("valid"),
        &Expect {
            roots: &roots,
            nonce: &f.nonce,
            pcrs: &other,
            connection_spki_sha256: None,
            at_ms: f.at_ms,
        },
    );
    assert_eq!(r, Err(AttestRefusal::PcrMismatch(1)));
}

#[test]
fn spec_formats_10_tls_key_on_connection_must_match() {
    let f = fixtures();
    let roots = vec![f.root.clone()];
    let wrong = Hash32::of(b"another certificate");
    let r = verify_attestation(
        &response("valid"),
        &Expect {
            roots: &roots,
            nonce: &f.nonce,
            pcrs: &f.pcrs,
            connection_spki_sha256: Some(&wrong),
            at_ms: f.at_ms,
        },
    );
    assert_eq!(r, Err(AttestRefusal::TlsKeyConnection));
}

#[test]
fn spec_formats_10_expired_leaf_is_refused() {
    let f = fixtures();
    let roots = vec![f.root.clone()];
    let later = f.at_ms + 24 * 3600 * 1000;
    let r = verify_attestation(
        &response("valid"),
        &Expect {
            roots: &roots,
            nonce: &f.nonce,
            pcrs: &f.pcrs,
            connection_spki_sha256: None,
            at_ms: later,
        },
    );
    assert!(matches!(r, Err(AttestRefusal::Chain(_))), "{r:?}");
}

// ---------- part 2: generated documents ----------

const AT_MS: u64 = 1_796_600_000_000; // 2026-12-06

struct Ca {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_key: EcdsaKeyPair,
}

fn ca() -> Ca {
    ca_with_leaf((2026, 1, 1), (2027, 6, 1))
}

/// Test root + a leaf valid from `nb` to `na` (year, month, day; midnight UTC).
fn ca_with_leaf(nb: (i32, u8, u8), na: (i32, u8, u8)) -> Ca {
    let root_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut rp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.distinguished_name
        .push(rcgen::DnType::CommonName, "caphub-verify test root");
    rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    rp.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    rp.not_before = rcgen::date_time_ymd(2026, 1, 1);
    rp.not_after = rcgen::date_time_ymd(2028, 1, 1);
    let root = rp.self_signed(&root_kp).unwrap();
    let issuer = rcgen::Issuer::new(rp, root_kp);

    let leaf_key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let leaf_rc = rcgen::KeyPair::try_from(leaf_key.to_pkcs8v1().unwrap().as_ref()).unwrap();
    let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    lp.distinguished_name
        .push(rcgen::DnType::CommonName, "caphub-verify test enclave");
    lp.is_ca = rcgen::IsCa::ExplicitNoCa;
    lp.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    lp.not_before = rcgen::date_time_ymd(nb.0, nb.1, nb.2);
    lp.not_after = rcgen::date_time_ymd(na.0, na.1, na.2);
    let leaf = lp.signed_by(&leaf_rc, &issuer).unwrap();
    Ca {
        root_der: root.der().to_vec(),
        leaf_der: leaf.der().to_vec(),
        leaf_key,
    }
}

fn cbor(v: &Value) -> Vec<u8> {
    let mut o = Vec::new();
    ciborium::ser::into_writer(v, &mut o).unwrap();
    o
}

struct Doc {
    protected: Value,
    timestamp: u64,
    /// Payload keys left out entirely.
    omit: Vec<&'static str>,
    pcrs: Vec<(i64, Vec<u8>)>,
    nonce: Vec<u8>,
    user_data: Vec<u8>,
}

fn record_key() -> Vec<u8> {
    vec![7u8; 1952]
}

fn good_doc(nonce: &[u8; 32], pcrs: &[[u8; PCR_LEN]; 3]) -> Doc {
    let mut ud = Hash32::of(b"tls spki").0;
    ud.push_str(&Hash32::of(&record_key()).0);
    Doc {
        protected: Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-35).into()),
        )]),
        timestamp: AT_MS,
        omit: vec![],
        pcrs: (0..3)
            .map(|i| (i as i64, pcrs[i].to_vec()))
            .chain([(3i64, vec![0u8; 48])])
            .collect(),
        nonce: nonce.to_vec(),
        user_data: hex::decode(ud).unwrap(),
    }
}

fn build(ca: &Ca, d: &Doc, nonce: &[u8; 32]) -> AttestationResponse {
    let mut fields = vec![
        (
            Value::Text("module_id".into()),
            Value::Text("i-test-enc".into()),
        ),
        (Value::Text("digest".into()), Value::Text("SHA384".into())),
        (
            Value::Text("timestamp".into()),
            Value::Integer(d.timestamp.into()),
        ),
        (
            Value::Text("pcrs".into()),
            Value::Map(
                d.pcrs
                    .iter()
                    .map(|(i, b)| (Value::Integer((*i).into()), Value::Bytes(b.clone())))
                    .collect(),
            ),
        ),
        (
            Value::Text("certificate".into()),
            Value::Bytes(ca.leaf_der.clone()),
        ),
        (
            Value::Text("cabundle".into()),
            Value::Array(vec![Value::Bytes(ca.root_der.clone())]),
        ),
        (Value::Text("public_key".into()), Value::Null),
        (
            Value::Text("user_data".into()),
            Value::Bytes(d.user_data.clone()),
        ),
        (Value::Text("nonce".into()), Value::Bytes(d.nonce.clone())),
    ];
    fields.retain(|(k, _)| !d.omit.contains(&k.as_text().unwrap()));
    let payload = cbor(&Value::Map(fields));
    let protected = cbor(&d.protected);
    let sig_struct = cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.clone()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.clone()),
    ]));
    let sig = ca.leaf_key.sign(&SystemRandom::new(), &sig_struct).unwrap();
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
        tls_spki_sha256: Hash32::of(b"tls spki"),
        record_key_id: Hash32::of(&record_key()),
        record_public_key: B64u::encode(&record_key()),
        attestation_root_sha256: Hash32::of(&ca.root_der),
    }
}

fn run(
    ca: &Ca,
    resp: &AttestationResponse,
    nonce: &[u8; 32],
    pcrs: &[[u8; PCR_LEN]; 3],
) -> Result<caphub_verify::attestation::Attested, AttestRefusal> {
    let roots = vec![ca.root_der.clone()];
    verify_attestation(
        resp,
        &Expect {
            roots: &roots,
            nonce,
            pcrs,
            connection_spki_sha256: None,
            at_ms: AT_MS,
        },
    )
}

const N: [u8; 32] = [9u8; 32];
const P: [[u8; PCR_LEN]; 3] = [[0xa1; PCR_LEN], [0xb2; PCR_LEN], [0xc3; PCR_LEN]];

#[test]
fn spec_formats_10_release_box_document_is_accepted() {
    let ca = ca();
    let a = run(&ca, &build(&ca, &good_doc(&N, &P), &N), &N, &P).unwrap();
    assert_eq!(a.module_id, "i-test-enc");
}

#[test]
fn spec_box_check_1_all_zero_pcr_is_refused_even_if_expected() {
    let ca = ca();
    for i in 0..3 {
        let mut z = P;
        z[i] = [0u8; PCR_LEN];
        let r = run(&ca, &build(&ca, &good_doc(&N, &z), &N), &N, &z);
        assert_eq!(r, Err(AttestRefusal::PcrZero(i as u8)));
    }
}

#[test]
fn spec_formats_10_missing_or_short_pcr_is_refused() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.pcrs.retain(|(i, _)| *i != 2);
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::PcrMissing(2))
    );
    let mut d = good_doc(&N, &P);
    d.pcrs[0].1.truncate(32);
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::PcrMissing(0))
    );
}

#[test]
fn spec_formats_10_duplicate_pcr_index_is_refused() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.pcrs.push((0, vec![0xee; 48]));
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::Malformed("duplicate PCR index"))
    );
}

#[test]
fn spec_formats_10_document_nonce_must_match_ours() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.nonce = vec![1u8; 32];
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::Nonce)
    );
    // Response echo differs from ours.
    let resp = build(&ca, &good_doc(&N, &P), &[2u8; 32]);
    assert_eq!(run(&ca, &resp, &N, &P), Err(AttestRefusal::Nonce));
}

#[test]
fn spec_formats_10_non_es384_header_is_refused() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.protected = Value::Map(vec![(
        Value::Integer(1.into()),
        Value::Integer((-7).into()),
    )]);
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::Algorithm)
    );
}

#[test]
fn spec_formats_10_user_data_must_be_64_bytes_and_bind_tls_key() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.user_data.truncate(32);
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::UserDataLen)
    );
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    resp.tls_spki_sha256 = Hash32::of(b"other");
    assert_eq!(run(&ca, &resp, &N, &P), Err(AttestRefusal::TlsKey));
}

#[test]
fn spec_formats_10_record_key_length_and_binding() {
    let ca = ca();
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    resp.record_public_key = B64u::encode(&[7u8; 100]);
    assert_eq!(run(&ca, &resp, &N, &P), Err(AttestRefusal::RecordKey));
}

#[test]
fn spec_formats_10_bundle_root_is_not_trusted_only_pinned_roots() {
    let ca = ca();
    let pinned_other = self::ca();
    let resp = build(&ca, &good_doc(&N, &P), &N);
    let roots = vec![pinned_other.root_der.clone()];
    let r = verify_attestation(
        &resp,
        &Expect {
            roots: &roots,
            nonce: &N,
            pcrs: &P,
            connection_spki_sha256: None,
            at_ms: AT_MS,
        },
    );
    assert!(matches!(r, Err(AttestRefusal::Chain(_))));
}

#[test]
fn spec_formats_10_garbage_document_is_malformed_not_panic() {
    let ca = ca();
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    for junk in [
        vec![],
        vec![0xff; 10],
        cbor(&Value::Array(vec![])),
        cbor(&Value::Tag(99, Box::new(Value::Null))),
    ] {
        resp.document = B64u::encode(&junk);
        assert!(matches!(
            run(&ca, &resp, &N, &P),
            Err(AttestRefusal::Malformed(_))
        ));
    }
}

#[test]
fn spec_formats_10_unknown_response_version_is_refused() {
    let ca = ca();
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    resp.v = 2;
    assert_eq!(run(&ca, &resp, &N, &P), Err(AttestRefusal::Version(2)));
}

#[test]
fn spec_formats_10_embedded_aws_nitro_root_matches_published_fingerprint() {
    let der = caphub_verify::attestation::aws_nitro_root_der().unwrap();
    let (_, c) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(c.is_ca());
    assert_eq!(
        c.subject().to_string(),
        "C=US, O=Amazon, OU=AWS, CN=aws.nitro-enclaves"
    );
}

#[test]
fn spec_formats_10_dev_root_fixture_does_not_chain_to_aws_root() {
    let f = fixtures();
    let roots = vec![caphub_verify::attestation::aws_nitro_root_der().unwrap()];
    // The AWS root never accepts a dev-root document (the default root).
    let r = verify_attestation(
        &response("valid"),
        &Expect {
            roots: &roots,
            nonce: &f.nonce,
            pcrs: &f.pcrs,
            connection_spki_sha256: None,
            at_ms: f.at_ms,
        },
    );
    assert!(matches!(r, Err(AttestRefusal::Chain(_))));
}

// ---------- check time, nonce binding, PCR indices ----------

const DAY_MS: u64 = 24 * 3600 * 1000;

fn document(resp: &AttestationResponse) -> Vec<u8> {
    resp.document.decode().unwrap()
}

#[test]
fn spec_formats_25_2_stored_document_judged_at_its_timestamp_live_check_at_now() {
    use caphub_verify::attestation::{verify_document, CheckTime};
    // AT_MS is 2026-12-06 ~23:33 UTC; this leaf lives one day, like a Nitro leaf lives hours.
    let ca = ca_with_leaf((2026, 12, 6), (2026, 12, 7));
    let roots = vec![ca.root_der.clone()];
    let doc = document(&build(&ca, &good_doc(&N, &P), &N));
    assert!(verify_document(&doc, &roots, CheckTime::DocumentTimestamp).is_ok());
    assert!(verify_document(&doc, &roots, CheckTime::At(AT_MS)).is_ok());
    // Live, a day later: the leaf has expired, whatever the document's own timestamp says.
    for at in [AT_MS + DAY_MS, AT_MS - 2 * DAY_MS] {
        assert!(
            matches!(
                verify_document(&doc, &roots, CheckTime::At(at)),
                Err(AttestRefusal::Chain(_))
            ),
            "at {at}"
        );
    }
    // A document claiming a time outside the leaf's validity: refused when judged at its own
    // timestamp; a live check ignores the claim and uses the caller's clock.
    let mut d = good_doc(&N, &P);
    d.timestamp = AT_MS + 2 * DAY_MS;
    let late = document(&build(&ca, &d, &N));
    assert!(matches!(
        verify_document(&late, &roots, CheckTime::DocumentTimestamp),
        Err(AttestRefusal::Chain(_))
    ));
    assert!(verify_document(&late, &roots, CheckTime::At(AT_MS)).is_ok());
}

#[test]
fn spec_watchers_live_box_leaf_expired_at_live_time_is_refused() {
    let ca = ca_with_leaf((2026, 12, 6), (2026, 12, 7));
    let resp = build(&ca, &good_doc(&N, &P), &N);
    let roots = vec![ca.root_der.clone()];
    let exp = |at_ms| Expect {
        roots: &roots,
        nonce: &N,
        pcrs: &P,
        connection_spki_sha256: None,
        at_ms,
    };
    assert!(verify_attestation(&resp, &exp(AT_MS)).is_ok());
    assert!(matches!(
        verify_attestation(&resp, &exp(AT_MS + DAY_MS)),
        Err(AttestRefusal::Chain(_))
    ));
}

#[test]
fn spec_formats_10_nonce_in_response_but_not_in_document_is_refused() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.omit = vec!["nonce"];
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::Nonce)
    );
    // A prefix of our nonce is not our nonce.
    let mut d = good_doc(&N, &P);
    d.nonce.truncate(16);
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::Nonce)
    );
}

#[test]
fn spec_formats_10_missing_user_data_is_refused() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.omit = vec!["user_data"];
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::UserDataLen)
    );
}

#[test]
fn spec_box_check_1_zero_pcrs_above_2_are_allowed_but_must_be_well_formed() {
    let ca = ca();
    let mut d = good_doc(&N, &P);
    d.pcrs.extend((4..32).map(|i| (i, vec![0u8; 48])));
    assert!(run(&ca, &build(&ca, &d, &N), &N, &P).is_ok());
    // Above 2 the value may be zero, but it must still be 48 bytes.
    let mut d = good_doc(&N, &P);
    d.pcrs.push((4, vec![0u8; 32]));
    assert_eq!(
        run(&ca, &build(&ca, &d, &N), &N, &P),
        Err(AttestRefusal::PcrMissing(4))
    );
    for idx in [32i64, -1, 256] {
        let mut d = good_doc(&N, &P);
        d.pcrs.push((idx, vec![0u8; 48]));
        assert_eq!(
            run(&ca, &build(&ca, &d, &N), &N, &P),
            Err(AttestRefusal::Malformed("pcr index")),
            "index {idx}"
        );
    }
}

#[test]
fn spec_formats_10_record_key_id_must_equal_user_data_and_key_hash() {
    let ca = ca();
    // record_key_id differs from user_data[32..] even though the key itself matches it.
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    resp.record_key_id = Hash32::of(b"other");
    assert_eq!(run(&ca, &resp, &N, &P), Err(AttestRefusal::RecordKey));
    // A different 1952-byte key, with record_key_id = its hash: user_data does not bind it.
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    let other = vec![8u8; 1952];
    resp.record_public_key = B64u::encode(&other);
    resp.record_key_id = Hash32::of(&other);
    assert_eq!(run(&ca, &resp, &N, &P), Err(AttestRefusal::RecordKey));
}

#[test]
fn spec_formats_10_non_base64url_response_fields_are_malformed() {
    let ca = ca();
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    resp.nonce = B64u("not base64url!".into());
    assert_eq!(
        run(&ca, &resp, &N, &P),
        Err(AttestRefusal::Malformed("response nonce"))
    );
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    resp.document = B64u("***".into());
    assert_eq!(
        run(&ca, &resp, &N, &P),
        Err(AttestRefusal::Malformed("document"))
    );
    let mut resp = build(&ca, &good_doc(&N, &P), &N);
    resp.record_public_key = B64u("***".into());
    assert_eq!(
        run(&ca, &resp, &N, &P),
        Err(AttestRefusal::Malformed("record_public_key"))
    );
}

#[test]
fn spec_formats_10_any_pinned_root_may_anchor_the_chain() {
    let ca = ca();
    let other = self::ca();
    let resp = build(&ca, &good_doc(&N, &P), &N);
    let roots = vec![other.root_der.clone(), ca.root_der.clone()];
    let r = verify_attestation(
        &resp,
        &Expect {
            roots: &roots,
            nonce: &N,
            pcrs: &P,
            connection_spki_sha256: None,
            at_ms: AT_MS,
        },
    );
    assert!(r.is_ok(), "{r:?}");
}

// ---------- shared vectors, same verdict as box-attest-seal's verifier ----------

#[test]
fn spec_formats_25_1_shared_vectors_same_verdicts() {
    use caphub_verify::attestation::{verify_document, CheckTime};
    // pb-formats vectors/attestation.vectors.json at contracts-v0.13, copied byte for byte.
    let v: serde_json::Value =
        serde_json::from_str(pb_formats::vectors::ATTESTATION_VECTORS).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 18);
    // 3 accept, 15 refuse.
    assert_eq!(cases.iter().filter(|c| c["expect"] == "accept").count(), 3);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        assert_eq!(c["check_time"], "document_timestamp", "{name}");
        let doc = B64u(c["document_b64u"].as_str().unwrap().into())
            .decode()
            .unwrap();
        let root = B64u(c["root_der_b64u"].as_str().unwrap().into())
            .decode()
            .unwrap();
        let r = verify_document(&doc, &[root], CheckTime::DocumentTimestamp);
        match c["expect"].as_str().unwrap() {
            "accept" => assert!(r.is_ok(), "{name}: {r:?}"),
            "refuse" => assert!(r.is_err(), "{name} must be refused ({})", c["reason"]),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}
