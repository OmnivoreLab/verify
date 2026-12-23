//! Box signatures on stored chain objects and record-key pins.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, PqdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING, ML_DSA_65_SIGNING,
};
use caphub_verify::boxfile::{
    box_signing_bytes, pin_from_attestation, pin_from_signer, verify_box_file, BoxFileError,
};
use ciborium::value::Value;
use pb_formats::attestation::AttestationResponse;
use pb_formats::common::{B64u, Hash32};
use pb_formats::record::{BoxFileSignature, PinnedRecordKey};
use pb_formats::releaselog::{Pcrs, SwitchScope};
use pb_formats::rulebook::{RuleBook, RuleBookFile};
use pb_releaselog::{Activation, LogReport};

fn mldsa_sign(k: &PqdsaKeyPair, msg: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 3309];
    let n = k.sign(msg, &mut b).unwrap();
    b.truncate(n);
    b
}

fn rulebook() -> RuleBook {
    let v: serde_json::Value = serde_json::from_str(pb_formats::vectors::RULEBOOK_V1).unwrap();
    serde_json::from_value(v["object"].clone()).unwrap()
}

struct BoxKey {
    kp: PqdsaKeyPair,
}

impl BoxKey {
    fn new() -> Self {
        BoxKey {
            kp: PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap(),
        }
    }
    fn public(&self) -> Vec<u8> {
        self.kp.public_key().as_ref().to_vec()
    }
    fn id(&self) -> Hash32 {
        Hash32::of(&self.public())
    }
    fn pin(&self) -> PinnedRecordKey {
        PinnedRecordKey {
            pcr0: "a1".repeat(48),
            record_key_id: self.id(),
            record_public_key: B64u::encode(&self.public()),
            attestation_sha256: Hash32::of(b"doc"),
            pinned_at: 0,
        }
    }
    fn sign(&self, f: &mut RuleBookFile) {
        f.box_signature = None;
        let sig = mldsa_sign(&self.kp, &box_signing_bytes(f).unwrap());
        f.box_signature = Some(BoxFileSignature {
            record_key_id: self.id(),
            sig: B64u::encode(&sig),
        });
    }
}

fn signed_file(k: &BoxKey) -> RuleBookFile {
    let mut f = RuleBookFile {
        rulebook: rulebook(),
        approvals: vec![],
        box_signature: None,
    };
    k.sign(&mut f);
    f
}

/// The stored bytes of a file: exact canonical JSON, as the box writes it.
fn stored<T: serde::Serialize>(f: &T) -> Vec<u8> {
    pb_formats::canonical::canonical_bytes(f).unwrap()
}

fn check(f: &RuleBookFile, pins: &[PinnedRecordKey]) -> Result<(), BoxFileError> {
    verify_box_file::<RuleBookFile>(&stored(f), pins).map(|_| ())
}

#[test]
fn spec_formats_29_box_signed_rule_book_file_verifies_with_pinned_key() {
    let k = BoxKey::new();
    let f = signed_file(&k);
    let pins = [k.pin()];
    let (got, pin) = verify_box_file::<RuleBookFile>(&stored(&f), &pins).unwrap();
    assert_eq!(got, f);
    assert_eq!(pin.record_key_id, k.id());
}

#[test]
fn spec_formats_29_signing_bytes_are_prefix_and_canonical_file_with_null_signature() {
    let k = BoxKey::new();
    let f = signed_file(&k);
    let b = box_signing_bytes(&f).unwrap();
    assert!(b.starts_with(b"caphub-box-file-v1\n"));
    let body = std::str::from_utf8(&b[19..]).unwrap();
    assert!(body.contains("\"box_signature\":null"), "{body}");
}

#[test]
fn spec_formats_29_tampered_file_is_refused() {
    let k = BoxKey::new();
    let mut f = signed_file(&k);
    f.rulebook.version += 1;
    assert_eq!(check(&f, &[k.pin()]), Err(BoxFileError::BadSignature));
}

#[test]
fn spec_formats_29_unsigned_file_is_refused() {
    let k = BoxKey::new();
    let mut f = signed_file(&k);
    f.box_signature = None;
    assert_eq!(check(&f, &[k.pin()]), Err(BoxFileError::Unsigned));
}

#[test]
fn spec_formats_16_unpinned_record_key_is_refused() {
    let k = BoxKey::new();
    let other = BoxKey::new();
    let f = signed_file(&k);
    assert!(matches!(
        check(&f, &[other.pin()]),
        Err(BoxFileError::NotPinned(_))
    ));
    assert!(matches!(check(&f, &[]), Err(BoxFileError::NotPinned(_))));
}

#[test]
fn spec_formats_29_signature_by_another_key_under_a_pinned_id_is_refused() {
    let k = BoxKey::new();
    let attacker = BoxKey::new();
    let mut f = signed_file(&attacker);
    // Claims the pinned key's id, but was signed by the attacker's key.
    f.box_signature.as_mut().unwrap().record_key_id = k.id();
    assert_eq!(check(&f, &[k.pin()]), Err(BoxFileError::BadSignature));
}

#[test]
fn spec_formats_29_signature_without_domain_prefix_is_refused() {
    // A record-key signature over the bare canonical bytes (e.g. lifted from another format) fails.
    let k = BoxKey::new();
    let mut f = RuleBookFile {
        rulebook: rulebook(),
        approvals: vec![],
        box_signature: None,
    };
    let bare = pb_formats::canonical::canonical_bytes(&f).unwrap();
    f.box_signature = Some(BoxFileSignature {
        record_key_id: k.id(),
        sig: B64u::encode(&mldsa_sign(&k.kp, &bare)),
    });
    assert_eq!(check(&f, &[k.pin()]), Err(BoxFileError::BadSignature));
}

#[test]
fn spec_formats_29_unknown_fields_and_other_kinds_are_refused() {
    let k = BoxKey::new();
    let f = signed_file(&k);
    let mut v = serde_json::to_value(&f).unwrap();
    v["extra"] = serde_json::json!(1);
    let pins = [k.pin()];
    let r = verify_box_file::<RuleBookFile>(&serde_json::to_vec(&v).unwrap(), &pins);
    assert!(matches!(r, Err(BoxFileError::Parse("rule-book", _))));
    let r = verify_box_file::<pb_formats::keys::KeyRecordFile>(&stored(&f), &pins);
    assert!(matches!(r, Err(BoxFileError::Parse("key", _))));
}

// ---------- pins: only from a verified attestation ----------

const PCR: [u8; 48] = [0x5a; 48];

fn cbor(v: &Value) -> Vec<u8> {
    let mut o = Vec::new();
    ciborium::ser::into_writer(v, &mut o).unwrap();
    o
}

fn attested(record_key: &[u8]) -> (Vec<u8>, AttestationResponse) {
    attested_at(record_key, 1_796_600_000_000)
}

/// Ephemeral attestation root + a stored response binding `record_key`, signed timestamp `ts`.
fn attested_at(record_key: &[u8], ts: u64) -> (Vec<u8>, AttestationResponse) {
    let rk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut rp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    rp.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    rp.not_before = rcgen::date_time_ymd(2026, 1, 1);
    rp.not_after = rcgen::date_time_ymd(2028, 1, 1);
    let root = rp.self_signed(&rk).unwrap();
    let issuer = rcgen::Issuer::new(rp, rk);
    let leaf = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let lrc = rcgen::KeyPair::try_from(leaf.to_pkcs8v1().unwrap().as_ref()).unwrap();
    let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    lp.is_ca = rcgen::IsCa::ExplicitNoCa;
    lp.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    // Valid only for a day in Dec 2026: a stored document is judged at its own timestamp.
    lp.not_before = rcgen::date_time_ymd(2026, 12, 6);
    lp.not_after = rcgen::date_time_ymd(2026, 12, 7);
    let ld = lp.signed_by(&lrc, &issuer).unwrap();
    let mut ud = Hash32::of(b"tls").0;
    ud.push_str(&Hash32::of(record_key).0);
    let payload = cbor(&Value::Map(vec![
        (Value::Text("module_id".into()), Value::Text("i-enc".into())),
        (Value::Text("digest".into()), Value::Text("SHA384".into())),
        (Value::Text("timestamp".into()), Value::Integer(ts.into())),
        (
            Value::Text("pcrs".into()),
            Value::Map(
                (0..3)
                    .map(|i| (Value::Integer(i.into()), Value::Bytes(PCR.to_vec())))
                    .collect(),
            ),
        ),
        (
            Value::Text("certificate".into()),
            Value::Bytes(ld.der().to_vec()),
        ),
        (
            Value::Text("cabundle".into()),
            Value::Array(vec![Value::Bytes(root.der().to_vec())]),
        ),
        (Value::Text("public_key".into()), Value::Null),
        (
            Value::Text("user_data".into()),
            Value::Bytes(hex::decode(ud).unwrap()),
        ),
        (Value::Text("nonce".into()), Value::Bytes(vec![1; 32])),
    ]));
    let prot = cbor(&Value::Map(vec![(
        Value::Integer(1.into()),
        Value::Integer((-35).into()),
    )]));
    let tbs = cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(prot.clone()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.clone()),
    ]));
    let sig = leaf.sign(&SystemRandom::new(), &tbs).unwrap();
    let doc = cbor(&Value::Array(vec![
        Value::Bytes(prot),
        Value::Map(vec![]),
        Value::Bytes(payload),
        Value::Bytes(sig.as_ref().to_vec()),
    ]));
    let resp = AttestationResponse {
        v: 1,
        nonce: B64u::encode(&[1; 32]),
        document: B64u::encode(&doc),
        tls_spki_sha256: Hash32::of(b"tls"),
        record_key_id: Hash32::of(record_key),
        record_public_key: B64u::encode(record_key),
        attestation_root_sha256: Hash32::of(root.der()),
    };
    (root.der().to_vec(), resp)
}

fn log(pcr0: &str, off: bool) -> LogReport {
    let p = Pcrs {
        pcr0: pcr0.into(),
        pcr1: pcr0.into(),
        pcr2: pcr0.into(),
    };
    LogReport {
        log_id: Hash32::of(b"log"),
        head_seq: 4,
        head_hash: Hash32::of(b"h"),
        keys_read: 4,
        key_set_version: 1,
        activations: vec![Activation {
            seq: 4,
            release_seq: 2,
            pcr0: pcr0.into(),
            pcrs: p,
            fast_lane: false,
            stored_at: 0,
        }],
        switched_off: if off {
            vec![SwitchScope::BoxVersion { pcr0: pcr0.into() }]
        } else {
            vec![]
        },
        alarms: vec![],
        alarms_total: 0,
        equivocations_total: 0,
        first_equivocation: None,
        single_signer_forks: Default::default(),
        signed_refused_first: 0,
        enrolled_servers: Default::default(),
        break_glass: vec![],
        break_glass_total: 0,
        integrations: Default::default(),
        stray_keys: vec![],
        beyond_end: vec![],
        fresh: true,
        releases: Default::default(),
        dev_passed: vec![],
        dev_runner_since: None,
        last_off_all: None,
        last_off_box_version: Default::default(),
        box_versions_off: if off {
            [(pcr0.to_string(), OFF_AT)].into_iter().collect()
        } else {
            Default::default()
        },
        // Activated at 0: one period, closed by the off switch when there is one.
        box_version_periods: [(pcr0.to_string(), vec![(0, off.then_some(OFF_AT))])]
            .into_iter()
            .collect(),
    }
}

#[test]
fn spec_formats_16_pin_from_stored_attestation_then_file_verifies() {
    let k = BoxKey::new();
    let (root, resp) = attested(&k.public());
    let pin = pin_from_attestation(&resp, &[root], &log(&hex::encode(PCR), false)).unwrap();
    assert_eq!(pin.record_key_id, k.id());
    assert_eq!(pin.pcr0, hex::encode(PCR));
    assert_eq!(pin.pinned_at, 1_796_600_000_000);
    assert!(check(&signed_file(&k), &[pin]).is_ok());
}

#[test]
fn spec_formats_16_no_pin_for_unactivated_box_version() {
    let k = BoxKey::new();
    let (root, resp) = attested(&k.public());
    let r = pin_from_attestation(
        &resp,
        std::slice::from_ref(&root),
        &log(&"7b".repeat(48), false),
    );
    assert!(matches!(r, Err(BoxFileError::Pin(_))));
}

/// S3 stored time of the effective BoxVersion off_switch in `log(_, true)`.
const OFF_AT: i64 = 1_796_700_000_000;

#[test]
fn spec_formats_34_3_switched_off_version_still_pins_and_its_earlier_files_count() {
    use caphub_verify::boxfile::verify_stored_box_file;
    let k = BoxKey::new();
    let (root, resp) = attested(&k.public());
    let rep = log(&hex::encode(PCR), true);
    let pin = pin_from_attestation(&resp, &[root], &rep).unwrap();
    let pins = [pin];
    let bytes = stored(&signed_file(&k));
    assert!(verify_stored_box_file::<RuleBookFile>(&bytes, &pins, &rep, OFF_AT - 1).is_ok());
    let r = verify_stored_box_file::<RuleBookFile>(&bytes, &pins, &rep, OFF_AT);
    assert!(matches!(r, Err(BoxFileError::NotActiveWhenStored(_))));
    // Not switched off: any time counts.
    let on = log(&hex::encode(PCR), false);
    assert!(verify_stored_box_file::<RuleBookFile>(&bytes, &pins, &on, OFF_AT + 1).is_ok());
}

#[test]
fn spec_formats_16_no_pin_when_record_key_does_not_match_the_document() {
    let k = BoxKey::new();
    let other = BoxKey::new();
    let (root, mut resp) = attested(&k.public());
    resp.record_public_key = B64u::encode(&other.public());
    resp.record_key_id = other.id();
    let r = pin_from_attestation(&resp, &[root], &log(&hex::encode(PCR), false));
    assert!(matches!(r, Err(BoxFileError::Attestation(_))));
}

/// a pin comes only from the caller's root (the signed box config's); the
/// response's claimed root grants nothing and must match ours; another root or the Nitro root
/// never pins.
#[test]
fn spec_formats_71_193_pin_only_against_the_pinned_root_claim_must_match() {
    let k = BoxKey::new();
    let rep = log(&hex::encode(PCR), false);
    {
        let (root, resp) = attested(&k.public());
        let pin = pin_from_attestation(&resp, std::slice::from_ref(&root), &rep).unwrap();
        assert_eq!(pin.pcr0, hex::encode(PCR));
        assert_eq!(pin.record_key_id, k.id());
        let mut claims_other = resp.clone();
        claims_other.attestation_root_sha256 = Hash32::of(b"another root");
        assert!(matches!(
            pin_from_attestation(&claims_other, std::slice::from_ref(&root), &rep),
            Err(BoxFileError::Attestation(
                caphub_verify::attestation::AttestRefusal::RootClaim(_)
            ))
        ));
        let (other_root, _) = attested(&k.public());
        assert!(matches!(
            pin_from_attestation(&resp, &[other_root], &rep),
            Err(BoxFileError::Attestation(_))
        ));
        let aws = caphub_verify::attestation::aws_nitro_root_der().unwrap();
        assert!(matches!(
            pin_from_attestation(&resp, &[aws], &rep),
            Err(BoxFileError::Attestation(_))
        ));
        assert!(pin_from_attestation(&resp, &[root], &log(&"00".repeat(48), false)).is_err());
    }
}

// ---------- identity and key files (all three kinds), the off-switch boundary ----------

use caphub_verify::boxfile::{verify_stored_box_file, BoxSigned};
use pb_formats::identity::IdentityRecordFile;
use pb_formats::keys::KeyRecordFile;

const IDENTITY: &str = include_str!("vectors/boxfile/identity.unsigned.json");
const KEY: &str = include_str!("vectors/boxfile/key.unsigned.json");

/// Parses an unsigned fixture as `T` and box-signs it with `k`; returns the stored JSON bytes.
fn signed_json<T: BoxSigned + Clone>(k: &BoxKey, unsigned: &str) -> Vec<u8> {
    let f: T = serde_json::from_str(unsigned).unwrap();
    let sig = mldsa_sign(&k.kp, &box_signing_bytes(&f).unwrap());
    let mut v = serde_json::to_value(&f).unwrap();
    v["box_signature"] = serde_json::json!({"record_key_id": k.id(), "sig": B64u::encode(&sig)});
    serde_json::to_vec(&v).unwrap()
}

/// Changes one leaf value inside the stored JSON (keeps it well-formed).
fn tamper(bytes: &[u8], ptr: &str, to: serde_json::Value) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    *v.pointer_mut(ptr).unwrap() = to;
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn spec_formats_29_identity_and_key_files_verify_and_refuse_tampering() {
    let k = BoxKey::new();
    let pins = [k.pin()];
    let id = signed_json::<IdentityRecordFile>(&k, IDENTITY);
    let key = signed_json::<KeyRecordFile>(&k, KEY);
    let (got, pin) = verify_box_file::<IdentityRecordFile>(&id, &pins).unwrap();
    assert_eq!(got.record.seq, 1);
    assert_eq!(pin.record_key_id, k.id());
    let (got, _) = verify_box_file::<KeyRecordFile>(&key, &pins).unwrap();
    assert_eq!(
        got.record.exchange_key_id.as_deref(),
        Some("XBAPIKEY-EXAMPLE")
    );
    // Any change to a signed field breaks the signature.
    assert_eq!(
        verify_box_file::<IdentityRecordFile>(
            &tamper(&id, "/record/keys_host", "evil.example".into()),
            &pins
        )
        .map(|_| ()),
        Err(BoxFileError::BadSignature)
    );
    assert_eq!(
        verify_box_file::<KeyRecordFile>(
            &tamper(
                &key,
                "/record/status",
                serde_json::json!({"state": "active"})
            ),
            &pins
        )
        .map(|_| ()),
        Err(BoxFileError::BadSignature)
    );
    // Unsigned and unpinned are refused for these kinds too.
    let unsigned = tamper(&id, "/box_signature", serde_json::Value::Null);
    assert_eq!(
        verify_box_file::<IdentityRecordFile>(&unsigned, &pins).map(|_| ()),
        Err(BoxFileError::Unsigned)
    );
    assert!(matches!(
        verify_box_file::<KeyRecordFile>(&key, &[BoxKey::new().pin()]),
        Err(BoxFileError::NotPinned(_))
    ));
}

#[test]
fn spec_formats_29_a_file_is_only_valid_as_its_own_kind() {
    let k = BoxKey::new();
    let pins = [k.pin()];
    let id = signed_json::<IdentityRecordFile>(&k, IDENTITY);
    let key = signed_json::<KeyRecordFile>(&k, KEY);
    let rb = stored(&signed_file(&k));
    assert!(matches!(
        verify_box_file::<KeyRecordFile>(&id, &pins),
        Err(BoxFileError::Parse("key", _))
    ));
    assert!(matches!(
        verify_box_file::<RuleBookFile>(&id, &pins),
        Err(BoxFileError::Parse("rule-book", _))
    ));
    assert!(matches!(
        verify_box_file::<IdentityRecordFile>(&key, &pins),
        Err(BoxFileError::Parse("identity", _))
    ));
    assert!(matches!(
        verify_box_file::<IdentityRecordFile>(&rb, &pins),
        Err(BoxFileError::Parse("identity", _))
    ));
    // Unknown fields deep inside a record are refused as well.
    let extra = tamper(&id, "/record/credentials/0", {
        let mut c = serde_json::from_slice::<serde_json::Value>(&id).unwrap()["record"]
            ["credentials"][0]
            .clone();
        c["extra"] = 1.into();
        c
    });
    assert!(matches!(
        verify_box_file::<IdentityRecordFile>(&extra, &pins),
        Err(BoxFileError::Parse("identity", _))
    ));
}

#[test]
fn spec_formats_34_3_off_time_boundary_for_every_file_kind() {
    let k = BoxKey::new();
    let (root, resp) = attested(&k.public());
    let off = log(&hex::encode(PCR), true);
    let pins = [pin_from_attestation(&resp, &[root], &off).unwrap()];
    let files = [
        ("identity", signed_json::<IdentityRecordFile>(&k, IDENTITY)),
        ("key", signed_json::<KeyRecordFile>(&k, KEY)),
        ("rule-book", stored(&signed_file(&k))),
    ];
    for (kind, bytes) in &files {
        let at = |t: i64| match *kind {
            "identity" => {
                verify_stored_box_file::<IdentityRecordFile>(bytes, &pins, &off, t).map(|_| ())
            }
            "key" => verify_stored_box_file::<KeyRecordFile>(bytes, &pins, &off, t).map(|_| ()),
            _ => verify_stored_box_file::<RuleBookFile>(bytes, &pins, &off, t).map(|_| ()),
        };
        // Inside the activated period [0, OFF_AT) counts; at or after the off switch's
        // S3 time does not, and neither does anything before the activation.
        assert_eq!(at(OFF_AT - 1), Ok(()), "{kind}");
        assert_eq!(at(0), Ok(()), "{kind}");
        for t in [OFF_AT, OFF_AT + 1, i64::MAX, -1, i64::MIN] {
            assert_eq!(
                at(t),
                Err(BoxFileError::NotActiveWhenStored(hex::encode(PCR))),
                "{kind} at {t}"
            );
        }
    }
}

#[test]
fn spec_formats_34_3_another_versions_off_switch_does_not_affect_this_one() {
    let k = BoxKey::new();
    let (root, resp) = attested(&k.public());
    let mut rep = log(&hex::encode(PCR), false);
    rep.box_versions_off = [("7b".repeat(48), OFF_AT)].into_iter().collect();
    let pins = [pin_from_attestation(&resp, &[root], &rep).unwrap()];
    let bytes = stored(&signed_file(&k));
    assert!(verify_stored_box_file::<RuleBookFile>(&bytes, &pins, &rep, OFF_AT + 1).is_ok());
}

#[test]
fn spec_formats_25_2_pin_judges_the_document_at_its_own_timestamp() {
    // The leaf is valid 2026-12-06..07. A document timestamped outside that window is refused,
    // whatever the time is now; inside it, the (long expired by now) leaf still pins.
    let k = BoxKey::new();
    let rep = log(&hex::encode(PCR), false);
    for ts in [
        1_796_600_000_000u64 + 2 * 24 * 3600 * 1000,
        1_796_400_000_000,
    ] {
        let (root, resp) = attested_at(&k.public(), ts);
        assert!(
            matches!(
                pin_from_attestation(&resp, &[root], &rep),
                Err(BoxFileError::Attestation(
                    caphub_verify::attestation::AttestRefusal::Chain(_)
                ))
            ),
            "ts {ts}"
        );
    }
}

#[test]
fn spec_formats_16_pin_from_an_earlier_activation_and_unknown_version_refused() {
    let k = BoxKey::new();
    let (root, resp) = attested(&k.public());
    // The attested PCR0 was activated first; another version was activated later.
    let mut rep = log(&hex::encode(PCR), false);
    let mut later = rep.activations[0].clone();
    later.pcr0 = "7b".repeat(48);
    later.seq = 9;
    rep.activations.push(later);
    let pin = pin_from_attestation(&resp, std::slice::from_ref(&root), &rep).unwrap();
    assert_eq!(pin.pcr0, hex::encode(PCR));
    let mut v2 = resp.clone();
    v2.v = 2;
    assert_eq!(
        pin_from_attestation(&v2, &[root], &rep),
        Err(BoxFileError::Attestation(
            caphub_verify::attestation::AttestRefusal::Version(2)
        ))
    );
}

#[test]
fn spec_formats_29_non_canonical_stored_bytes_are_refused_even_with_a_valid_signature() {
    let k = BoxKey::new();
    let f = signed_file(&k);
    let pins = [k.pin()];
    let canonical = stored(&f);
    assert!(verify_box_file::<RuleBookFile>(&canonical, &pins).is_ok());
    // The same content in struct field order, pretty-printed, or with trailing whitespace.
    for bytes in [
        serde_json::to_vec(&f).unwrap(),
        serde_json::to_vec_pretty(&f).unwrap(),
        [canonical.as_slice(), b"\n"].concat(),
    ] {
        assert_ne!(bytes, canonical);
        assert_eq!(
            verify_box_file::<RuleBookFile>(&bytes, &pins).map(|_| ()),
            Err(BoxFileError::Parse(
                "rule-book",
                "not in canonical form".into()
            ))
        );
    }
}

/// (contracts-v0.55): a G canary's KeyRecord carries `canary_role` and verifies
/// (strict decode); without it the record keeps its old bytes; a lowercase role is refused.
#[test]
fn spec_formats_71_140_a_key_record_with_a_canary_role_verifies() {
    let k = BoxKey::new();
    let pins = [k.pin()];
    let mut v: serde_json::Value = serde_json::from_str(KEY).unwrap();
    v["record"]["canary_role"] = serde_json::json!("G");
    let key = signed_json::<KeyRecordFile>(&k, &v.to_string());
    let (got, _) = verify_box_file::<KeyRecordFile>(&key, &pins).unwrap();
    assert_eq!(
        got.record.canary_role,
        Some(pb_formats::keys::CanaryRole::G)
    );
    let plain = signed_json::<KeyRecordFile>(&k, KEY);
    assert!(!String::from_utf8_lossy(&plain).contains("canary_role"));
    v["record"]["canary_role"] = serde_json::json!("g");
    assert!(serde_json::from_value::<KeyRecordFile>(v).is_err());
}

/// A ledger-kept signer from a stored attestation response.
fn signer_of(resp: &AttestationResponse, pcr0: &str) -> pb_formats::api::RecordSigner {
    let doc = resp.document.decode().unwrap();
    pb_formats::api::RecordSigner {
        pinned: PinnedRecordKey {
            pcr0: pcr0.into(),
            record_key_id: resp.record_key_id.clone(),
            record_public_key: resp.record_public_key.clone(),
            attestation_sha256: Hash32::of(&doc),
            pinned_at: 1,
        },
        attestation_document: resp.document.clone(),
    }
}

/// Watcher historic pins: a ledger-kept RecordSigner pins exactly like a stored attestation,
/// every field re-derived from the verified document. A switched-off version, or a document from
/// before its activation, pins as the live path does (activated at any time). Tampered parts,
/// another root or an unactivated PCR0 are refused.
#[test]
fn spec_formats_71_36_pin_from_ledger_signer() {
    let k = BoxKey::new();
    let (root, resp) = attested(&k.public());
    let p = hex::encode(PCR);
    let s = signer_of(&resp, &p);
    let live = pin_from_attestation(&resp, std::slice::from_ref(&root), &log(&p, false)).unwrap();
    for rep in [log(&p, false), log(&p, true)] {
        let pin = pin_from_signer(&s, std::slice::from_ref(&root), &rep).unwrap();
        assert_eq!(pin, live);
        assert!(check(&signed_file(&k), &[pin]).is_ok());
    }
    // Activated after the document's timestamp: same as the live path (PCR0 activated at all).
    let mut later = log(&p, true);
    later.activations[0].stored_at = 1_796_700_000_000;
    assert!(pin_from_signer(&s, std::slice::from_ref(&root), &later).is_ok());
    // Not activated / another root.
    assert!(pin_from_signer(
        &s,
        std::slice::from_ref(&root),
        &log(&"ab".repeat(48), false)
    )
    .is_err());
    let (other_root, _) = attested(&k.public());
    assert!(pin_from_signer(&s, &[other_root], &log(&p, false)).is_err());
    // Relayed fields that disagree with the document or the key.
    let other = BoxKey::new();
    let mut bad = Vec::new();
    let mut x = s.clone();
    x.pinned.record_public_key = B64u::encode(&other.public());
    bad.push(x);
    let mut x = s.clone();
    x.pinned.record_key_id = other.id();
    bad.push(x);
    let mut x = s.clone();
    x.pinned.attestation_sha256 = Hash32::of(b"x");
    bad.push(x);
    let mut x = s.clone();
    x.pinned.pcr0 = "ab".repeat(48);
    bad.push(x);
    let mut x = s.clone();
    let mut d = x.attestation_document.decode().unwrap();
    let n = d.len() / 2;
    d[n] ^= 1;
    x.attestation_document = B64u::encode(&d);
    bad.push(x);
    for b in bad {
        assert!(
            pin_from_signer(&b, std::slice::from_ref(&root), &log(&p, false)).is_err(),
            "{b:?}"
        );
    }
}
