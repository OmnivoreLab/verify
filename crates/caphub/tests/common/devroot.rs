//! Shared dev-root fixtures for the CLI tests: a signed release-log
//! mirror that activates a box version (optionally a release naming its box config), and an
//! NSM double under a THROWAWAY non-AWS root that issues attestation documents binding a record
//! key. A test log's trust root is never the dev-only one, so the root rule refuses that root through the
//! CLI; the CLI tests use it only for refusals. Used by `cli_verify_box`, `cli_verify_stream`,
//! and (cfg(test), by path) caphub-verify's `cli::cli_judging_tests`.
#![allow(dead_code)]

use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, PqdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING, ML_DSA_65_SIGNING,
};
use ciborium::value::Value;
use pb_formats::attestation::AttestationResponse;
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32};
use pb_formats::releaselog::*;

pub const DAY: i64 = 24 * 3600 * 1000;
pub const PCR: [u8; 48] = [0x5a; 48];

pub fn cbor(v: &Value) -> Vec<u8> {
    let mut o = Vec::new();
    ciborium::ser::into_writer(v, &mut o).unwrap();
    o
}

pub fn sign(k: &PqdsaKeyPair, id: &str, msg: &[u8]) -> EntrySignature {
    let mut b = vec![0u8; 3309];
    let n = k.sign(msg, &mut b).unwrap();
    b.truncate(n);
    EntrySignature {
        signer: id.into(),
        alg: SigAlg::MlDsa65,
        sig: B64u::encode(&b),
    }
}

/// Signed log: key set, release (PCR), staging_passed, activation 14 days after the release.
pub fn mirror(dir: &Path, pcr_hex: &str) -> String {
    mirror_with(dir, pcr_hex, true, None)
}

/// S3 stored time of the activation in `mirror_with`.
pub const T_ACTIVATED: i64 = T0 + 15 * DAY;
pub const T0: i64 = 1_796_000_000_000;

/// As `mirror`; without the activation if `!activate`; plus a BoxVersion off_switch for the PCR0
/// (one manager) stored at `off_at`.
pub fn mirror_with(dir: &Path, pcr_hex: &str, activate: bool, off_at: Option<i64>) -> String {
    mirror_full(dir, pcr_hex, activate, off_at, None)
}

/// As `mirror_with`; with `newer`, a second release of PCR `newer` is activated after the first
/// (and after any off switch).
pub fn mirror_full(
    dir: &Path,
    pcr_hex: &str,
    activate: bool,
    off_at: Option<i64>,
    newer: Option<&str>,
) -> String {
    mirror_fork(dir, pcr_hex, activate, off_at, newer, false, 0)
}

/// As `mirror_full`; with `fork`, a validly 2-key-signed conflicting copy of the release (seq 2,
/// another version) is stored at the key just before the off switch: a high-severity
/// equivocation that takes no seq, so the off switch after it still applies.
pub fn mirror_fork(
    dir: &Path,
    pcr_hex: &str,
    activate: bool,
    off_at: Option<i64>,
    newer: Option<&str>,
    fork: bool,
    refused: usize,
) -> String {
    mirror_bc(
        dir, pcr_hex, activate, off_at, newer, fork, refused, None, true,
    )
}

/// PERMANENT NEGATIVE (signing-box #4): `mirror_full`'s log with the pre-#4 box release
/// (no box_config_sha256 / box_main). Past ceiling 0 every reader refuses that release.
#[allow(dead_code)]
pub fn mirror_bare(dir: &Path, pcr_hex: &str) -> String {
    mirror_bc(dir, pcr_hex, true, None, None, false, 0, None, false)
}

/// As `mirror_full`, every box release naming its box config:
/// `box_config_sha256` = sha256(config), a `box_main`, and the image named "box". The config names
/// the log's trust root (the final box-config rule), which exists only once entry 1 is signed, so
/// `box_config` gets that root; returns (trust root, config bytes).
pub fn mirror_cfg(
    dir: &Path,
    pcr_hex: &str,
    activate: bool,
    off_at: Option<i64>,
    newer: Option<&str>,
    box_config: impl FnOnce(&str) -> Vec<u8>,
) -> (String, Vec<u8>) {
    let mut f = Some(box_config);
    let mut made: Option<Vec<u8>> = None;
    let mut make = |root: &str| -> Hash32 {
        let b = made.get_or_insert_with(|| (f.take().unwrap())(root));
        Hash32::of(b.as_slice())
    };
    let root = mirror_bc(
        dir,
        pcr_hex,
        activate,
        off_at,
        newer,
        false,
        0,
        Some(&mut make),
        true,
    );
    (root, made.expect("the release names its config"))
}

/// Amazon Root CA 1-4 as ONE PEM string (aws.roots_pem).
pub fn amazon_roots_pem() -> String {
    (1..=4)
        .map(|n| {
            std::fs::read_to_string(format!(
                "{}/../caphub-verify/tests/vectors/amazon-roots/AmazonRootCA{n}.pem",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        })
        .collect()
}

/// A box config the final shared rule passes under log root `root` except for its attestation
/// root, which is `root_pem`.
pub fn box_config_with(root: &str, root_pem: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "release_log_trust_root_sha256": root,
        "attestation": {"root_pem": root_pem},
        "aws": {
            "region": "eu-central-1",
            "kms_host": "kms.eu-central-1.amazonaws.com",
            "roots_pem": amazon_roots_pem(),
        },
        "listeners": {"keys": {"kind": "vsock", "port": 5000}},
    }))
    .unwrap()
}

/// A box config for log root `root` whose attestation root is the dev root at `dir/root.pem`
/// (written by `nsm`): refused off the dev-only root (every test log), a permanent negative.
pub fn dev_box_config(dir: &Path, root: &str) -> Vec<u8> {
    let pem = std::fs::read_to_string(dir.join("root.pem")).unwrap();
    box_config_with(root, &pem)
}

/// The AWS-shaped box config for log root `root`: the AWS Nitro root and Amazon Root CA 1-4.
pub fn aws_box_config(root: &str) -> Vec<u8> {
    let der = caphub_verify::attestation::aws_nitro_root_der().unwrap();
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der);
    let body: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        body.join("\n")
    );
    box_config_with(root, &pem)
}

/// As `mirror_fork`, a log (every box release names its box config) whose
/// config is the AWS-shaped one (`aws_box_config`): the config `verify release --pcr0-allow-out`
/// binds. The config bytes are written to `dir/../box-config.json`.
pub fn mirror13_aws(
    dir: &Path,
    pcr_hex: &str,
    activate: bool,
    off_at: Option<i64>,
    newer: Option<&str>,
    fork: bool,
    refused: usize,
) -> String {
    let mut made: Option<Vec<u8>> = None;
    let mut make = |root: &str| -> Hash32 {
        Hash32::of(made.get_or_insert_with(|| aws_box_config(root)).as_slice())
    };
    let root = mirror_bc(
        dir,
        pcr_hex,
        activate,
        off_at,
        newer,
        fork,
        refused,
        Some(&mut make),
        true,
    );
    let cfg = made.expect("the release names its config");
    std::fs::write(dir.parent().unwrap().join("box-config.json"), cfg).unwrap();
    root
}

#[allow(clippy::too_many_arguments)]
fn mirror_bc(
    dir: &Path,
    pcr_hex: &str,
    activate: bool,
    off_at: Option<i64>,
    newer: Option<&str>,
    fork: bool,
    refused: usize,
    mut bc: Option<&mut dyn FnMut(&str) -> Hash32>,
    // (signing-box #4): every box release past ceiling 0 names box_config_sha256 and
    // box_main. Without `bc` they name a config the test does not hold; `false` = the pre-#4
    // shape, kept only for the permanent negative (`mirror_bare`).
    fields: bool,
) -> String {
    let image = "box";
    let box_main = fields.then(|| BoxMain {
        sha256: Hash32::of(b"box-main"),
        arch: "aarch64-unknown-linux-gnu".into(),
        inputs_sha256: Hash32::of(b"box-main inputs"),
        features: vec!["nitro".into()],
    });
    std::fs::create_dir_all(dir.join("entries")).unwrap();
    let roles = [
        ("engineer-1", Role::Engineer),
        ("engineer-2", Role::Engineer),
        ("manager-1", Role::Manager),
        ("manager-2", Role::Manager),
        ("staging-runner", Role::StagingRunner),
    ];
    let keys: Vec<(&str, Role, PqdsaKeyPair)> = roles
        .iter()
        .map(|(id, r)| (*id, *r, PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap()))
        .collect();
    let k = |id: &str| &keys.iter().find(|x| x.0 == id).unwrap().2;
    let members = keys
        .iter()
        .map(|(id, r, kp)| KeySetMember {
            id: (*id).into(),
            role: *r,
            alg: SigAlg::MlDsa65,
            public_key: B64u::encode(kp.public_key().as_ref()),
        })
        .collect();
    let t0 = T0;
    let mut bodies: Vec<(EntryBody, Vec<&str>, i64)> = vec![
        (
            EntryBody::KeySet {
                set_version: 1,
                members,
            },
            vec!["manager-1", "manager-2"],
            t0,
        ),
        (
            EntryBody::Release {
                component: "box".into(),
                version: "1".into(),
                commit: REL_COMMIT.into(),
                source_sha256: Hash32::of(b"s"),
                images: vec![pb_formats::releaselog::ImageRef {
                    name: image.into(),
                    digest: rel_digest(),
                    inputs_sha256: Hash32::of(b"inputs"),
                }],
                pcrs: Some(Pcrs {
                    pcr0: pcr_hex.into(),
                    pcr1: pcr_hex.into(),
                    pcr2: pcr_hex.into(),
                }),
                build_record: None,
                box_config_sha256: None, // set once entry 1 gives the trust root
                box_main: box_main.clone(),
            },
            vec!["engineer-1", "engineer-2"],
            t0,
        ),
        (
            EntryBody::StagingPassed {
                release_seq: 2,
                report_sha256: Hash32::of(b"r"),
            },
            vec!["staging-runner"],
            t0 + DAY,
        ),
        (
            EntryBody::Activation {
                release_seq: 2,
                pcr0: pcr_hex.into(),
                fast_lane: false,
                reason: None,
            },
            vec!["manager-1", "manager-2"],
            T_ACTIVATED,
        ),
    ];
    if !activate {
        bodies.pop();
    }
    if let Some(at) = off_at {
        bodies.push((
            EntryBody::OffSwitch {
                scope: SwitchScope::BoxVersion {
                    pcr0: pcr_hex.into(),
                },
                reason_code: "test".into(),
            },
            vec!["manager-1"],
            at,
        ));
    }
    if let Some(p) = newer {
        let tn = T_ACTIVATED + 10 * DAY;
        let rel = bodies.len() as u64 + 1;
        bodies.push((
            EntryBody::Release {
                component: "box".into(),
                version: "2".into(),
                commit: "def".into(),
                source_sha256: Hash32::of(b"s2"),
                images: vec![pb_formats::releaselog::ImageRef {
                    name: image.into(),
                    digest: rel_digest(),
                    inputs_sha256: Hash32::of(b"inputs"),
                }],
                pcrs: Some(Pcrs {
                    pcr0: p.into(),
                    pcr1: p.into(),
                    pcr2: p.into(),
                }),
                build_record: None,
                box_config_sha256: None, // set once entry 1 gives the trust root
                box_main: box_main.clone(),
            },
            vec!["engineer-1", "engineer-2"],
            tn,
        ));
        bodies.push((
            EntryBody::StagingPassed {
                release_seq: rel,
                report_sha256: Hash32::of(b"r2"),
            },
            vec!["staging-runner"],
            tn + DAY,
        ));
        bodies.push((
            EntryBody::Activation {
                release_seq: rel,
                pcr0: p.into(),
                fast_lane: false,
                reason: None,
            },
            vec!["manager-1", "manager-2"],
            tn + 15 * DAY,
        ));
    }
    let mut prev: Option<Hash32> = None;
    let mut index = Vec::new();
    let mut root = String::new();
    let mut keyno = 0u64;
    let (mut last_seq, mut last_at) = (0u64, 0i64);
    let mut release: Option<LogEntry> = None;
    for (i, (body, signers, at)) in bodies.into_iter().enumerate() {
        let seq = i as u64 + 1;
        if fork && matches!(body, EntryBody::OffSwitch { .. }) {
            let mut f = release.clone().expect("the release comes first");
            if let EntryBody::Release { version, .. } = &mut f.body {
                *version = "9.9.9".into();
            }
            let m = f.signing_bytes().unwrap();
            f.signatures = ["engineer-1", "engineer-2"]
                .iter()
                .map(|id| sign(k(id), id, &m))
                .collect();
            let bytes = canonical_bytes(&f).unwrap();
            keyno += 1;
            let key = format!("entries/{keyno:012}.json");
            std::fs::write(dir.join(&key), &bytes).unwrap();
            index.push(serde_json::json!({"key": key, "stored_at": at, "checksum_sha256": caphub_verify::source::s3_checksum_sha256(&bytes), "checksum_type": "FULL_OBJECT"}));
        }
        let mut e = LogEntry {
            v: 1,
            log_id: Hash32::of(b"box test log"),
            seq,
            prev_hash: prev.clone(),
            created_at: at,
            body,
            signatures: vec![],
        };
        if let (
            true,
            EntryBody::Release {
                box_config_sha256, ..
            },
        ) = (fields, &mut e.body)
        {
            *box_config_sha256 = Some(match bc.as_mut() {
                Some(f) => f(root.as_str()),
                None => Hash32::of(b"a box config this test does not hold"),
            });
        }
        let m = e.signing_bytes().unwrap();
        e.signatures = signers.iter().map(|id| sign(k(id), id, &m)).collect();
        if matches!(e.body, EntryBody::Release { .. }) && release.is_none() {
            release = Some(e.clone());
        }
        let bytes = canonical_bytes(&e).unwrap();
        keyno += 1;
        let key = format!("entries/{keyno:012}.json");
        std::fs::write(dir.join(&key), &bytes).unwrap();
        index.push(serde_json::json!({"key": key, "stored_at": at, "checksum_sha256": caphub_verify::source::s3_checksum_sha256(&bytes), "checksum_type": "FULL_OBJECT"}));
        prev = Some(Hash32::of(&bytes));
        if seq == 1 {
            root = Hash32::of(&bytes).0;
        }
        last_seq = seq;
        last_at = at;
    }
    // `refused` copies of one activation of release 2 that two managers signed but that names
    // another PCR0: refused on content, the first a signers' act, the rest replays.
    if refused > 0 {
        let mut e = LogEntry {
            v: 1,
            log_id: Hash32::of(b"box test log"),
            seq: last_seq + 1,
            prev_hash: prev.clone(),
            created_at: last_at,
            body: EntryBody::Activation {
                release_seq: 2,
                pcr0: "ff".repeat(48),
                fast_lane: false,
                reason: None,
            },
            signatures: vec![],
        };
        let m = e.signing_bytes().unwrap();
        e.signatures = ["manager-1", "manager-2"]
            .iter()
            .map(|id| sign(k(id), id, &m))
            .collect();
        let bytes = canonical_bytes(&e).unwrap();
        for _ in 0..refused {
            keyno += 1;
            let key = format!("entries/{keyno:012}.json");
            std::fs::write(dir.join(&key), &bytes).unwrap();
            index.push(serde_json::json!({"key": key, "stored_at": last_at, "checksum_sha256": caphub_verify::source::s3_checksum_sha256(&bytes), "checksum_type": "FULL_OBJECT"}));
        }
    }
    std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    root
}

/// NSM double: THROWAWAY ephemeral non-AWS root (written to `dir/root.pem`) + leaf valid around now.
pub struct Nsm {
    pub root_der: Vec<u8>,
    pub leaf_der: Vec<u8>,
    pub leaf: EcdsaKeyPair,
}

pub fn nsm(dir: &Path) -> Nsm {
    let rk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut rp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    rp.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let root = rp.self_signed(&rk).unwrap();
    std::fs::write(dir.join("root.pem"), root.pem()).unwrap();
    let issuer = rcgen::Issuer::new(rp, rk);
    let leaf = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let lrc = rcgen::KeyPair::try_from(leaf.to_pkcs8v1().unwrap().as_ref()).unwrap();
    let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    lp.is_ca = rcgen::IsCa::ExplicitNoCa;
    lp.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let ld = lp.signed_by(&lrc, &issuer).unwrap();
    Nsm {
        root_der: root.der().to_vec(),
        leaf_der: ld.der().to_vec(),
        leaf,
    }
}

impl Nsm {
    pub fn response(&self, nonce: &[u8], spki: &Hash32) -> AttestationResponse {
        self.response_with(nonce, spki, now_ms(), &[9u8; 1952])
    }

    /// A response signed at `timestamp_ms`, binding record key `rk`.
    pub fn response_with(
        &self,
        nonce: &[u8],
        spki: &Hash32,
        timestamp_ms: u64,
        rk: &[u8],
    ) -> AttestationResponse {
        let mut ud = hex::decode(&spki.0).unwrap();
        ud.extend(hex::decode(Hash32::of(rk).0).unwrap());
        let payload = cbor(&Value::Map(vec![
            (
                Value::Text("module_id".into()),
                Value::Text("pb-devroot-test".into()),
            ),
            (Value::Text("digest".into()), Value::Text("SHA384".into())),
            (
                Value::Text("timestamp".into()),
                Value::Integer(timestamp_ms.into()),
            ),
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
        let sig = self.leaf.sign(&SystemRandom::new(), &tbs).unwrap();
        let doc = cbor(&Value::Array(vec![
            Value::Bytes(prot),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(sig.as_ref().to_vec()),
        ]));
        AttestationResponse {
            v: 1,
            nonce: B64u::encode(nonce),
            document: B64u::encode(&doc),
            tls_spki_sha256: spki.clone(),
            record_key_id: Hash32::of(rk),
            record_public_key: B64u::encode(rk),
            attestation_root_sha256: Hash32::of(&self.root_der),
        }
    }
}

/// Current Unix ms (stored attestations are judged at their own signed timestamp).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// Commit and image digest of the releases written by `mirror_full`.
pub const REL_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
pub fn rel_digest() -> String {
    format!("sha256:{}", "cd".repeat(32))
}

/// A log of two entries this build reads to seq 1 only: the key set, then a release with a field from a later
/// format, validly signed over its exact bytes by `signers`; then an off switch (one manager) chained
/// onto it, as a newer writer would. Returns the trust root.
pub fn mirror_later_format(dir: &Path, signers: &[&str]) -> String {
    std::fs::create_dir_all(dir.join("entries")).unwrap();
    let keys: Vec<(&str, Role, PqdsaKeyPair)> = [
        ("engineer-1", Role::Engineer),
        ("engineer-2", Role::Engineer),
        ("manager-1", Role::Manager),
        ("manager-2", Role::Manager),
    ]
    .into_iter()
    .map(|(id, r)| (id, r, PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap()))
    .collect();
    let members: Vec<KeySetMember> = keys
        .iter()
        .map(|(id, r, kp)| KeySetMember {
            id: (*id).into(),
            role: *r,
            alg: SigAlg::MlDsa65,
            public_key: B64u::encode(kp.public_key().as_ref()),
        })
        .collect();
    let later = serde_json::json!({"kind": "release", "component": "box", "a_later_field": 1});
    let mut index = Vec::new();
    let mut prev: Option<Hash32> = None;
    let mut root = String::new();
    for (n, (body, ids)) in [
        (
            serde_json::json!({"kind": "key_set", "set_version": 1, "members": members}),
            &["manager-1", "manager-2"][..],
        ),
        (later, signers),
        (
            serde_json::json!({"kind": "off_switch", "scope": {"kind": "all"}, "reason_code": "test"}),
            &["manager-1"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let seq = n as u64 + 1;
        let mut e = serde_json::json!({"v": 1, "log_id": Hash32::of(b"later format log"), "seq": seq,
            "prev_hash": prev, "created_at": T0, "body": body, "signatures": []});
        let msg = canonical_bytes(&e).unwrap();
        let sigs: Vec<EntrySignature> = ids
            .iter()
            .map(|id| sign(&keys.iter().find(|k| k.0 == *id).unwrap().2, id, &msg))
            .collect();
        e["signatures"] = serde_json::to_value(sigs).unwrap();
        let bytes = canonical_bytes(&e).unwrap();
        let key = format!("entries/{seq:012}.json");
        std::fs::write(dir.join(&key), &bytes).unwrap();
        index.push(serde_json::json!({"key": key, "stored_at": T0, "checksum_sha256": caphub_verify::source::s3_checksum_sha256(&bytes), "checksum_type": "FULL_OBJECT"}));
        if seq == 1 {
            root = Hash32::of(&bytes).0;
        }
        prev = Some(Hash32::of(&bytes));
    }
    std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    root
}

/// An integration readers accept (its TLS root is only DER-shaped), with these `api` hosts.
pub fn integration(
    exchange: pb_formats::common::Exchange,
    hosts: &[&str],
) -> Box<pb_formats::integration::Integration> {
    use pb_formats::integration::*;
    Box::new(Integration {
        exchange,
        hosts: hosts
            .iter()
            .map(|h| IntegrationHost {
                api: (*h).into(),
                private_stream: None,
                tls_roots: vec![B64u::encode(&[0x30, 1, 1])],
            })
            .collect(),
        settle_window_ms: 15_000,
        recv_window_ms: None,
        not_definite: vec![],
        refuse_permissions: vec!["withdraw".into()],
    })
}

/// Signed log at `dir`: a key set stored at `T0`, then `bodies` as (body, signers, stored time) from seq 2 on.
/// Returns the trust root.
pub fn signed_log(dir: &Path, bodies: Vec<(EntryBody, Vec<&str>, i64)>) -> String {
    std::fs::create_dir_all(dir.join("entries")).unwrap();
    let keys: Vec<(&str, Role, PqdsaKeyPair)> = [
        ("engineer-1", Role::Engineer),
        ("engineer-2", Role::Engineer),
        ("manager-1", Role::Manager),
        ("manager-2", Role::Manager),
        ("staging-runner", Role::StagingRunner),
    ]
    .into_iter()
    .map(|(id, r)| (id, r, PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap()))
    .collect();
    let members = keys
        .iter()
        .map(|(id, r, kp)| KeySetMember {
            id: (*id).into(),
            role: *r,
            alg: SigAlg::MlDsa65,
            public_key: B64u::encode(kp.public_key().as_ref()),
        })
        .collect();
    let key_set = EntryBody::KeySet {
        set_version: 1,
        members,
    };
    let mut all = vec![(key_set, vec!["manager-1", "manager-2"], T0)];
    all.extend(bodies);
    let (mut prev, mut root) = (None, String::new());
    let mut index = Vec::new();
    for (i, (body, signers, at)) in all.into_iter().enumerate() {
        let seq = i as u64 + 1;
        let mut e = LogEntry {
            v: 1,
            log_id: Hash32::of(b"integration test log"),
            seq,
            prev_hash: prev.take(),
            created_at: at,
            body,
            signatures: vec![],
        };
        let m = e.signing_bytes().unwrap();
        e.signatures = signers
            .iter()
            .map(|id| sign(&keys.iter().find(|k| k.0 == *id).unwrap().2, id, &m))
            .collect();
        let bytes = canonical_bytes(&e).unwrap();
        let key = format!("entries/{seq:012}.json");
        std::fs::write(dir.join(&key), &bytes).unwrap();
        index.push(serde_json::json!({"key": key, "stored_at": at, "checksum_sha256": caphub_verify::source::s3_checksum_sha256(&bytes), "checksum_type": "FULL_OBJECT"}));
        if seq == 1 {
            root = Hash32::of(&bytes).0;
        }
        prev = Some(Hash32::of(&bytes));
    }
    std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    root
}
