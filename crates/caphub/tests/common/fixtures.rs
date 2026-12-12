//! Shared fixtures for the CLI tests (FORMATS §7, §16): a signed release-log mirror that
//! activates a box version. Used by `cli_verify_box` and `cli_verify_stream`.
#![allow(dead_code)]

use std::path::Path;

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ciborium::value::Value;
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
                    name: "box-eif".into(),
                    digest: rel_digest(),
                    inputs_sha256: Hash32::of(b"inputs"),
                }],
                pcrs: Some(Pcrs {
                    pcr0: pcr_hex.into(),
                    pcr1: pcr_hex.into(),
                    pcr2: pcr_hex.into(),
                }),
                build_record: None,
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
                    name: "box-eif".into(),
                    digest: rel_digest(),
                    inputs_sha256: Hash32::of(b"inputs"),
                }],
                pcrs: Some(Pcrs {
                    pcr0: p.into(),
                    pcr1: p.into(),
                    pcr2: p.into(),
                }),
                build_record: None,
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
    // another PCR0: refused on content (FORMATS §71.20), the first a signers' act, the rest replays.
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

/// Current Unix ms (stored attestations are judged at their own signed timestamp, §25.2).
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
