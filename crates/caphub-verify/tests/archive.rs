//! Archived attestations (release-log bucket `attestations/<pcr0>.json`): a key of an earlier,
//! now switched-off box version legitimises a certificate only through its re-verified archived
//! attestation, and only if issued while that version was activated and on. Fixtures: real
//! `ArchivedAttestation` files of `dev`-log box versions 79b3bef4… (activation seq 15,
//! TLS SPKI fcc23be2…) and fc4e8835… (activation seq 11, the 07:45 certificate's key 2a903775…),
//! each wrapping a real AWS-signed document; and Cert Spotter's real answer for keys.capcore.dev.

use std::collections::{BTreeMap, BTreeSet};

use caphub_verify::cert::{archived_keys, archived_tls_spki, judge_certs};
use caphub_verify::ct::certs_from_certspotter;
use pb_formats::common::{B64u, Hash32};
use pb_formats::releaselog::{ArchivedAttestation, Pcrs};
use pb_releaselog::{Activation, LogReport};

const A79: &[u8] = include_bytes!("vectors/archive/79b3bef4.archived.json");
const AFC: &[u8] = include_bytes!("vectors/archive/fc4e8835.archived.json");
/// The `dev` release log's id (entry 1).
const LOG_ID: &str = "04510b1226723a6d924826db20cc6d5c209f6f01265bec62c9efb6f53b7dc642";
const CERTS: &[u8] = include_bytes!("vectors/certspotter/keys.capcore.dev.json");
const P79: &str = "79b3bef4a175ad31fd3f2a0611f438f68dd57cdf1b4780d485eee95132eeca50296a6bdf7cf797607e20b792bbda7b90";
const PFC: &str = "fc4e8835cf101b96769e80d34eaa561eb0299628d20e1537a73092e451bb479b30eebbaab950f8395b450804e9d4273d";
const KEY_79: &str = "fcc23be2f84417269e720cd13f70f78f3b0e4c57616a1724ef311095f08a07db";
const KEY_0745: &str = "2a9037759976e790923e26ae3687897edde7400ea525bc5e5ccbdadf50acf709";
/// 2026-12-09T07:45:15Z, the notBefore of the keys.capcore.dev certificate with key KEY_0745.
const T_0745: i64 = 1_796_802_315_000;

fn log(pcr0s: &[&str], periods: &[(&str, i64, Option<i64>)]) -> LogReport {
    LogReport {
        log_id: Hash32(LOG_ID.into()),
        head_seq: 16,
        head_hash: Hash32::of(b"h"),
        keys_read: 16,
        key_set_version: 1,
        activations: pcr0s
            .iter()
            .enumerate()
            .map(|(i, p)| Activation {
                // The real `dev` log's activation seqs for these versions.
                seq: match *p {
                    P79 => 15,
                    PFC => 11,
                    _ => 20 + i as u64,
                },
                release_seq: 5 + i as u64,
                pcr0: p.to_string(),
                pcrs: Pcrs {
                    pcr0: p.to_string(),
                    pcr1: "00".repeat(48),
                    pcr2: "00".repeat(48),
                },
                fast_lane: false,
                stored_at: 0,
            })
            .collect(),
        switched_off: vec![],
        alarms_total: 0,
        alarms: vec![],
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
        box_versions_off: Default::default(),
        box_version_periods: periods
            .iter()
            .fold(BTreeMap::new(), |mut m, (p, from, to)| {
                m.entry(p.to_string())
                    .or_insert_with(Vec::new)
                    .push((*from, *to));
                m
            }),
    }
}

fn roots() -> Vec<Vec<u8>> {
    vec![caphub_verify::attestation::aws_nitro_root_der().unwrap()]
}

/// `file` re-serialised (canonical) after `f` changed it.
fn edited(file: &[u8], f: impl FnOnce(&mut ArchivedAttestation)) -> Vec<u8> {
    let mut a: ArchivedAttestation = pb_formats::canonical::from_slice_checked(file).unwrap();
    f(&mut a);
    pb_formats::canonical::canonical_bytes(&a).unwrap()
}

#[test]
fn archive_fixtures_are_canonical() {
    for f in [A79, AFC] {
        assert_eq!(edited(f, |_| {}), f);
    }
}

#[test]
fn archived_attestation_is_reverified_never_trusted_for_its_name() {
    let l = log(&[P79, PFC], &[]);
    let spki = |f: &[u8], p: &str, l: &LogReport| archived_tls_spki(f, p, &roots(), l);
    // Real, AWS-signed documents of activated versions: their TLS keys.
    assert_eq!(spki(A79, P79, &l).unwrap().0, KEY_79);
    assert_eq!(spki(AFC, PFC, &l).unwrap().0, KEY_0745);
    // Stored under another version's key: refused.
    assert!(spki(A79, PFC, &l).is_err());
    // A version the log never activated: refused.
    assert!(spki(A79, P79, &log(&[PFC], &[])).is_err());
    // activation_seq of another entry (here PFC's activation): refused.
    assert!(spki(&edited(A79, |a| a.activation_seq = 11), P79, &l).is_err());
    // Another log's id: refused.
    assert!(spki(&edited(A79, |a| a.log_id = Hash32::of(b"other")), P79, &l).is_err());
    // A file that names PFC (pcr0, activation_seq) but carries P79's document: the document's
    // PCR0 decides, refused.
    let swapped = edited(A79, |a| {
        a.pcr0 = PFC.into();
        a.activation_seq = 11;
    });
    let e = spki(&swapped, PFC, &l).unwrap_err();
    assert!(e.contains("document PCR0"), "{e}");
    // document_sha256 not the document's: refused.
    assert!(spki(
        &edited(A79, |a| a.document_sha256 = Hash32::of(b"x")),
        P79,
        &l
    )
    .is_err());
    // A tampered document with a matching hash: the signature refuses it.
    let tampered = edited(A79, |a| {
        let mut d = a.document.decode().unwrap();
        d[200] ^= 1;
        a.document_sha256 = Hash32::of(&d);
        a.document = B64u::encode(&d);
    });
    assert!(spki(&tampered, P79, &l).is_err());
    // Another format version, unknown fields, the old AttestationResponse shape or junk: refused.
    assert!(spki(&edited(A79, |a| a.v = 2), P79, &l).is_err());
    let text = std::str::from_utf8(A79).unwrap();
    let extra = text.replacen("{", "{\"local_standin\":false,", 1);
    assert!(spki(extra.as_bytes(), P79, &l).is_err());
    assert!(spki(b"{}", P79, &l).is_err());
    // No root but the AWS Nitro root is accepted.
    assert!(archived_tls_spki(A79, P79, &[], &l).is_err());
}

#[test]
fn archived_keys_reads_every_activated_version_and_reports_bad_files() {
    let d = std::env::temp_dir().join(format!("caphub-archive-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("attestations")).unwrap();
    let l = log(&[P79, PFC], &[]);
    // Nothing archived: nothing proven, nothing reported.
    let (k, problems) = archived_keys(&d, &roots(), &l);
    assert!(k.is_empty() && problems.is_empty());
    std::fs::write(d.join(format!("attestations/{P79}.json")), A79).unwrap();
    // The same file stored under the other version's key proves nothing and is reported.
    std::fs::write(d.join(format!("attestations/{PFC}.json")), A79).unwrap();
    let (k, problems) = archived_keys(&d, &roots(), &l);
    assert_eq!(k.len(), 1);
    assert_eq!(k[&Hash32(KEY_79.into())], BTreeSet::from([P79.to_string()]));
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with(PFC), "{problems:?}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn archived_key_legitimises_only_certificates_issued_while_that_version_was_on() {
    let (certs, _) = certs_from_certspotter(CERTS).unwrap();
    let hosts = ["keys.capcore.dev".to_string()];
    let none = BTreeMap::new();
    let archived: BTreeMap<Hash32, BTreeSet<String>> =
        BTreeMap::from([(Hash32(KEY_0745.into()), BTreeSet::from([PFC.to_string()]))]);
    let ours = |j: &caphub_verify::cert::Judgement| {
        j.known
            .iter()
            .filter(|(_, why)| why.starts_with("historic, ours"))
            .count()
    };
    let key_0745_alarms = |j: &caphub_verify::cert::Judgement| {
        j.unexpected
            .iter()
            .any(|u| u.spki_sha256.as_ref().is_some_and(|h| h.0 == KEY_0745))
    };
    // fc4e8835 still on (an OPEN period from before 07:45): ours.
    let l = log(&[PFC], &[(PFC, T_0745 - 3_600_000, None)]);
    let j = judge_certs(&certs, &none, &l, &hosts, &[], &archived);
    assert_eq!(ours(&j), 1, "{j:?}");
    assert!(!key_0745_alarms(&j));
    // the same period CLOSED (switched off later): the CA-written time
    // legitimises nothing without a verified SCT, so ALARM (the reviewed historic list is the
    // interim for such a certificate).
    let l = log(
        &[PFC],
        &[(PFC, T_0745 - 3_600_000, Some(T_0745 + 3_600_000))],
    );
    let j = judge_certs(&certs, &none, &l, &hosts, &[], &archived);
    assert_eq!(ours(&j), 0, "{j:?}");
    assert!(key_0745_alarms(&j));
    // Switched off before the certificate was issued: ALARM (the key may be at risk by then).
    let l = log(
        &[PFC],
        &[(PFC, T_0745 - 7_200_000, Some(T_0745 - 3_600_000))],
    );
    let j = judge_certs(&certs, &none, &l, &hosts, &[], &archived);
    assert_eq!(ours(&j), 0);
    assert!(key_0745_alarms(&j));
    // Activated only after it was issued (a day later; the issue time is notBefore raised to its
    // SCTs, a few seconds later): ALARM.
    let l = log(&[PFC], &[(PFC, T_0745 + 86_400_000, None)]);
    assert!(key_0745_alarms(&judge_certs(
        &certs,
        &none,
        &l,
        &hosts,
        &[],
        &archived
    )));
    // No archived attestation for that key: ALARM, whatever the periods say.
    let l = log(
        &[PFC],
        &[(PFC, T_0745 - 3_600_000, Some(T_0745 + 3_600_000))],
    );
    assert!(key_0745_alarms(&judge_certs(
        &certs,
        &none,
        &l,
        &hosts,
        &[],
        &none
    )));
}
