//! Cert Spotter as the second certificate source (crt.sh is often down), and the pinned
//! certificates of the `dev` log. Fixture: Cert Spotter's real answer for keys.capcore.dev
//! (include_subdomains, match_wildcards, expand=dns_names, expand=cert_der) on 2026-12-09:
//! three Cloudflare Universal SSL *.capcore.dev certificates and two for keys.capcore.dev.

use caphub_verify::cert::{judge_certs, LoggedCert};
use caphub_verify::ct::{certs_from_certspotter, merge_sources, CtError};
use pb_formats::common::Hash32;
use pb_releaselog::LogReport;

const FIXTURE: &[u8] = include_bytes!("vectors/certspotter/keys.capcore.dev.json");
const DEV_ROOT: &str = "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9";

fn empty_log() -> LogReport {
    LogReport {
        log_id: Hash32::of(b"log"),
        head_seq: 1,
        head_hash: Hash32::of(b"h"),
        keys_read: 1,
        key_set_version: 1,
        activations: vec![],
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
        box_version_periods: Default::default(),
    }
}

#[test]
fn certspotter_page_parses_with_checked_hashes() {
    let (certs, last) = certs_from_certspotter(FIXTURE).unwrap();
    assert_eq!(certs.len(), 5);
    assert_eq!(last.as_deref(), Some("18913215408"));
    assert!(certs
        .iter()
        .all(|c| c.source.starts_with("certspotter id ")));
    assert_eq!(certs_from_certspotter(b"[]").unwrap().0.len(), 0);
}

#[test]
fn certspotter_mangled_entries_are_errors_never_dropped() {
    let text = std::str::from_utf8(FIXTURE).unwrap();
    // A cert_der that does not match its cert_sha256.
    let bad = text.replacen(
        "893dd9bd53e7d08bee2c01f9edb0442550bdcc920cbbd6d5c9c3d264a19ca80b",
        &"00".repeat(32),
        1,
    );
    assert!(certs_from_certspotter(bad.as_bytes()).is_err());
    // A non-numeric id (it goes into the next page's query).
    let bad = text.replacen("\"17358926074\"", "\"1&x=y\"", 1);
    assert!(certs_from_certspotter(bad.as_bytes()).is_err());
    for junk in [&b"{}"[..], b"not json", br#"[{"id":"1"}]"#] {
        assert!(certs_from_certspotter(junk).is_err());
    }
}

#[test]
fn either_source_answering_is_enough_and_duplicates_merge() {
    let (certs, _) = certs_from_certspotter(FIXTURE).unwrap();
    let dup: Vec<LoggedCert> = certs[..2]
        .iter()
        .map(|c| LoggedCert {
            source: "crt.sh id 1".into(),
            der: c.der.clone(),
        })
        .collect();
    let both = merge_sources(vec![
        ("crt.sh", Ok(dup)),
        ("certspotter", Ok(certs.clone())),
    ])
    .unwrap();
    assert_eq!(both.len(), 5);
    let one = merge_sources(vec![
        ("crt.sh", Err(CtError::Timeout)),
        ("certspotter", Ok(certs)),
    ])
    .unwrap();
    assert_eq!(one.len(), 5);
    let none = merge_sources(vec![
        ("crt.sh", Err(CtError::Timeout)),
        ("certspotter", Err(CtError::Http("status 502".into()))),
    ]);
    assert!(none.unwrap_err().contains("crt.sh"));
}

#[test]
fn spec_formats_71_90_pinned_list_names_only_the_listed_certificates() {
    let (certs, _) = certs_from_certspotter(FIXTURE).unwrap();
    let hosts = ["keys.capcore.dev".to_string()];
    let none = Default::default();
    // Built-in `dev` log: the three Cloudflare *.capcore.dev certificates are known; the two for
    // keys.capcore.dev carry no attested key here, so they still alarm.
    let known = caphub_verify::publog::known_certs(DEV_ROOT);
    let j = judge_certs(&certs, &none, &empty_log(), &hosts, known, &none);
    assert_eq!(j.known.len(), 3, "{j:?}");
    assert!(j.known.iter().all(|(_, why)| why == "pinned certificate without an attested box key: Cloudflare Universal SSL *.capcore.dev"));
    assert!(j.known.iter().all(|(u, _)| u.subject == "CN=capcore.dev"));
    assert_eq!(j.unexpected.len(), 2, "{j:?}");
    assert!(j
        .unexpected
        .iter()
        .all(|u| u.subject == "CN=keys.capcore.dev"));
    // Any other log (another trust root) pins none: all five alarm.
    let other = caphub_verify::publog::known_certs(&"ab".repeat(32));
    assert!(other.is_empty());
    let j = judge_certs(&certs, &none, &empty_log(), &hosts, other, &none);
    assert!(j.known.is_empty());
    assert_eq!(j.unexpected.len(), 5);
}

#[test]
fn spec_formats_71_90_known_needs_issuer_der_serial_and_key_together() {
    use caphub_verify::cert::KnownCert;
    let (certs, _) = certs_from_certspotter(FIXTURE).unwrap();
    let hosts = ["keys.capcore.dev".to_string()];
    let none = Default::default();
    let real = caphub_verify::publog::known_certs(DEV_ROOT)[2];
    let count = |k: KnownCert| {
        judge_certs(&certs, &none, &empty_log(), &hosts, &[k], &none)
            .known
            .len()
    };
    assert_eq!(count(real), 1);
    // Same issuer and serial, another key (a CA copying the serial onto its own certificate).
    assert_eq!(
        count(KnownCert {
            spki_sha256: "00",
            ..real
        }),
        0
    );
    // Same serial and key, another issuer (a look-alike DN prints the same; its DER does not).
    assert_eq!(
        count(KnownCert {
            issuer_der_sha256: "00",
            ..real
        }),
        0
    );
    // Another serial.
    assert_eq!(
        count(KnownCert {
            serial: "1",
            ..real
        }),
        0
    );
}

/// The keys-staging pins: Cert Spotter's real answer for
/// keys-staging.caphub.app (the tool's own query) on 2026-12-10: five Cloudflare Universal SSL
/// caphub.app/*.caphub.app certificates and one Let's Encrypt certificate of an earlier box boot.
const STAGING: &[u8] = include_bytes!("vectors/certspotter/keys-staging.caphub.app.json");

#[test]
fn spec_formats_71_90_staging_wildcards_pinned_only_for_keys_staging() {
    let (certs, _) = certs_from_certspotter(STAGING).unwrap();
    assert_eq!(certs.len(), 6);
    let none = Default::default();
    let known = caphub_verify::publog::known_certs(DEV_ROOT);
    let staging = ["keys-staging.caphub.app".to_string()];
    let j = judge_certs(&certs, &none, &empty_log(), &staging, known, &none);
    assert_eq!(j.known.len(), 5, "{j:?}");
    for (u, why) in &j.known {
        assert_eq!(u.subject, "CN=caphub.app");
        assert!(why == "pinned certificate without an attested box key: Cloudflare Universal SSL *.caphub.app, keys-staging host (log `dev`)", "{why}");
        assert!(!why.contains("OK"), "{why}");
    }
    // The earlier boot's Let's Encrypt certificate is not pinned: it still alarms.
    assert_eq!(j.unexpected.len(), 1, "{j:?}");
    assert_eq!(j.unexpected[0].subject, "CN=keys-staging.caphub.app");
    // Any other *.caphub.app host: the same five alarm.
    let other = ["keys.caphub.app".to_string()];
    let j = judge_certs(&certs, &none, &empty_log(), &other, known, &none);
    assert!(j.known.is_empty(), "{j:?}");
    assert_eq!(j.unexpected.len(), 6);
    // keys-staging checked together with another host: CT results don't say which host they were
    // found for, so nothing is pinned (security pass, 2026-12-10).
    let both = [
        "keys-staging.caphub.app".to_string(),
        "keys.caphub.app".to_string(),
    ];
    let j = judge_certs(&certs, &none, &empty_log(), &both, known, &none);
    assert!(j.known.is_empty(), "{j:?}");
    assert_eq!(j.unexpected.len(), 6);
    // Another log (trust root): nothing pinned.
    let j = judge_certs(
        &certs,
        &none,
        &empty_log(),
        &staging,
        caphub_verify::publog::known_certs(&"ab".repeat(32)),
        &none,
    );
    assert_eq!(j.unexpected.len(), 6);
}

/// A pinned staging entry needs the whole certificate: another DER with the same issuer, serial
/// and key (e.g. a precertificate, or a re-issue on the same key) is not known.
#[test]
fn spec_formats_71_90_staging_entries_pin_the_full_certificate() {
    use caphub_verify::cert::KnownCert;
    let (certs, _) = certs_from_certspotter(STAGING).unwrap();
    let none = Default::default();
    let staging = ["keys-staging.caphub.app".to_string()];
    let k = *caphub_verify::publog::known_certs(DEV_ROOT)
        .iter()
        .find(|k| k.cert_sha256.is_some())
        .unwrap();
    let count = |k: KnownCert| {
        judge_certs(&certs, &none, &empty_log(), &staging, &[k], &none)
            .known
            .len()
    };
    assert_eq!(count(k), 1);
    assert_eq!(
        count(KnownCert {
            cert_sha256: Some("00"),
            ..k
        }),
        0
    );
    assert_eq!(
        count(KnownCert {
            only_host: Some("keys.caphub.app"),
            ..k
        }),
        0
    );
}

/// a certificate for a name UNDER the keys host (the per-release `r<N>.<host>`,
/// or any other) is judged like the keys host's own: a non-attested key alarms (HALT), the
/// attested key of a live version passes.
#[test]
fn spec_formats_71_156_names_under_the_keys_host_need_an_attested_key() {
    use std::collections::{BTreeMap, BTreeSet};
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = rcgen::CertificateParams::new(vec![
        "keys-staging.caphub.app".to_string(),
        "r41.keys-staging.caphub.app".to_string(),
    ])
    .unwrap();
    p.not_before = rcgen::date_time_ymd(2026, 12, 11);
    let cert = p.self_signed(&kp).unwrap();
    let x = cert.der().to_vec();
    let mut q =
        rcgen::CertificateParams::new(vec!["x.keys-staging.caphub.app".to_string()]).unwrap();
    q.not_before = rcgen::date_time_ymd(2026, 12, 11);
    let stray = q
        .self_signed(&rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap())
        .unwrap();
    let certs = vec![
        LoggedCert {
            source: "release name".into(),
            der: x,
        },
        LoggedCert {
            source: "stray".into(),
            der: stray.der().to_vec(),
        },
    ];
    let pcr0 = "ab".repeat(48);
    let mut log = empty_log();
    log.box_version_periods = [(pcr0.clone(), vec![(0, None)])].into();
    let (_, parsed) = x509_parser::parse_x509_certificate(&certs[0].der).unwrap();
    let spki = Hash32::of(parsed.tbs_certificate.subject_pki.raw);
    let attested: BTreeMap<Hash32, BTreeSet<String>> = [(spki, [pcr0].into())].into();
    let hosts = vec!["keys-staging.caphub.app".to_string()];
    let none = BTreeMap::new();
    let j = judge_certs(&certs, &attested, &log, &hosts, &[], &none);
    let bad: Vec<_> = j.unexpected.iter().map(|u| u.source.as_str()).collect();
    assert_eq!(bad, ["stray"], "only the non-attested x.<keys host> alarms");
}
