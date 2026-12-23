//! The attestation root comes ONLY from the signed box config:
//! `root_from_config` (the config's `attestation: {root_pem}` under the log's trust root; configs named by
//! a release also pass pb-releaselog's final shared rule and our compiled Amazon Root CA 1-4 pin)
//! and `bind_box_config` (the file must be an activated release's `box_config_sha256`). Fixtures
//! use the throwaway dev root in vectors/devroot as the non-AWS root (and as "the gate's CA").

use base64::Engine;
use caphub_verify::attestation::{aws_nitro_root_der, AWS_NITRO_ROOT_G1_SHA256};
use caphub_verify::attroot::{bind_box_config, root_from_config};

/// The dev-only release log's trust root (test data only: no library constant holds it,
/// and this build treats it like any other log).
const DEVONLY_TRUST_ROOT: &str = "37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4";
/// Does this build read the dev-only log (pb-releaselog/dev-log)?
fn dev_build() -> bool {
    let d = pb_releaselog::is_dev_log(&devonly());
    assert!(!d, "this build has no dev-only log");
    d
}
use pb_formats::common::Hash32;
use pb_releaselog::LogReport;
use serde_json::{json, Value};

const DEV_ROOT_PEM: &str = include_str!("vectors/devroot/root.pem");
/// Staging's "dev" log trust root: a permanent negative for any non-AWS root.
const STAGING: &str = "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9";

fn devonly() -> Hash32 {
    Hash32(DEVONLY_TRUST_ROOT.into())
}
fn staging() -> Hash32 {
    Hash32(STAGING.into())
}
/// A prod-like trust root: any root that is not the dev-only one.
fn prodlike() -> Hash32 {
    Hash32::of(b"some other release log's genesis")
}

fn aws_pem() -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(aws_nitro_root_der().unwrap());
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// Amazon Root CA 1-4 as ONE PEM string (the final shape of aws.roots_pem).
fn amazon_roots() -> String {
    (1..=4)
        .map(|n| {
            std::fs::read_to_string(format!(
                "{}/tests/vectors/amazon-roots/AmazonRootCA{n}.pem",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        })
        .collect()
}

fn dev_root_sha() -> String {
    Hash32::of(&caphub_verify::attestation::pem_to_der(DEV_ROOT_PEM.as_bytes()).unwrap()).0
}

fn cfg(v: Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

/// A release-named config the final shared rule passes under `tr`, with `root_pem` as its attestation root.
fn release_cfg(tr: &Hash32, root_pem: &str) -> Value {
    json!({
        "release_log_trust_root_sha256": tr.0,
        "attestation": {"root_pem": root_pem},
        "aws": {
            "region": "eu-central-1",
            "kms_host": "kms.eu-central-1.amazonaws.com",
            "roots_pem": amazon_roots(),
        },
        "listeners": {"keys": {"kind": "vsock", "port": 5000}},
        "outbound": [{"via": {"kind": "vsock", "port": 8000}}],
    })
}

fn refused13(c: &Value, tr: &Hash32) -> String {
    let e = root_from_config(&cfg(c.clone()), tr, true).unwrap_err();
    assert!(e.contains("box config refused"), "{c}: {e}");
    e
}

// ---------- configs named by box_config_sha256: the shared rule + our Amazon-root pin ----------

#[test]
fn spec_formats_71_193_dev13_aws_shape_gives_the_aws_root_on_every_log() {
    for tr in [staging(), prodlike(), devonly()] {
        let r = root_from_config(&cfg(release_cfg(&tr, &aws_pem())), &tr, true);
        if tr == devonly() && !dev_build() {
            // PERMANENT NEGATIVE: without dev-log a config naming the dev-only root is refused
            // (pb-releaselog's shared rule: "box config pins a … root …, and the log is not the …").
            let e = r.unwrap_err();
            assert!(
                e.contains("pins a ") && e.contains("and the log is not the"),
                "{e}"
            );
            continue;
        }
        let r = r.unwrap();
        assert!(r.aws, "{}", tr.0);
        assert_eq!(r.sha256.0, AWS_NITRO_ROOT_G1_SHA256);
        assert_eq!(r.banner(), None);
    }
}

#[test]
fn spec_formats_71_193_devonly_accepts_a_non_aws_root_and_names_it() {
    if !dev_build() {
        // Covered for this build by spec_formats_71_197_devonly_root_gets_nothing_without_dev_log.
        assert!(root_from_config(&devonly_cfg(), &devonly(), true).is_err());
        return;
    }
    let r = root_from_config(
        &cfg(release_cfg(&devonly(), DEV_ROOT_PEM)),
        &devonly(),
        true,
    )
    .unwrap();
    assert!(!r.aws);
    assert_eq!(r.sha256.0, dev_root_sha());
    let b = r.banner().unwrap();
    assert!(
        b.starts_with(&format!(
            "attestation root: {}, NOT AWS (dev-only log)",
            dev_root_sha()
        )),
        "{b}"
    );
    // The gate's CA as the AWS root set is fine on dev-only too.
    let mut c = release_cfg(&devonly(), DEV_ROOT_PEM);
    c["aws"]["roots_pem"] = DEV_ROOT_PEM.into();
    assert!(root_from_config(&cfg(c), &devonly(), true).is_ok());
}

/// PERMANENT NEGATIVES: under staging's root and a prod-like root.
#[test]
fn spec_formats_71_193_194_permanent_negatives_off_devonly() {
    for tr in [staging(), prodlike()] {
        // A non-AWS attestation root.
        refused13(&release_cfg(&tr, DEV_ROOT_PEM), &tr);
        // The gate's CA added to, or instead of, the Amazon roots.
        let mut c = release_cfg(&tr, &aws_pem());
        c["aws"]["roots_pem"] = format!("{}{DEV_ROOT_PEM}", amazon_roots()).into();
        refused13(&c, &tr);
        c["aws"]["roots_pem"] = DEV_ROOT_PEM.into();
        refused13(&c, &tr);
        // Three of the four Amazon roots.
        let all = amazon_roots();
        let cut = all.match_indices("-----BEGIN").nth(3).unwrap().0;
        c["aws"]["roots_pem"] = all[..cut].into();
        refused13(&c, &tr);
        // The dev-only root named anywhere.
        let mut c = release_cfg(&tr, &aws_pem());
        c["note"] = DEVONLY_TRUST_ROOT.into();
        refused13(&c, &tr);
    }
}

/// Refused on EVERY log, dev-only included (final box design).
#[test]
fn spec_formats_71_194_refused_on_every_log() {
    type Edit = fn(&mut Value);
    let edits: Vec<(&str, Edit)> = vec![
        ("source key", |v| {
            v["attestation"]["source"] = "device".into()
        }),
        ("endpoint key", |v| {
            v["attestation"]["endpoint"] = "/run/nsm.sock".into()
        }),
        ("no attestation", |v| {
            v.as_object_mut().unwrap().remove("attestation");
        }),
        ("no root_pem", |v| v["attestation"] = json!({})),
        ("two certs in root_pem", |v| {
            v["attestation"]["root_pem"] = format!("{}{}", aws_pem(), aws_pem()).into()
        }),
        ("standin key", |v| v["standin"] = json!({})),
        ("nested standin key", |v| v["aws"]["standin"] = json!(1)),
        ("extra CA", |v| v["aws"]["extra_ca_pem"] = "x".into()),
        ("no aws", |v| {
            v.as_object_mut().unwrap().remove("aws");
        }),
        ("roots as a list", |v| {
            v["aws"]["roots_pem"] = json!([amazon_roots()])
        }),
        ("non-Amazon host", |v| {
            v["aws"]["kms_host"] = "gate.internal".into()
        }),
        ("tcp listener", |v| {
            v["listeners"]["keys"]["kind"] = "tcp".into()
        }),
        ("vsock with addr", |v| {
            v["outbound"][0]["via"]["addr"] = "10.0.0.1:443".into()
        }),
        ("no log root", |v| {
            v.as_object_mut()
                .unwrap()
                .remove("release_log_trust_root_sha256");
        }),
    ];
    for tr in [staging(), prodlike(), devonly()] {
        for (what, edit) in &edits {
            let mut c = release_cfg(&tr, &aws_pem());
            edit(&mut c);
            let e = root_from_config(&cfg(c), &tr, true).unwrap_err();
            assert!(
                e.contains("box config refused"),
                "{what} under {}: {e}",
                tr.0
            );
        }
    }
    // A config naming another log's root.
    assert!(root_from_config(&cfg(release_cfg(&staging(), &aws_pem())), &devonly(), true).is_err());
    assert!(root_from_config(&cfg(release_cfg(&devonly(), &aws_pem())), &staging(), true).is_err());
    for junk in [&b"not json"[..], b"[1]", b"{}"] {
        assert!(root_from_config(junk, &staging(), true).is_err());
        assert!(root_from_config(junk, &devonly(), true).is_err());
    }
}

// ---------- configs of earlier releases without it (the watcher's pin table): the root rule alone ----------

#[test]
fn spec_formats_71_193_pre_dev13_no_attestation_is_the_aws_root_on_any_log() {
    for tr in [staging(), prodlike(), devonly()] {
        let r = root_from_config(&cfg(json!({"ledger": {"log_id": "x"}})), &tr, false).unwrap();
        assert!(r.aws, "{}", tr.0);
        let r = root_from_config(
            &cfg(json!({"attestation": {"root_pem": aws_pem()}})),
            &tr,
            false,
        )
        .unwrap();
        assert!(r.aws);
    }
}

#[test]
fn spec_formats_71_193_pre_dev13_non_aws_root_only_under_devonly() {
    let c = cfg(json!({"attestation": {"root_pem": DEV_ROOT_PEM}}));
    // only a dev-log build gives the dev-only log a non-AWS root (else a permanent negative).
    let r = root_from_config(&c, &devonly(), false);
    if dev_build() {
        assert_eq!(r.unwrap().sha256.0, dev_root_sha());
    } else {
        assert!(r.unwrap_err().contains("is not the AWS Nitro root"));
    }
    for tr in [staging(), prodlike()] {
        let e = root_from_config(&c, &tr, false).unwrap_err();
        assert!(e.contains("is not the AWS Nitro root"), "{e}");
    }
    // Only {root_pem}: any other attestation key is refused, as are malformed blocks.
    for a in [
        json!({"source": "device", "root_pem": aws_pem()}),
        json!({"endpoint": "/x", "root_pem": aws_pem()}),
        json!({"root_pem": 1}),
        json!({"root_pem": "not pem"}),
        json!("device"),
        json!({}),
    ] {
        for tr in [staging(), devonly()] {
            assert!(
                root_from_config(&cfg(json!({ "attestation": a })), &tr, false).is_err(),
                "{a}"
            );
        }
    }
    assert!(root_from_config(b"not json", &devonly(), false).is_err());
    assert!(root_from_config(b"[1]", &devonly(), false).is_err());
}

// ---------- bind_box_config: the file must be an activated release's signed config ----------

fn pcr_hex() -> String {
    "5a".repeat(48)
}

/// A report with `releases` (seq, box_config_sha256) and `acts` (activation seq, release seq).
fn report(releases: &[(u64, Option<Hash32>)], acts: &[(u64, u64)]) -> LogReport {
    let pcr = pcr_hex();
    let releases = releases
        .iter()
        .map(|(seq, h)| {
            (
                *seq,
                pb_releaselog::ReleaseSeen {
                    source_sha256: Hash32::of(b"s"),
                    images: vec![],
                    pcr0: Some(pcr.clone()),
                    box_config_sha256: h.clone(),
                    box_main: None,
                },
            )
        })
        .collect();
    let activations: Vec<pb_releaselog::Activation> = acts
        .iter()
        .map(|(seq, rel)| pb_releaselog::Activation {
            seq: *seq,
            release_seq: *rel,
            pcr0: pcr.clone(),
            pcrs: pb_formats::releaselog::Pcrs {
                pcr0: pcr.clone(),
                pcr1: pcr.clone(),
                pcr2: pcr.clone(),
            },
            fast_lane: false,
            stored_at: 0,
        })
        .collect();
    let head = acts.iter().map(|a| a.0).max().unwrap_or(1);
    LogReport {
        log_id: Hash32::of(b"log"),
        head_seq: head,
        head_hash: Hash32::of(b"h"),
        keys_read: 1,
        key_set_version: 1,
        box_version_periods: [(
            pcr,
            acts.iter()
                .map(|a| (i64::try_from(a.0).unwrap(), None))
                .collect::<Vec<_>>(),
        )]
        .into(),
        activations,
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
        releases,
        dev_passed: vec![],
        dev_runner_since: None,
        last_off_all: None,
        last_off_box_version: Default::default(),
        box_versions_off: Default::default(),
    }
}

fn devonly_cfg() -> Vec<u8> {
    cfg(release_cfg(&devonly(), DEV_ROOT_PEM))
}

/// The log the binding tests run under: the dev-only log with the throwaway non-AWS root in a
/// dev-log build; otherwise (the dev-only root gets nothing) a prod-like log with the AWS
/// root. The binding rules are the same on both.
fn bind_root() -> Hash32 {
    if dev_build() {
        devonly()
    } else {
        prodlike()
    }
}
fn bind_cfg() -> Vec<u8> {
    if dev_build() {
        devonly_cfg()
    } else {
        cfg(release_cfg(&prodlike(), &aws_pem()))
    }
}
/// Another config valid under `bind_root` (AWS root, a different note).
fn bind_cfg_new() -> Vec<u8> {
    let mut c = release_cfg(&bind_root(), &aws_pem());
    c["note"] = "release 5".into();
    cfg(c)
}

/// (signing-box #4): the dev-only root and its non-AWS attestation root are accepted ONLY in
/// a dev-log build. PERMANENT NEGATIVE in every other build: the config naming the dev-only root is
/// refused by root_from_config and by bind_box_config (before #4 both accepted it everywhere).
#[test]
fn spec_formats_71_197_devonly_root_gets_nothing_without_dev_log() {
    let c = devonly_cfg();
    let rep = report(&[(2, Some(Hash32::of(&c)))], &[(4, 2)]);
    let from = root_from_config(&c, &devonly(), true);
    let bound = bind_box_config(&rep, &devonly(), &c);
    let pre = root_from_config(
        &cfg(json!({"attestation": {"root_pem": DEV_ROOT_PEM}})),
        &devonly(),
        false,
    );
    if dev_build() {
        assert!(!from.unwrap().aws);
        assert_eq!(bound.unwrap().root.sha256.0, dev_root_sha());
        assert_eq!(pre.unwrap().sha256.0, dev_root_sha());
    } else {
        let e = from.unwrap_err();
        assert!(
            e.contains("box config refused")
                && (e.contains("is not the dev-only root") || e.contains("and the log is not the")),
            "{e}"
        );
        assert!(bound.is_err());
        assert!(pre.unwrap_err().contains("is not the AWS Nitro root"));
    }
}

#[test]
fn spec_formats_71_193_bind_matching_config_gives_its_root() {
    let c = bind_cfg();
    let b = bind_box_config(
        &report(&[(2, Some(Hash32::of(&c)))], &[(4, 2)]),
        &bind_root(),
        &c,
    )
    .unwrap();
    assert_eq!(b.release_seq, 2);
    assert_eq!(b.config_sha256, Hash32::of(&c));
    if dev_build() {
        assert!(!b.root.aws);
        assert_eq!(b.root.sha256.0, dev_root_sha());
    } else {
        assert!(b.root.aws);
        assert_eq!(b.root.sha256.0, AWS_NITRO_ROOT_G1_SHA256);
    }
    // A matching release config under staging's root: the AWS root.
    let rel = cfg(release_cfg(&staging(), &aws_pem()));
    let b = bind_box_config(
        &report(&[(2, Some(Hash32::of(&rel)))], &[(4, 2)]),
        &staging(),
        &rel,
    )
    .unwrap();
    assert!(b.root.aws);
}

#[test]
fn spec_formats_71_193_bind_newest_activation_naming_it_rollback_binds_the_older_release() {
    let old = bind_cfg();
    let new = bind_cfg_new();
    let rep = report(
        &[(2, Some(Hash32::of(&old))), (5, Some(Hash32::of(&new)))],
        &[(4, 2), (7, 5)],
    );
    assert_eq!(
        bind_box_config(&rep, &bind_root(), &new)
            .unwrap()
            .release_seq,
        5
    );
    // A box rolled back to release 2 (still activated) binds release 2's config.
    assert_eq!(
        bind_box_config(&rep, &bind_root(), &old)
            .unwrap()
            .release_seq,
        2
    );
    // Re-activating release 2 later: the newest activation of it is the one bound.
    let rep = report(
        &[(2, Some(Hash32::of(&old))), (5, Some(Hash32::of(&new)))],
        &[(4, 2), (7, 5), (9, 2)],
    );
    assert_eq!(
        bind_box_config(&rep, &bind_root(), &old)
            .unwrap()
            .release_seq,
        2
    );
}

#[test]
fn spec_formats_71_193_bind_matching_config_still_obeys_the_log_root() {
    // The signed release names the config, but a non-AWS root is refused off the dev-only log.
    let c = cfg(release_cfg(&staging(), DEV_ROOT_PEM));
    let e = bind_box_config(
        &report(&[(2, Some(Hash32::of(&c)))], &[(4, 2)]),
        &staging(),
        &c,
    )
    .unwrap_err();
    assert!(e.contains("box config refused"), "{e}");
}

#[test]
fn spec_formats_71_193_bind_refuses_a_config_no_activated_release_names() {
    let c = bind_cfg();
    let other = Hash32::of(b"another config");
    let e = bind_box_config(
        &report(&[(2, Some(other.clone()))], &[(4, 2)]),
        &bind_root(),
        &c,
    )
    .unwrap_err();
    assert!(
        e.contains(&Hash32::of(&c).0) && e.contains(&other.0) && e.contains("seq 2"),
        "{e}"
    );
    // One changed byte is another config.
    let mut c2 = c.clone();
    c2.push(b' ');
    assert!(bind_box_config(
        &report(&[(2, Some(Hash32::of(&c)))], &[(4, 2)]),
        &bind_root(),
        &c2
    )
    .is_err());
    // A release naming it that was never activated does not bind.
    let rep = report(&[(2, Some(other)), (5, Some(Hash32::of(&c)))], &[(4, 2)]);
    assert!(bind_box_config(&rep, &bind_root(), &c).is_err());
}

#[test]
fn spec_formats_71_193_bind_refuses_a_pre_dev13_release() {
    let c = bind_cfg();
    let e = bind_box_config(&report(&[(2, None)], &[(4, 2)]), &bind_root(), &c).unwrap_err();
    assert!(e.contains("names no box_config_sha256"), "{e}");
}

#[test]
fn spec_formats_71_193_bind_refuses_without_an_activation() {
    let c = bind_cfg();
    let e =
        bind_box_config(&report(&[(2, Some(Hash32::of(&c)))], &[]), &bind_root(), &c).unwrap_err();
    assert!(e.contains("no activated box release"), "{e}");
    // An activation of a seq that is not a valid release.
    let mut rep = report(&[(2, Some(Hash32::of(&c)))], &[(4, 2)]);
    rep.releases.clear();
    assert!(bind_box_config(&rep, &bind_root(), &c).is_err());
}

// ---------- the compiled Amazon-root pin (independent of pb-releaselog's copy) ----------

#[test]
fn spec_formats_71_194_compiled_amazon_pin_matches_the_vectors_and_the_shared_rule() {
    use caphub_verify::awsroots::{check_aws_roots, AMAZON_ROOT_CA_1_4_DER_SHA256};
    let c = cfg(release_cfg(&staging(), &aws_pem()));
    check_aws_roots(&staging(), &c).unwrap();
    assert_eq!(AMAZON_ROOT_CA_1_4_DER_SHA256.len(), 4);
    let mut bad = release_cfg(&staging(), &aws_pem());
    bad["aws"]["roots_pem"] = format!("{}{DEV_ROOT_PEM}", amazon_roots()).into();
    assert!(check_aws_roots(&staging(), &cfg(bad.clone())).is_err());
    // the dev-only root may name the gate CA only in a dev-log build.
    assert_eq!(check_aws_roots(&devonly(), &cfg(bad)).is_ok(), dev_build());
}
