//! `verify rebuild` comparison: a build manifest must match the release entry
//! on image, log, commit, trust_root_sha256, input_fingerprint, docker_image_id and pcrs.

use caphub_verify::rebuild::compare;
use pb_formats::common::{B64u, Hash32};
use pb_formats::releaselog::{BuildManifest, BuildTool, EntryBody, ImageRef, LogEntry, Pcrs};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn root() -> Hash32 {
    Hash32("ab".repeat(32))
}

fn pcrs(b: &str) -> Pcrs {
    Pcrs {
        pcr0: b.repeat(48),
        pcr1: b.repeat(48),
        pcr2: b.repeat(48),
    }
}

fn release() -> LogEntry {
    LogEntry {
        v: 1,
        log_id: Hash32::of(b"log"),
        seq: 2,
        prev_hash: Some(Hash32::of(b"p")),
        created_at: 0,
        body: EntryBody::Release {
            component: "box".into(),
            version: "1".into(),
            commit: COMMIT.into(),
            source_sha256: Hash32::of(b"src"),
            images: vec![ImageRef {
                name: "box".into(),
                digest: format!("sha256:{}", "cd".repeat(32)),
                inputs_sha256: Hash32::of(b"inputs"),
            }],
            pcrs: Some(pcrs("5a")),
            build_record: None,
            box_config_sha256: None,
            box_main: None,
        },
        signatures: vec![],
    }
}

fn manifest() -> BuildManifest {
    BuildManifest {
        v: 1,
        image: "box".into(),
        log: "prod".into(),
        commit: COMMIT.into(),
        trust_root_sha256: Hash32::of(format!("{}\n", root().0).as_bytes()),
        input_fingerprint: Hash32::of(b"inputs"),
        docker_image_id: format!("sha256:{}", "cd".repeat(32)),
        pcrs: pcrs("5a"),
        tools: vec![BuildTool {
            name: "nitro-cli".into(),
            version: "x".into(),
            sha256: Hash32::of(b"any"),
        }],
        // bound by PCR0 through the baked config; not compared by verify rebuild.
        box_config_sha256: Hash32::of(b"box config"),
        rulebook_mode_a_kms_arns: vec![format!(
            "arn:aws:kms:eu-west-1:111111111111:key/{}",
            "0".repeat(32)
        )],
    }
}

#[test]
fn spec_formats_46_5_matching_build_reproduces_the_release() {
    assert!(compare(&manifest(), &release(), "prod", &root()).is_empty());
    // tools are informational: different tool hashes still match.
    let mut m = manifest();
    m.tools[0].sha256 = Hash32::of(b"other build machine");
    assert!(compare(&m, &release(), "prod", &root()).is_empty());
}

#[test]
fn spec_formats_46_5_every_identity_field_must_match() {
    type Edit = Box<dyn Fn(&mut BuildManifest)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("image", Box::new(|m| m.image = "other".into())),
        ("log", Box::new(|m| m.log = "dev".into())),
        (
            "trust_root_sha256",
            Box::new(|m| m.trust_root_sha256 = Hash32::of(root().0.as_bytes())),
        ), // root without "\n"
        ("commit", Box::new(|m| m.commit = "f".repeat(40))),
        (
            "input_fingerprint",
            Box::new(|m| m.input_fingerprint = Hash32::of(b"x")),
        ),
        (
            "docker_image_id",
            Box::new(|m| m.docker_image_id = format!("sha256:{}", "ee".repeat(32))),
        ),
        (
            "docker_image_id form",
            Box::new(|m| m.docker_image_id = "cd".repeat(32)),
        ),
        (
            "docker_image_id case",
            Box::new(|m| m.docker_image_id = format!("sha256:{}", "CD".repeat(32))),
        ),
        ("pcrs", Box::new(|m| m.pcrs.pcr1 = "5b".repeat(48))),
        ("version", Box::new(|m| m.v = 2)),
    ];
    for (name, f) in cases {
        let mut m = manifest();
        f(&mut m);
        assert!(
            !compare(&m, &release(), "prod", &root()).is_empty(),
            "{name} must mismatch"
        );
    }
    // A `dev` build compared against the prod log (same everything else) mismatches on log.
    assert!(!compare(&manifest(), &release(), "dev", &root()).is_empty());
}

#[test]
fn spec_formats_46_5_only_release_entries_with_pcrs_and_the_image() {
    let mut r = release();
    if let EntryBody::Release { pcrs, .. } = &mut r.body {
        *pcrs = None;
    }
    assert!(!compare(&manifest(), &r, "prod", &root()).is_empty());
    let mut r = release();
    if let EntryBody::Release { images, .. } = &mut r.body {
        images.clear();
    }
    assert!(!compare(&manifest(), &r, "prod", &root()).is_empty());
    let mut r = release();
    r.body = EntryBody::ServerRevoke {
        server_id: "s".into(),
    };
    assert!(!compare(&manifest(), &r, "prod", &root()).is_empty());
    let _ = B64u::encode(b"");
}

fn with_release_pcrs(p: Pcrs) -> LogEntry {
    let mut r = release();
    if let EntryBody::Release { pcrs, .. } = &mut r.body {
        *pcrs = Some(p);
    }
    r
}

#[test]
fn spec_formats_46_5_all_zero_or_malformed_pcrs_never_reproduce() {
    // Equal on both sides is not enough: all-zero (debug enclave) or non-lowercase PCRs.
    for p in [pcrs("00"), pcrs("5A"), pcrs("5")] {
        let mut m = manifest();
        m.pcrs = p.clone();
        let bad = compare(&m, &with_release_pcrs(p.clone()), "prod", &root());
        assert!(
            bad.iter().any(|b| b.contains("malformed or all zero")),
            "{p:?}: {bad:?}"
        );
    }
    // One zero register is enough to refuse.
    let mut p = pcrs("5a");
    p.pcr2 = "0".repeat(96);
    let mut m = manifest();
    m.pcrs = p.clone();
    assert!(!compare(&m, &with_release_pcrs(p), "prod", &root()).is_empty());
}

#[test]
fn spec_formats_46_5_commit_is_40_lowercase_hex_on_both_sides() {
    for c in [
        COMMIT.to_uppercase(),
        COMMIT[..39].to_string(),
        format!("{COMMIT}0"),
        String::new(),
    ] {
        let mut r = release();
        if let EntryBody::Release { commit, .. } = &mut r.body {
            *commit = c.clone();
        }
        let mut m = manifest();
        m.commit = c.clone();
        assert!(
            !compare(&m, &r, "prod", &root()).is_empty(),
            "commit {c:?} must not reproduce"
        );
    }
}

#[test]
fn spec_formats_46_4_docker_image_id_form() {
    for id in [
        format!("sha256:{}", "cd".repeat(31)),
        format!("SHA256:{}", "cd".repeat(32)),
        format!("sha512:{}", "cd".repeat(32)),
        format!("sha256:{}c", "cd".repeat(32)),
        format!(" sha256:{}", "cd".repeat(32)),
    ] {
        let mut r = release();
        if let EntryBody::Release { images, .. } = &mut r.body {
            images[0].digest = id.clone();
        }
        let mut m = manifest();
        m.docker_image_id = id.clone();
        let bad = compare(&m, &r, "prod", &root());
        assert!(
            bad.iter()
                .any(|b| b.contains("docker_image_id is not sha256:")),
            "{id:?}: {bad:?}"
        );
    }
}

#[test]
fn spec_formats_46_5_box_image_found_among_others_and_tools_ignored() {
    let mut r = release();
    if let EntryBody::Release { images, .. } = &mut r.body {
        images.insert(
            0,
            ImageRef {
                name: "keys-intake".into(),
                digest: format!("sha256:{}", "ef".repeat(32)),
                inputs_sha256: Hash32::of(b"other"),
            },
        );
    }
    let mut m = manifest();
    m.tools.clear();
    assert!(compare(&m, &r, "prod", &root()).is_empty());
    // The trust-root file digest is over the exact `<root>\n`, not `<root>\r\n` or `<ROOT>\n`.
    for f in [
        format!("{}\r\n", root().0),
        format!("{}\n", root().0.to_uppercase()),
    ] {
        let mut m = manifest();
        m.trust_root_sha256 = Hash32::of(f.as_bytes());
        assert!(
            !compare(&m, &release(), "prod", &root()).is_empty(),
            "{f:?}"
        );
    }
    // A mismatch names every differing field, not just the first.
    let mut m = manifest();
    m.image = "x".into();
    m.input_fingerprint = Hash32::of(b"y");
    m.pcrs.pcr0 = "6b".repeat(48);
    assert_eq!(compare(&m, &release(), "prod", &root()).len(), 3);
}
