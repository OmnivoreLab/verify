//! Rules: SPEC "Watchers: Live box"; FORMATS §10, §13.8, §7 (activation).
#![allow(dead_code, unused_imports)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32};
use rustls::crypto::aws_lc_rs as provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

mod common;
use common::fixtures::*;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-box-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ---------- FORMATS §31: `verify release --pcr0-allow-out` ----------

fn allow_out(d: &Path, root: &str, out: &Path) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(["verify", "release", "--mirror"])
        .arg(d.join("log"))
        .args(["--trust-root", root, "--pcr0-allow-out"])
        .arg(out)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn spec_formats_31_pcr0_allow_list_written_as_canonical_json() {
    let d = tmp("allow");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let out = d.join("pcr0-allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 0, "{err}");
    let bytes = std::fs::read(&out).unwrap();
    let list: pb_formats::releaselog::Pcr0AllowList = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        canonical_bytes(&list).unwrap(),
        bytes,
        "file must be canonical JSON"
    );
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].pcr0, hex::encode(PCR));
    assert_eq!(list.entries[0].activation_seq, 4);
    assert_eq!(list.log_seq, 4);
    // No temp files left behind.
    assert_eq!(
        std::fs::read_dir(&d)
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-"))
            .count(),
        0
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_verify_failure_leaves_the_old_allow_list() {
    let d = tmp("allow-fail");
    let _ = mirror(&d.join("log"), &hex::encode(PCR));
    let out = d.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    let (code, _) = allow_out(&d, &"ab".repeat(32), &out); // wrong trust root: no entry 1
    assert_eq!(code, 1);
    assert_eq!(std::fs::read(&out).unwrap(), b"previous list");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_pcr0_allow_list_edge_paths_exit_2_and_write_nothing() {
    let d = tmp("allow-paths");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    // Missing parent directory.
    let (code, err) = allow_out(&d, &root, &d.join("no/such/dir/allow.json"));
    assert_eq!(code, 2, "{err}");
    assert!(!d.join("no").exists());
    // The target is an existing directory: it stays a directory, no temp file is left.
    let as_dir = d.join("allow-dir");
    std::fs::create_dir(&as_dir).unwrap();
    std::fs::write(as_dir.join("inside"), b"x").unwrap();
    let (code, err) = allow_out(&d, &root, &as_dir);
    assert_eq!(code, 2, "{err}");
    assert!(as_dir.is_dir());
    assert_eq!(std::fs::read(as_dir.join("inside")).unwrap(), b"x");
    // A path with no file name.
    let (code, err) = allow_out(&d, &root, Path::new("/"));
    assert_eq!(code, 2, "{err}");
    assert_eq!(temp_files(&d), 0);
    std::fs::remove_dir_all(d).unwrap();
}

fn temp_files(d: &Path) -> usize {
    std::fs::read_dir(d)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-")
        })
        .count()
}

#[test]
fn spec_formats_31_pcr0_allow_list_unwritable_directory_exits_2_old_file_kept() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("allow-ro");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let ro = d.join("ro");
    std::fs::create_dir(&ro).unwrap();
    let out = ro.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Root ignores directory permissions; the check is meaningful only when they apply.
    let enforced = std::fs::File::create(ro.join("probe")).is_err();
    let (code, err) = allow_out(&d, &root, &out);
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
    if enforced {
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("cannot write"), "{err}");
        assert_eq!(std::fs::read(&out).unwrap(), b"previous list");
        assert_eq!(temp_files(&ro), 0);
    }
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_pcr0_allow_list_pause_leaves_the_old_list_exit_2() {
    let d = tmp("allow-pause");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    // A corrupted read (checksum mismatch) is a pause: no verdict, the old list stays.
    std::fs::write(d.join("log/entries/000000000004.json"), b"corrupted").unwrap();
    let out = d.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 2, "{err}");
    assert_eq!(std::fs::read(&out).unwrap(), b"previous list");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_switched_off_version_is_not_on_the_allow_list() {
    let d = tmp("allow-off");
    let root = mirror_with(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        Some(T_ACTIVATED + DAY),
    );
    let out = d.join("pcr0-allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 0, "{err}");
    let list: pb_formats::releaselog::Pcr0AllowList =
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(list.log_seq, 5);
    assert!(list.entries.is_empty(), "{:?}", list.entries);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_allow_list_is_written_when_the_log_verifies_with_alarms_exit_3() {
    let d = tmp("allow-alarm");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    // A delete marker at the next key: an alarm, not a verification failure.
    let idx = d.join("log/index.json");
    let mut rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&idx).unwrap()).unwrap();
    rows.push(serde_json::json!({"key": "entries/000000000005.json", "stored_at": T0 + 30 * DAY, "is_delete_marker": true}));
    std::fs::write(&idx, serde_json::to_vec(&rows).unwrap()).unwrap();
    let out = d.join("pcr0-allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 3, "{err}");
    let list: pb_formats::releaselog::Pcr0AllowList =
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(list.entries.len(), 1);
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify box`: every failure path is non-zero (SPEC "Watchers: Live box") ----------

// ---------- `verify file` (FORMATS §29, §34.3, §10 pins, §13.8) ----------

use caphub_verify::boxfile::{box_signing_bytes, BoxSigned};

const IDENTITY: &str =
    include_str!("../../caphub-verify/tests/vectors/boxfile/identity.unsigned.json");
const KEY: &str = include_str!("../../caphub-verify/tests/vectors/boxfile/key.unsigned.json");
const RULEBOOK: &str = pb_formats::vectors::RULEBOOK_V1;

fn box_sign<T: BoxSigned + Clone>(k: &PqdsaKeyPair, unsigned: &str) -> Vec<u8> {
    let f: T = serde_json::from_str(unsigned).unwrap();
    let mut sig = vec![0u8; 3309];
    let n = k.sign(&box_signing_bytes(&f).unwrap(), &mut sig).unwrap();
    sig.truncate(n);
    let mut v = serde_json::to_value(&f).unwrap();
    v["box_signature"] = serde_json::json!({
        "record_key_id": Hash32::of(k.public_key().as_ref()),
        "sig": B64u::encode(&sig),
    });
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn spec_formats_31_pcr0_allow_list_is_mode_0644_and_replaces_the_old_file() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("allow-mode");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let out = d.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (code, err) = allow_out(&d, &root, &out);
    // A previous file that is not a readable list is replaced, with an alarm (exit 3).
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("not a readable pcr0 allow-list"), "{err}");
    let m = std::fs::symlink_metadata(&out).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.permissions().mode() & 0o777, 0o644);
    assert_ne!(std::fs::read(&out).unwrap(), b"previous list");
    assert_eq!(temp_files(&d), 0);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_24_5_symlinked_entry_object_is_unfetchable_exit_2() {
    let d = tmp("symlink-entry");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    // Same bytes, same checksum, but reached through a symlink: never read.
    let key = d.join("log/entries/000000000004.json");
    let copy = d.join("copy.json");
    std::fs::rename(&key, &copy).unwrap();
    std::os::unix::fs::symlink(&copy, &key).unwrap();
    let out = d.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not a regular file"), "{err}");
    assert_eq!(std::fs::read(&out).unwrap(), b"previous list");
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify file --stored-at` must be a real S3 time ----------

// ---------- attacker text never drives the operator's terminal ----------

fn assert_clean(out: &str) {
    assert!(
        !out.chars().any(|c| c == '\x1b' || c == '\x07' || c == '\r'),
        "control characters reached the output: {out:?}"
    );
    for line in out.lines() {
        assert!(
            line.chars().count() < 450,
            "unbounded line: {} chars",
            line.len()
        );
    }
}

#[test]
fn spec_cli_output_mirror_key_with_escape_is_cleaned() {
    let d = tmp("mirror-esc");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let idx = d.join("log/index.json");
    let mut rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&idx).unwrap()).unwrap();
    rows.push(serde_json::json!({"key": "entries/\u{1b}[2J\u{1b}]0;x\u{7}.txt", "stored_at": 1}));
    std::fs::write(&idx, serde_json::to_vec(&rows).unwrap()).unwrap();
    let (code, err) = allow_out(&d, &root, &d.join("allow.json"));
    // An odd key name is ignored (FORMATS §69.3): never read, never printed raw.
    assert_eq!(code, 0, "{err:?}");
    assert_clean(&err);
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify cert` (SPEC Watchers: keys-page certificate; FORMATS §33.2) ----------

// ---------- `verify rebuild` end to end (FORMATS §46.5) ----------

fn build_manifest(root: &str, pcr_hex: &str) -> serde_json::Value {
    serde_json::json!({
        "v": 1, "image": "box-eif", "log": "prod", "commit": REL_COMMIT,
        "trust_root_sha256": Hash32::of(format!("{root}\n").as_bytes()).0,
        "input_fingerprint": Hash32::of(b"inputs").0,
        "docker_image_id": rel_digest(),
        "pcrs": {"pcr0": pcr_hex, "pcr1": pcr_hex, "pcr2": pcr_hex},
        "tools": [{"name": "nitro-cli", "version": "x", "sha256": Hash32::of(b"t").0}],
        // FORMATS §71.18 (bound by PCR0; not compared by verify rebuild).
        "box_config_sha256": Hash32::of(b"box config").0,
        "rulebook_mode_a_kms_arns": [format!("arn:aws:kms:eu-west-1:111111111111:key/{}", "0".repeat(32))]
    })
}

fn run_rebuild(d: &Path, root: &str, log: &str) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(["verify", "rebuild", "--mirror"])
        .arg(d.join("log"))
        .args(["--trust-root", root, "--log", log, "--manifest"])
        .arg(d.join("build-prod.json"))
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

#[test]
fn spec_formats_46_5_cli_rebuild_matches_the_activated_release_exits_0() {
    let d = tmp("rebuild-ok");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &hex::encode(PCR))).unwrap(),
    )
    .unwrap();
    let (code, out) = run_rebuild(&d, &root, "prod");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("rebuild OK: the build reproduces release 2"),
        "{out}"
    );
    // Checked with `--log dev`: refused on log (a build for one log never matches another).
    let (code, out) = run_rebuild(&d, &root, "dev");
    assert_eq!(code, 1, "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_46_5_cli_rebuild_mismatch_exits_1_and_bad_input_exits_2() {
    let d = tmp("rebuild-bad");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &"7b".repeat(48))).unwrap(),
    )
    .unwrap();
    let (code, out) = run_rebuild(&d, &root, "prod");
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("MISMATCH: PCR0-2 differ from the release"),
        "{out}"
    );
    // Unknown manifest fields are refused (contract type).
    let mut m = build_manifest(&root, &hex::encode(PCR));
    m["extra"] = serde_json::json!(1);
    std::fs::write(d.join("build-prod.json"), serde_json::to_vec(&m).unwrap()).unwrap();
    assert_eq!(run_rebuild(&d, &root, "prod").0, 2);
    // A log that activates nothing and no --release-seq: nothing to compare against.
    let e = tmp("rebuild-noact");
    let root2 = mirror_with(&e.join("log"), &hex::encode(PCR), false, None);
    std::fs::write(
        e.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root2, &hex::encode(PCR))).unwrap(),
    )
    .unwrap();
    assert_eq!(run_rebuild(&e, &root2, "prod").0, 2);
    for x in [d, e] {
        std::fs::remove_dir_all(x).unwrap();
    }
}

fn run_rebuild_args(d: &Path, root: &str, extra: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(["verify", "rebuild", "--mirror"])
        .arg(d.join("log"))
        .args(["--trust-root", root, "--log", "prod", "--manifest"])
        .arg(d.join("build-prod.json"))
        .args(extra)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

#[test]
fn spec_formats_46_5_cli_rebuild_release_seq_selection() {
    let d = tmp("rebuild-seq");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &hex::encode(PCR))).unwrap(),
    )
    .unwrap();
    // Explicitly the release: exit 0.
    let (code, out) = run_rebuild_args(&d, &root, &["--release-seq", "2"]);
    assert_eq!(code, 0, "{out}");
    // Seq 3 is staging_passed, 4 the activation, 1 the key set: never "rebuild OK".
    for s in ["1", "3", "4"] {
        let (code, out) = run_rebuild_args(&d, &root, &["--release-seq", s]);
        assert_ne!(code, 0, "seq {s}: {out}");
        assert!(!out.contains("rebuild OK"), "seq {s}: {out}");
        assert!(out.contains("is not a release"), "seq {s}: {out}");
    }
    // A seq beyond the log, or 0: no such entry, exit 2.
    for s in ["5", "999", "0"] {
        let (code, out) = run_rebuild_args(&d, &root, &["--release-seq", s]);
        assert_eq!(code, 2, "seq {s}: {out}");
        assert!(out.contains("no such valid release entry"), "{out}");
    }
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_46_5_cli_rebuild_default_is_the_newest_activation() {
    let d = tmp("rebuild-newest");
    let newer = "7b".repeat(48);
    let root = mirror_full(&d.join("log"), &hex::encode(PCR), true, None, Some(&newer));
    // A build of release 2 while release 5 is the newest activated one.
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &hex::encode(PCR))).unwrap(),
    )
    .unwrap();
    let (code, out) = run_rebuild_args(&d, &root, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("does not reproduce release 5"), "{out}");
    // The old release explicitly: it reproduces, but is not what runs now (exit 3, never 0).
    let (code, out) = run_rebuild_args(&d, &root, &["--release-seq", "2"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("rebuild OK"), "{out}");
    assert!(
        out.contains("not the release of the newest activation (5)"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_46_5_cli_rebuild_trust_root_and_inputs() {
    let d = tmp("rebuild-inputs");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &hex::encode(PCR))).unwrap(),
    )
    .unwrap();
    // An upper-case --trust-root names the same root (and the same trust-root file).
    let (code, out) = run_rebuild_args(&d, &root.to_uppercase(), &[]);
    assert_eq!(code, 0, "{out}");
    // A malformed or wrong trust root.
    assert_eq!(run_rebuild_args(&d, &root[..63], &[]).0, 2);
    // Another root: entry 1 is not the pinned trust root, nothing is trusted.
    assert_eq!(run_rebuild_args(&d, &"00".repeat(32), &[]).0, 1);
    // A manifest that does not parse, or is missing.
    std::fs::write(d.join("build-prod.json"), b"{").unwrap();
    assert_eq!(run_rebuild_args(&d, &root, &[]).0, 2);
    std::fs::remove_file(d.join("build-prod.json")).unwrap();
    assert_eq!(run_rebuild_args(&d, &root, &[]).0, 2);
    // A manifest with all-zero PCRs never reproduces.
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &"00".repeat(48))).unwrap(),
    )
    .unwrap();
    let (code, out) = run_rebuild_args(&d, &root, &[]);
    assert_eq!(code, 1, "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_46_5_cli_rebuild_match_over_an_alarmed_log_exits_3() {
    let d = tmp("rebuild-alarm");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    // A delete marker at the next key: the log verifies, with an alarm.
    let idx = d.join("log/index.json");
    let mut rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&idx).unwrap()).unwrap();
    rows.push(serde_json::json!({"key": "entries/000000000005.json", "stored_at": T0 + 30 * DAY, "is_delete_marker": true}));
    std::fs::write(&idx, serde_json::to_vec(&rows).unwrap()).unwrap();
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &hex::encode(PCR))).unwrap(),
    )
    .unwrap();
    let (code, out) = run_rebuild_args(&d, &root, &[]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("rebuild OK"), "{out}");
    assert!(out.contains("ALARM"), "{out}");
    // A mismatch over the same log is still a refusal.
    std::fs::write(
        d.join("build-prod.json"),
        serde_json::to_vec(&build_manifest(&root, &"7b".repeat(48))).unwrap(),
    )
    .unwrap();
    assert_eq!(run_rebuild_args(&d, &root, &[]).0, 1);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_69_2_pcr0_allow_list_never_goes_backwards() {
    let d = tmp("allow-back");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let out = d.join("allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 0, "{err}");
    let written = std::fs::read(&out).unwrap();
    // The mirror now ends one entry earlier (behind, or rolled back): a lower log_seq.
    let idx = d.join("log/index.json");
    let mut rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&idx).unwrap()).unwrap();
    rows.pop();
    std::fs::write(&idx, serde_json::to_vec(&rows).unwrap()).unwrap();
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("would go back from log seq"), "{err}");
    assert!(err.contains("left unchanged"), "{err}");
    assert_eq!(
        std::fs::read(&out).unwrap(),
        written,
        "the file must not change"
    );
    // An unreadable old file is replaced (the list is always written unless it would go back),
    // but with an alarm: the go-back check could not run.
    std::fs::write(&out, b"{}").unwrap();
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("replaced without the go-back check"), "{err}");
    assert_ne!(std::fs::read(&out).unwrap(), b"{}");
    std::fs::remove_dir_all(d).unwrap();
}

/// Certificate parameters issued while the test box version is activated and on (FORMATS §69.7
/// judges a certificate by its notBefore against the versions active then).
fn issued_now(names: Vec<String>) -> Result<rcgen::CertificateParams, rcgen::Error> {
    let mut p = rcgen::CertificateParams::new(names)?;
    p.not_before = rcgen::date_time_ymd(2027, 1, 1);
    p.not_after = rcgen::date_time_ymd(2030, 1, 1);
    Ok(p)
}

/// The same parameters issued at `y`-01-01 (for issue-time tests).
fn issued_in(y: i32, names: Vec<String>) -> rcgen::CertificateParams {
    let mut p = rcgen::CertificateParams::new(names).unwrap();
    p.not_before = rcgen::date_time_ymd(y, 1, 1);
    p.not_after = rcgen::date_time_ymd(2030, 1, 1);
    p
}

/// An RFC 6962 SignedCertificateTimestampList extension holding one SCT stamped at `ms`
/// (unverified by caphub; only its timestamp is used, as a lower bound of the issue time).
fn sct_ext(ms: u64) -> rcgen::CustomExtension {
    let mut sct = vec![0u8]; // v1
    sct.extend([7u8; 32]); // log id
    sct.extend(ms.to_be_bytes());
    sct.extend([0, 0]); // no extensions
    sct.extend([4, 3, 0, 8]); // sha256 / ecdsa, 8-byte signature
    sct.extend([9u8; 8]);
    let mut list = (sct.len() as u16 + 2).to_be_bytes().to_vec();
    list.extend((sct.len() as u16).to_be_bytes());
    list.extend(sct);
    let mut der = vec![0x04, list.len() as u8]; // OCTET STRING (short form; < 128 bytes)
    der.extend(list);
    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2], der)
}

/// Milliseconds of `y`-01-01T00:00:00Z.
fn jan1_ms(y: i32) -> u64 {
    (rcgen::date_time_ymd(y, 1, 1).unix_timestamp() * 1000) as u64
}

#[test]
fn spec_formats_71_pcr0_allow_list_written_despite_alarms_so_off_switches_propagate() {
    // A historical high-severity alarm (an equivocation) must never freeze the allow-list: the
    // off switch after it still reaches pb-ledger. The list is written whenever the chain
    // validates, except when it would go back (§69.2).
    let d = tmp("allow-equiv-off");
    let pcr = hex::encode(PCR);
    let root = mirror_fork(
        &d.join("log"),
        &pcr,
        true,
        Some(T_ACTIVATED + DAY),
        None,
        true,
        0,
    );
    let out = d.join("allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("HIGH SEVERITY: 1 equivocation(s)"), "{err}");
    let list: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert!(
        !list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["pcr0"] == pcr.as_str()),
        "switched-off version still allowed: {list}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_71_20_signed_but_refused_entry_is_real_replays_are_noop() {
    // An activation signed by two managers but naming another PCR0 is refused on content: the
    // first time the signers' own act (exit 3); a log whose only alarms are later copies of an
    // entry already seen would be 5, but the first copy is always there, so 3 stands.
    let pcr = hex::encode(PCR);
    let d = tmp("signed-refused");
    let root = mirror_fork(&d.join("log"), &pcr, true, None, None, false, 1);
    let (code, err) = allow_out(&d, &root, &d.join("allow.json"));
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("signed entry refused"), "{err}");
    let e = tmp("signed-refused-replays");
    let root = mirror_fork(&e.join("log"), &pcr, true, None, None, false, 3);
    let (code, err) = allow_out(&e, &root, &e.join("allow.json"));
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("replayed signed entry refused"), "{err}");
    for x in [d, e] {
        std::fs::remove_dir_all(x).unwrap();
    }
}
