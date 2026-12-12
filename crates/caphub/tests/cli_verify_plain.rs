//! Plain `caphub verify` (no subcommand): the built-in `dev` log, then the live box, then the
//! certificate logs, with one summary. Offline against a frozen copy of the public `dev` log
//! (tests/vectors/dev-releaselog, entries 1-16 as fetched anonymously; entry 1 hashes to the
//! built-in `dev` trust root).

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/dev-releaselog")
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-plain-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn caphub(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn plain_verify_checks_the_built_in_dev_log_then_refuses_an_unreachable_box() {
    let c = tmp("offline");
    let m = fixture();
    let (code, out, err) = caphub(&[
        "verify",
        "--mirror",
        m.to_str().unwrap(),
        "--cache-dir",
        c.to_str().unwrap(),
        "--host",
        "localhost",
        "--timeout-secs",
        "3",
    ]);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(
        out.contains("release log (dev): OK; newest activated release 13 (pcr0 79b3bef4"),
        "{out}"
    );
    assert!(out.contains("box localhost: REFUSED"), "{out}");
    assert!(
        out.contains("certificates: not checked (needs a verified box)"),
        "{out}"
    );
    assert!(out.contains("RESULT: REFUSED (exit 1)"), "{out}");
    // Nothing was fetched: --mirror overrides the network.
    assert!(!err.contains("fetching"), "{err}");
    std::fs::remove_dir_all(c).unwrap();
}

#[test]
fn plain_verify_refuses_a_log_that_is_not_the_built_in_one() {
    // A copy whose entry 1 is altered no longer hashes to the built-in `dev` trust root.
    let c = tmp("tampered");
    let m = c.join("log");
    std::fs::create_dir_all(m.join("entries")).unwrap();
    std::fs::copy(fixture().join("index.json"), m.join("index.json")).unwrap();
    for e in std::fs::read_dir(fixture().join("entries")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), m.join("entries").join(e.file_name())).unwrap();
    }
    let first = m.join("entries/000000000001.json");
    let mut b = std::fs::read(&first).unwrap();
    let i = b.iter().position(|c| c.is_ascii_digit()).unwrap();
    b[i] = if b[i] == b'1' { b'2' } else { b'1' };
    std::fs::write(&first, b).unwrap();
    let (code, out, err) = caphub(&[
        "verify",
        "--mirror",
        m.to_str().unwrap(),
        "--cache-dir",
        c.to_str().unwrap(),
        "--host",
        "localhost",
    ]);
    assert!(code == 1 || code == 2, "{code}\n{out}\n{err}");
    assert!(
        out.contains("box localhost: not checked (needs a valid log)"),
        "{out}"
    );
    assert!(out.contains("RESULT: "), "{out}");
    std::fs::remove_dir_all(c).unwrap();
}

#[test]
fn plain_verify_has_no_prod_log() {
    let (code, out, err) = caphub(&["verify", "--log", "prod"]);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(
        err.contains("no prod release log is built into this caphub"),
        "{err}"
    );
}

#[test]
fn subcommands_still_work_and_do_not_take_plain_options() {
    let (code, out, _) = caphub(&["verify", "release", "--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("--trust-root"), "{out}");
    let (code, _, err) = caphub(&["verify", "--log", "dev", "release", "--help"]);
    assert_eq!(code, 2, "{err}");
}

#[test]
fn plain_verify_never_ends_ok_when_the_certificate_step_cannot_run() {
    // --mirror with no cache directory at all: the attestation cannot be handed on. The box is
    // unreachable here, so this pins the skip text; the 'box OK but no cache' branch counts as
    // could-not-run (exit 2) in plain(), never as OK.
    let m = fixture();
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args([
            "verify",
            "--mirror",
            m.to_str().unwrap(),
            "--host",
            "localhost",
        ])
        .args(["--timeout-secs", "3"])
        .env_remove("HOME")
        .env_remove("XDG_CACHE_HOME")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_ne!(o.status.code(), Some(0), "{out}");
    assert!(!out.contains("RESULT: OK"), "{out}");
}

/// `verify cert` with the archive alone (no --attestation): <mirror>/attestations/<pcr0>.json
/// proves the live version's key, so its certificate passes; the 07:45 certificate's key belongs
/// to a version with no archived attestation, so it stays an ALARM.
#[test]
fn cert_check_uses_the_attestation_archive_and_alarms_without_it() {
    use base64::Engine;
    let c = tmp("archive");
    let m = c.join("log");
    std::fs::create_dir_all(m.join("entries")).unwrap();
    std::fs::create_dir_all(m.join("attestations")).unwrap();
    std::fs::copy(fixture().join("index.json"), m.join("index.json")).unwrap();
    for e in std::fs::read_dir(fixture().join("entries")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), m.join("entries").join(e.file_name())).unwrap();
    }
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../caphub-verify/tests/vectors");
    std::fs::copy(
        vectors.join("archive/79b3bef4.archived.json"),
        m.join("attestations/79b3bef4a175ad31fd3f2a0611f438f68dd57cdf1b4780d485eee95132eeca50296a6bdf7cf797607e20b792bbda7b90.json"),
    )
    .unwrap();
    let cs: Vec<serde_json::Value> = serde_json::from_slice(
        &std::fs::read(vectors.join("certspotter/keys.capcore.dev.json")).unwrap(),
    )
    .unwrap();
    let der = |id: &str| {
        let e = cs.iter().find(|e| e["id"] == id).unwrap();
        base64::engine::general_purpose::STANDARD
            .decode(e["cert_der"].as_str().unwrap())
            .unwrap()
    };
    let run = |name: &str, id: &str| {
        let ct = c.join(name);
        std::fs::create_dir_all(&ct).unwrap();
        std::fs::write(ct.join("cert.der"), der(id)).unwrap();
        caphub(&[
            "verify",
            "cert",
            "--host",
            "keys.capcore.dev",
            "--mirror",
            m.to_str().unwrap(),
            "--trust-root",
            "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9",
            "--ct-dir",
            ct.to_str().unwrap(),
        ])
    };
    // 10:16 certificate: the live version's key, proven by its archived attestation.
    let (code, out, err) = run("ct-1016", "18913215408");
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(err.contains("historic, ours"), "{err}");
    // 07:45 certificate: its version (fc4e8835) has no archived attestation here: ALARM.
    let (code, out, err) = run("ct-0745", "18911101587");
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(err.contains("ALARM"), "{err}");
    // With fc4e8835's archived attestation as well: its period is closed and CA time alone
    // legitimises nothing there (FORMATS §71.95), so still an ALARM until a verified SCT or the
    // reviewed historic-certs list says otherwise.
    std::fs::copy(
        vectors.join("archive/fc4e8835.archived.json"),
        m.join("attestations/fc4e8835cf101b96769e80d34eaa561eb0299628d20e1537a73092e451bb479b30eebbaab950f8395b450804e9d4273d.json"),
    )
    .unwrap();
    let (code, out, err) = run("ct-0745b", "18911101587");
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(err.contains("ALARM"), "{err}");
    std::fs::remove_dir_all(c).unwrap();
}
