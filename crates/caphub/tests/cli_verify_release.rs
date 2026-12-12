//! End-to-end: `caphub verify release` over a signed mirror on disk. Exit codes: 0 verified,
//! 1 refused (stop), 2 could not run, 3 chain OK with alarms. Rules: SPEC "Release flow"; FORMATS §7,
//! §13.1, §13.11.

use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32};
use pb_formats::releaselog::*;

struct S(&'static str, Role, PqdsaKeyPair);

fn sign(k: &PqdsaKeyPair, id: &str, msg: &[u8]) -> EntrySignature {
    let mut b = vec![0u8; 3309];
    let n = k.sign(msg, &mut b).unwrap();
    b.truncate(n);
    EntrySignature {
        signer: id.into(),
        alg: SigAlg::MlDsa65,
        sig: B64u::encode(&b),
    }
}

/// Writes a 2-entry log (genesis key set + release) and returns (dir, trust root).
fn mirror(name: &str) -> (PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("caphub-cli-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("entries")).unwrap();
    let ks: Vec<S> = [
        ("engineer-1", Role::Engineer),
        ("engineer-2", Role::Engineer),
        ("manager-1", Role::Manager),
        ("manager-2", Role::Manager),
    ]
    .into_iter()
    .map(|(id, r)| S(id, r, PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap()))
    .collect();
    let members = ks
        .iter()
        .map(|s| KeySetMember {
            id: s.0.into(),
            role: s.1,
            alg: SigAlg::MlDsa65,
            public_key: B64u::encode(s.2.public_key().as_ref()),
        })
        .collect();
    let mut e1 = LogEntry {
        v: 1,
        log_id: Hash32::of(b"cli test log"),
        seq: 1,
        prev_hash: None,
        created_at: 0,
        body: EntryBody::KeySet {
            set_version: 1,
            members,
        },
        signatures: vec![],
    };
    let m = e1.signing_bytes().unwrap();
    e1.signatures = vec![
        sign(&ks[2].2, "manager-1", &m),
        sign(&ks[3].2, "manager-2", &m),
    ];
    let body = EntryBody::Release {
        component: "box".into(),
        version: "1".into(),
        commit: "abc".into(),
        source_sha256: Hash32::of(b"s"),
        images: vec![],
        pcrs: None,
        build_record: None,
    };
    let mut e2 = LogEntry {
        v: 1,
        log_id: Hash32::of(b"cli test log"),
        seq: 2,
        prev_hash: Some(e1.hash().unwrap()),
        created_at: 0,
        body,
        signatures: vec![],
    };
    let m = e2.signing_bytes().unwrap();
    e2.signatures = vec![
        sign(&ks[0].2, "engineer-1", &m),
        sign(&ks[1].2, "engineer-2", &m),
    ];
    for e in [&e1, &e2] {
        std::fs::write(
            dir.join(format!("entries/{:012}.json", e.seq)),
            canonical_bytes(e).unwrap(),
        )
        .unwrap();
    }
    write_index(
        &dir,
        &[
            ("entries/000000000001.json", false),
            ("entries/000000000002.json", false),
        ],
    );
    (dir, e1.hash().unwrap().0)
}

fn write_index(dir: &Path, rows: &[(&str, bool)]) {
    let v: Vec<_> = rows
        .iter()
        .map(|(k, m)| {
            // Checksums as S3 would report them for the bytes now stored (an uploader gets a
            // correct checksum for whatever it uploads).
            let sum = std::fs::read(dir.join(k)).ok().map(|b| caphub_verify::source::s3_checksum_sha256(&b));
            let ty = (!*m && sum.is_some()).then_some("FULL_OBJECT");
            serde_json::json!({"key": k, "stored_at": 1, "is_delete_marker": m, "checksum_sha256": if *m { None } else { sum }, "checksum_type": ty})
        })
        .collect();
    std::fs::write(dir.join("index.json"), serde_json::to_vec(&v).unwrap()).unwrap();
}

fn run(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

fn verify(dir: &Path, root: &str) -> (i32, String) {
    run(&[
        "verify",
        "release",
        "--mirror",
        dir.to_str().unwrap(),
        "--trust-root",
        root,
    ])
}

#[test]
fn spec_release_flow_cli_valid_log_exits_0() {
    let (d, root) = mirror("ok");
    let (code, out) = verify(&d, &root);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("release log OK: 2 valid entries"), "{out}");
    let (code, out) = run(&[
        "verify",
        "release",
        "--mirror",
        d.to_str().unwrap(),
        "--trust-root",
        &root,
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["head_seq"],
        2
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_69_10_cli_tampered_entry_is_a_no_op_alarm_exits_5() {
    let (d, root) = mirror("tamper");
    let p = d.join("entries/000000000002.json");
    let s = std::fs::read_to_string(&p)
        .unwrap()
        .replace("\"version\":\"1\"", "\"version\":\"2\"");
    std::fs::write(&p, s).unwrap();
    write_index(
        &d,
        &[
            ("entries/000000000001.json", false),
            ("entries/000000000002.json", false),
        ],
    );
    let (code, out) = verify(&d, &root);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains("ALARM: key 2 ignored: bad signature"), "{out}");
    assert!(
        out.contains("release log OK: 1 valid entries in 2 keys"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_24_4_cli_delete_marker_alarms_exits_3() {
    let (d, root) = mirror("marker");
    write_index(
        &d,
        &[
            ("entries/000000000001.json", false),
            ("entries/000000000002.json", false),
            ("entries/000000000003.json", true),
        ],
    );
    let (code, out) = verify(&d, &root);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("delete marker"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_release_flow_cli_wrong_trust_root_exits_1() {
    let (d, _) = mirror("root");
    let (code, _) = verify(&d, &"ab".repeat(32));
    assert_eq!(code, 1);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_release_flow_cli_cannot_run_exits_2() {
    let (code, _) = verify(Path::new("/nonexistent/caphub"), &"ab".repeat(32));
    assert_eq!(code, 2);
    let (d, _) = mirror("badroot");
    assert_eq!(verify(&d, "not-hex").0, 2);
    std::fs::remove_dir_all(d).unwrap();
    // Unwired checks never report success.
    assert_eq!(run(&["verify", "box"]).0, 2);
}

#[test]
fn spec_formats_69_10_cli_unsigned_wrong_prev_is_a_no_op_alarm_exits_5() {
    let (d, root) = mirror("chain");
    let p = d.join("entries/000000000002.json");
    let s = std::fs::read_to_string(&p).unwrap();
    let i = s.find("\"prev_hash\":\"").unwrap() + 13;
    let mut b = s.into_bytes();
    b[i] = if b[i] == b'0' { b'1' } else { b'0' };
    std::fs::write(&p, b).unwrap();
    write_index(
        &d,
        &[
            ("entries/000000000001.json", false),
            ("entries/000000000002.json", false),
        ],
    );
    let (code, out) = verify(&d, &root);
    // Changing prev_hash breaks the signatures: not a signed fork, so an ignored object (§18.1).
    assert_eq!(code, 5, "{out}");
    assert!(
        out.contains("ALARM: key 2 ignored: prev_hash is not the hash of the last valid entry"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_24_5_cli_checksum_mismatch_cannot_run_exits_2() {
    // A corrupted read (bytes differ from S3's checksum) must not change the view: no verdict.
    let (d, root) = mirror("checksum");
    std::fs::write(d.join("entries/000000000002.json"), b"corrupted").unwrap();
    let (code, out) = verify(&d, &root);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("checksum mismatch"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_release_flow_cli_unwired_checks_and_usage_errors_never_exit_0() {
    // Every subcommand is wired: missing arguments are a usage error (exit 2), never a pass.
    for sub in ["release", "box", "file", "cert", "stream", "rebuild"] {
        assert_eq!(run(&["verify", sub]).0, 2, "{sub}");
    }
    // Usage errors (clap) are "could not run", never a pass. (Bare `caphub verify` is the full
    // online check since v0.12.0; it is tested offline in cli_verify_plain.rs.)
    for args in [
        &["verify", "--log", "prod"][..],
        &["verify", "release"],
        &["verify", "release", "--mirror", "/tmp"],
        &["verify", "file", "--kind", "identity"],
        &["verify", "nonsense"],
    ] {
        assert_eq!(run(args).0, 2, "{args:?}");
    }
}

#[test]
fn spec_formats_69_3_cli_odd_index_keys_are_ignored_not_fatal() {
    // Only entries/<12 digits>.json keys are read; any other name (a path trick, a stray upload)
    // is ignored, never parsed and never a reason to stop (FORMATS §69.3).
    let (d, root) = mirror("odd-key");
    let mut rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(d.join("index.json")).unwrap()).unwrap();
    for k in [
        "entries/../../etc/passwd.json",
        "entries/1.json",
        "entries/notes.txt",
        "entries/a/000000000003.json",
    ] {
        rows.push(serde_json::json!({"key": k, "stored_at": 1}));
    }
    std::fs::write(d.join("index.json"), serde_json::to_vec(&rows).unwrap()).unwrap();
    let (code, out) = verify(&d, &root);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("release log OK: 2 valid entries"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_69_10_cli_entry_without_checksum_is_a_no_op_alarm_exits_5() {
    // Entry 2 has no full-object checksum: a deterministic no-op + alarm, never a pause (exit 2).
    let (d, root) = mirror("nochecksum");
    let sum =
        |k: &str| caphub_verify::source::s3_checksum_sha256(&std::fs::read(d.join(k)).unwrap());
    let one = "entries/000000000001.json";
    let two = "entries/000000000002.json";
    for row2 in [
        serde_json::json!({"key": two, "stored_at": 1}),
        // A correct checksum without checksum_type FULL_OBJECT does not count (§69.4).
        serde_json::json!({"key": two, "stored_at": 1, "checksum_sha256": sum(two)}),
        serde_json::json!({"key": two, "stored_at": 1, "checksum_sha256": sum(two), "checksum_type": "full_object"}),
        serde_json::json!({"key": two, "stored_at": 1, "checksum_sha256": format!("{}-2", sum(two))}),
        serde_json::json!({"key": two, "stored_at": 1, "checksum_sha256": sum(two), "checksum_type": "COMPOSITE"}),
    ] {
        let v = serde_json::json!([{"key": one, "stored_at": 1, "checksum_sha256": sum(one), "checksum_type": "FULL_OBJECT"}, row2]);
        std::fs::write(d.join("index.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        let (code, out) = verify(&d, &root);
        assert_eq!(code, 5, "{row2}: {out}");
        assert!(
            out.contains("release log OK: 1 valid entries in 2 keys"),
            "{out}"
        );
    }
    std::fs::remove_dir_all(d).unwrap();
}
