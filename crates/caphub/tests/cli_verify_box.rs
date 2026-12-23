//! End-to-end: `caphub verify box` against an in-process TLS 1.3 (X25519MLKEM768) server that
//! serves an attestation under a THROWAWAY non-AWS root, with PCRs from a signed release-log mirror.
//! The box must run an activated release; the attestation root
//! comes only from the signed box config; a test log is never the dev-only log, so that root is
//! always refused here: the accept paths are covered in caphub-verify's attestation/boxfile tests).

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
use common::devroot::*;

/// One-shot TLS 1.3 / X25519MLKEM768 server answering the attestation request.
fn serve(nsm: Nsm) -> u16 {
    serve_status(nsm, "200 OK")
}

/// As `serve`, with another HTTP status line (the body is still a genuine attestation).
fn serve_status(nsm: Nsm, status: &'static str) -> u16 {
    serve_fn(status, move |nonce, spki| {
        serde_json::to_vec(&nsm.response(nonce, spki)).unwrap()
    })
}

/// As `serve_status`, with the body built by `body(nonce, connection spki)`.
fn serve_fn(
    status: &'static str,
    body: impl FnOnce(&[u8], &Hash32) -> Vec<u8> + Send + 'static,
) -> u16 {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["keys.capcore.dev".to_string()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let spki = {
        let der = cert.der().to_vec();
        caphub_verify::live::spki_sha256(&der).unwrap()
    };
    let mut p = provider::default_provider();
    p.kx_groups = vec![provider::kx_group::X25519MLKEM768];
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
        )
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut c = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut t = rustls::Stream::new(&mut c, &mut s);
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match t.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let line = String::from_utf8_lossy(&req)
            .lines()
            .next()
            .unwrap()
            .to_string();
        let nonce = B64u(
            line.split("nonce=")
                .nth(1)
                .unwrap()
                .split(' ')
                .next()
                .unwrap()
                .into(),
        )
        .decode()
        .unwrap();
        let body = body(&nonce, &spki);
        let _ = t.write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        let _ = t.write_all(&body);
        t.conn.send_close_notify();
        let _ = t.flush();
    });
    port
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-box-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(dir: &Path, root: &str, port: u16, box_config: Option<&Path>) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_caphub"));
    c.args([
        "verify",
        "box",
        "--host",
        "keys.capcore.dev",
        "--connect-to",
        &format!("127.0.0.1:{port}"),
        "--mirror",
    ])
    .arg(dir.join("log"))
    .args(["--trust-root", root, "--timeout-secs", "10"]);
    if let Some(p) = box_config {
        c.arg("--box-config").arg(p);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

#[test]
fn spec_formats_71_193_dev_root_box_config_off_the_devonly_log_exits_1() {
    // The activated release names this exact config, but a test log's trust root is not
    // the dev-only root: the config's non-AWS root is refused before the box is contacted.
    let d = tmp("ok");
    let n = nsm(&d);
    let (root, bc) = mirror_cfg(&d.join("log"), &hex::encode(PCR), true, None, None, |r| {
        dev_box_config(&d, r)
    });
    std::fs::write(d.join("box-config.json"), &bc).unwrap();
    let port = serve(n);
    let (code, out) = run(&d, &root, port, Some(&d.join("box-config.json")));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("REFUSED: attestation root") && out.contains("box config refused"),
        "{out}"
    );
    assert!(!out.contains("box OK") && !out.contains("NOT AWS"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_watchers_live_box_other_release_exits_1() {
    let d = tmp("pcr");
    let root = mirror(&d.join("log"), &"7b".repeat(48));
    let port = serve(nsm(&d));
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("REFUSED"), "{out}");
    assert!(!out.contains("box OK"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_71_193_without_box_config_the_aws_root_refuses_a_dev_root_box_exits_1() {
    let d = tmp("nolocal");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let port = serve(nsm(&d));
    // No --box-config: the AWS root; the throwaway root never chains to it.
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("REFUSED: box attestation"), "{out}");
    assert!(!out.contains("box OK") && !out.contains("NOT AWS"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_71_193_box_config_must_be_the_activated_releases() {
    let d = tmp("bind");
    let _ = nsm(&d);
    let cfg = d.join("box-config.json");
    // PERMANENT NEGATIVE (signing-box #4): a box release naming no config (the earlier
    // shape, bindable as "names no box_config_sha256" before #4) is itself refused past the
    // ceiling, so the log activates nothing and nothing can be bound.
    let root = mirror_bare(&d.join("log"), &hex::encode(PCR));
    std::fs::write(&cfg, aws_box_config(&root)).unwrap();
    let (code, out) = run(&d, &root, 1, Some(&cfg));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("past this log's ceiling") && !out.contains("box OK"),
        "{out}"
    );
    std::fs::remove_dir_all(d.join("log")).unwrap();
    // The same log with the fields, naming a config the box does not run: refused, by hash.
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    std::fs::write(&cfg, aws_box_config(&root)).unwrap();
    let (code, out) = run(&d, &root, 1, Some(&cfg));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("is not any activated release's box_config_sha256"),
        "{out}"
    );
    // A release naming other bytes: refused, naming both hashes.
    std::fs::remove_dir_all(d.join("log")).unwrap();
    let (root, named) = mirror_cfg(&d.join("log"), &hex::encode(PCR), true, None, None, |r| {
        let mut v: serde_json::Value = serde_json::from_slice(&aws_box_config(r)).unwrap();
        v["aws"]["region"] = "eu-west-1".into();
        serde_json::to_vec(&v).unwrap()
    });
    let ours = aws_box_config(&root);
    std::fs::write(&cfg, &ours).unwrap();
    let (code, out) = run(&d, &root, 1, Some(&cfg));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("is not any activated release's box_config_sha256")
            && out.contains(&Hash32::of(&ours).0)
            && out.contains(&Hash32::of(&named).0),
        "{out}"
    );
    // A missing file or a directory cannot be read: inconclusive, exit 2 (not a refusal).
    for p in [d.join("missing.json"), d.clone()] {
        let (code, out) = run(&d, &root, 1, Some(&p));
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("ERROR: attestation root"), "{out}");
    }
    // No activation at all.
    std::fs::remove_dir_all(d.join("log")).unwrap();
    let (root, bc) = mirror_cfg(
        &d.join("log"),
        &hex::encode(PCR),
        false,
        None,
        None,
        aws_box_config,
    );
    std::fs::write(&cfg, &bc).unwrap();
    let (code, out) = run(&d, &root, 1, Some(&cfg));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("allows no box version"), "{out}");
    assert!(!out.contains("box OK"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_watchers_live_box_unreachable_exits_1() {
    let d = tmp("down");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("REFUSED: live box"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify release --pcr0-allow-out` ----------

/// `verify release --pcr0-allow-out out --box-config d/box-config.json` (the list names
/// the attestation root of the activated release's signed box config; `mirror13_aws` writes it).
fn allow_out(d: &Path, root: &str, out: &Path) -> (i32, String) {
    allow_out_cfg(d, root, out, Some(&d.join("box-config.json")))
}

fn allow_out_cfg(d: &Path, root: &str, out: &Path, cfg: Option<&Path>) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_caphub"));
    c.args(["verify", "release", "--mirror"])
        .arg(d.join("log"))
        .args(["--trust-root", root, "--pcr0-allow-out"])
        .arg(out);
    if let Some(p) = cfg {
        c.arg("--box-config").arg(p);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn spec_formats_31_pcr0_allow_list_written_as_canonical_json() {
    let d = tmp("allow");
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
    let out = d.join("pcr0-allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 0, "{err}");
    let bytes = std::fs::read(&out).unwrap();
    let list = pb_formats::releaselog::parse_pcr0_allow_list_v2(&bytes).unwrap();
    assert_eq!(
        canonical_bytes(&list).unwrap(),
        bytes,
        "file must be canonical JSON"
    );
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].pcr0, hex::encode(PCR));
    assert_eq!(list.entries[0].activation_seq, 4);
    assert_eq!(list.log_seq, 4);
    // the list names the bound config's root, here the AWS Nitro root.
    assert_eq!(
        list.attestation_root_sha256.0,
        caphub_verify::attestation::AWS_NITRO_ROOT_G1_SHA256
    );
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
fn spec_formats_71_193_pcr0_allow_list_root_only_from_the_bound_box_config() {
    // Every refusal leaves the old list byte for byte. The list never names a root that the
    // activated release's signed box config does not.
    let keep = |out: &Path| assert_eq!(std::fs::read(out).unwrap(), b"previous list");
    let d = tmp("allow-root");
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
    let out = d.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    // 1. No --box-config: a usage error (clap `requires`), nothing written.
    let (code, err) = allow_out_cfg(&d, &root, &out, None);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--box-config"), "{err}");
    keep(&out);
    // 2. A config the activated release does not name (one byte more): refused.
    let mut other = std::fs::read(d.join("box-config.json")).unwrap();
    other.push(b' ');
    std::fs::write(d.join("other.json"), &other).unwrap();
    let (code, err) = allow_out_cfg(&d, &root, &out, Some(&d.join("other.json")));
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("REFUSED: attestation root"), "{err}");
    assert!(
        err.contains("is not any activated release's box_config_sha256"),
        "{err}"
    );
    keep(&out);
    // 3. A missing config file: inconclusive (exit 2), never a list.
    let (code, err) = allow_out_cfg(&d, &root, &out, Some(&d.join("no-such.json")));
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("ERROR: attestation root"), "{err}");
    keep(&out);
    std::fs::remove_dir_all(d).unwrap();

    // 4. A box release naming no config never activates: nothing can be bound.
    let e = tmp("allow-root-earlier");
    let root = mirror_bare(&e.join("log"), &hex::encode(PCR));
    std::fs::write(e.join("box-config.json"), aws_box_config(&root)).unwrap();
    let out = e.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    let (code, err) = allow_out(&e, &root, &out);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("no activated box release"), "{err}");
    keep(&out);
    std::fs::remove_dir_all(e).unwrap();

    // 5. The activated release names a config with a non-AWS root: refused off the dev-only log
    //    (a test log never is), so no list names that root.
    let g = tmp("allow-root-dev");
    let _ = nsm(&g);
    let (root, bc) = mirror_cfg(&g.join("log"), &hex::encode(PCR), true, None, None, |r| {
        dev_box_config(&g, r)
    });
    std::fs::write(g.join("box-config.json"), &bc).unwrap();
    let out = g.join("pcr0-allow.json");
    std::fs::write(&out, b"previous list").unwrap();
    let (code, err) = allow_out(&g, &root, &out);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("REFUSED: attestation root"), "{err}");
    assert!(!err.contains("NOT AWS"), "{err}");
    keep(&out);
    std::fs::remove_dir_all(g).unwrap();
}

#[test]
fn spec_formats_31_verify_failure_leaves_the_old_allow_list() {
    let d = tmp("allow-fail");
    let _ = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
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
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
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
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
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
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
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
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        Some(T_ACTIVATED + DAY),
        None,
        false,
        0,
    );
    let out = d.join("pcr0-allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 0, "{err}");
    let list =
        pb_formats::releaselog::parse_pcr0_allow_list_v2(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(list.log_seq, 5);
    assert!(list.entries.is_empty(), "{:?}", list.entries);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_allow_list_is_written_when_the_log_verifies_with_alarms_exit_3() {
    let d = tmp("allow-alarm");
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
    // A delete marker at the next key: an alarm, not a verification failure.
    let idx = d.join("log/index.json");
    let mut rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&idx).unwrap()).unwrap();
    rows.push(serde_json::json!({"key": "entries/000000000005.json", "stored_at": T0 + 30 * DAY, "is_delete_marker": true}));
    std::fs::write(&idx, serde_json::to_vec(&rows).unwrap()).unwrap();
    let out = d.join("pcr0-allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 3, "{err}");
    let list =
        pb_formats::releaselog::parse_pcr0_allow_list_v2(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(list.entries.len(), 1);
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify box`: every failure path is non-zero ----------

#[test]
fn spec_watchers_live_box_cli_cannot_run_exits_2_refusals_exit_1() {
    let d = tmp("box-codes");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let _ = nsm(&d);
    // Could not run: bad trust root syntax, missing mirror.
    assert_eq!(run(&d, "not-hex", 1, None).0, 2);
    let gone = tmp("box-codes-gone");
    std::fs::remove_dir_all(&gone).unwrap();
    assert_eq!(run(&gone, &root, 1, None).0, 2);
    // Refused: the pinned trust root is not in the log (also with a box config).
    assert_eq!(run(&d, &"ab".repeat(32), 1, None).0, 1);
    std::fs::write(d.join("box-config.json"), dev_box_config(&d, &root)).unwrap();
    assert_eq!(
        run(&d, &"ab".repeat(32), 1, Some(&d.join("box-config.json"))).0,
        1
    );
    // A box config that is not JSON is never bound (a log of earlier releases: refused before parsing).
    std::fs::write(d.join("junk.json"), b"not a config").unwrap();
    assert_eq!(run(&d, &root, 1, Some(&d.join("junk.json"))).0, 1);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_watchers_live_box_no_activated_release_exits_1() {
    let d = tmp("box-noact");
    let root = mirror_with(&d.join("log"), &hex::encode(PCR), false, None);
    let port = serve(nsm(&d));
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("REFUSED"), "{out}");
    assert!(!out.contains("box OK"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_watchers_live_box_non_200_answer_exits_1() {
    let d = tmp("box-500");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let port = serve_status(nsm(&d), "503 Service Unavailable");
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("REFUSED: live box") && out.contains("503"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify file` (pins) ----------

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

/// A throwaway dev root at `d/root.pem`; its box config at `d/box-config.json`; a mirror whose
/// activated release names that config (PCR switched off at `off_at` if given); a stored
/// attestation pinning a fresh record key at `d/att.json`; box-signed files of each kind at
/// `d/<kind>.json`.
fn file_setup(name: &str, pcr_hex: &str, off_at: Option<i64>) -> (PathBuf, String) {
    let d = tmp(name);
    let n = nsm(&d);
    let (root, bc) = mirror_cfg(&d.join("log"), pcr_hex, true, off_at, None, |r| {
        dev_box_config(&d, r)
    });
    std::fs::write(d.join("box-config.json"), &bc).unwrap();
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let resp = n.response_with(
        &[1u8; 32],
        &Hash32::of(b"tls"),
        T_ACTIVATED as u64,
        k.public_key().as_ref(),
    );
    std::fs::write(d.join("att.json"), serde_json::to_vec(&resp).unwrap()).unwrap();
    let rb: serde_json::Value = serde_json::from_str(RULEBOOK).unwrap();
    let rb_file =
        serde_json::json!({"rulebook": rb["object"], "approvals": [], "box_signature": null})
            .to_string();
    for (kind, bytes) in [
        (
            "identity",
            box_sign::<pb_formats::identity::IdentityRecordFile>(&k, IDENTITY),
        ),
        ("key", box_sign::<pb_formats::keys::KeyRecordFile>(&k, KEY)),
        (
            "rule-book",
            box_sign::<pb_formats::rulebook::RuleBookFile>(&k, &rb_file),
        ),
    ] {
        std::fs::write(d.join(format!("{kind}.json")), bytes).unwrap();
    }
    (d, root)
}

struct FileRun<'a> {
    d: &'a Path,
    root: &'a str,
    kind: &'a str,
    file: PathBuf,
    att: PathBuf,
    box_config: Option<PathBuf>,
    stored_at: i64,
}

impl<'a> FileRun<'a> {
    fn new(d: &'a Path, root: &'a str, kind: &'a str) -> Self {
        FileRun {
            d,
            root,
            kind,
            file: d.join(format!("{kind}.json")),
            att: d.join("att.json"),
            box_config: None,
            stored_at: T_ACTIVATED + DAY,
        }
    }

    fn run(&self) -> (i32, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_caphub"));
        c.args(["verify", "file", "--kind", self.kind, "--file"])
            .arg(&self.file)
            .arg("--attestation")
            .arg(&self.att)
            .arg("--mirror")
            .arg(self.d.join("log"))
            .args(["--trust-root", self.root])
            .arg(format!("--stored-at={}", self.stored_at));
        if let Some(p) = &self.box_config {
            c.arg("--box-config").arg(p);
        }
        let o = c.output().unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        )
    }
}

#[test]
fn spec_formats_71_193_cli_verify_file_dev_root_config_off_the_devonly_log_exits_1() {
    // The activated release names this config, but its non-AWS root is refused on a non-dev-only
    // log: no kind verifies, whatever its signature.
    let (d, root) = file_setup("file-ok", &hex::encode(PCR), None);
    for kind in ["identity", "key", "rule-book"] {
        let mut r = FileRun::new(&d, &root, kind);
        r.box_config = Some(d.join("box-config.json"));
        let (code, out) = r.run();
        assert_eq!(code, 1, "{kind}: {out}");
        assert!(
            out.contains("REFUSED: attestation root") && out.contains("box config refused"),
            "{kind}: {out}"
        );
        assert!(!out.contains("box signature OK"), "{kind}: {out}");
    }
    // A config the activated release does not name.
    std::fs::write(d.join("other-config.json"), b"{}").unwrap();
    let mut r = FileRun::new(&d, &root, "identity");
    r.box_config = Some(d.join("other-config.json"));
    let (code, out) = r.run();
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("is not any activated release's box_config_sha256"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_71_193_cli_verify_file_without_box_config_the_aws_root_pins_nothing() {
    let (d, root) = file_setup("file-refuse", &hex::encode(PCR), None);
    for kind in ["identity", "key", "rule-book"] {
        let (code, out) = FileRun::new(&d, &root, kind).run();
        assert_eq!(code, 1, "{kind}: {out}");
        assert!(out.contains("no pin from"), "{kind}: {out}");
        assert!(!out.contains("box signature OK"), "{kind}: {out}");
    }
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_29_cli_verify_file_cannot_run_exits_2() {
    let (d, root) = file_setup("file-err", &hex::encode(PCR), None);
    let mut r = FileRun::new(&d, &root, "identity");
    r.file = d.join("missing.json");
    assert_eq!(r.run().0, 2, "missing file");
    let mut r = FileRun::new(&d, &root, "identity");
    r.att = d.join("missing-att.json");
    assert_eq!(r.run().0, 2, "missing attestation");
    std::fs::write(d.join("junk-att.json"), b"{").unwrap();
    let mut r = FileRun::new(&d, &root, "identity");
    r.att = d.join("junk-att.json");
    assert_eq!(r.run().0, 2, "unparseable attestation");
    assert_eq!(
        FileRun::new(&d, "zz", "identity").run().0,
        2,
        "bad trust root"
    );
    let wrong = "ab".repeat(32);
    assert_eq!(
        FileRun::new(&d, &wrong, "identity").run().0,
        1,
        "trust root not in the log"
    );
    let gone = d.join("gone");
    std::fs::create_dir(&gone).unwrap();
    let mut r = FileRun::new(&gone, &root, "identity");
    r.file = d.join("identity.json");
    r.att = d.join("att.json");
    assert_eq!(r.run().0, 2, "missing mirror");
    assert_eq!(
        FileRun::new(&d, &root, "statement").run().0,
        2,
        "unknown --kind"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_live_box_running_a_switched_off_version_exits_1() {
    // The box attests the activated PCR0, but that version was switched off afterwards.
    let d = tmp("box-off");
    let root = mirror_with(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        Some(T_ACTIVATED + DAY),
    );
    let port = serve(nsm(&d));
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out}");
    assert!(!out.contains("box OK"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- the allow-list across a rollback (the live accept path needs the AWS root) ----------

#[test]
fn spec_formats_31_rolled_back_older_version_stays_on_the_allow_list() {
    // PCR was activated, then a newer version 7b.. was activated; the box still runs PCR.
    let d = tmp("box-rollback");
    let newer = "7b".repeat(48);
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        Some(&newer),
        false,
        0,
    );
    let out_list = d.join("allow.json");
    assert_eq!(allow_out(&d, &root, &out_list).0, 0);
    let list = pb_formats::releaselog::parse_pcr0_allow_list_v2(&std::fs::read(&out_list).unwrap())
        .unwrap();
    assert_eq!(list.entries.len(), 2, "both versions allowed");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_31_live_box_rolled_back_to_a_switched_off_version_exits_1() {
    let d = tmp("box-rollback-off");
    let newer = "7b".repeat(48);
    let root = mirror_full(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        Some(T_ACTIVATED + DAY),
        Some(&newer),
    );
    let port = serve(nsm(&d));
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("REFUSED"), "{out}");
    assert!(!out.contains("box OK"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- --pcr0-allow-out file mode, symlinked objects ----------

#[test]
fn spec_formats_31_pcr0_allow_list_is_mode_0644_and_replaces_the_old_file() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("allow-mode");
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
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
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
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

#[test]
fn spec_formats_34_3_cli_verify_file_stored_at_not_positive_exits_2() {
    let (d, root) = file_setup("file-storedat", &hex::encode(PCR), None);
    for t in [0, -1, i64::MIN] {
        let mut r = FileRun::new(&d, &root, "identity");
        r.stored_at = t;
        let (code, out) = r.run();
        assert_eq!(code, 2, "stored_at {t}: {out}");
    }
    // The positive cases (before-activation refusal, a pass just after) need a pin, which a
    // throwaway root never gives through the CLI; caphub-verify's boxfile tests own them.
    std::fs::remove_dir_all(d).unwrap();
}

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
fn spec_cli_output_file_with_escape_in_unknown_field_is_cleaned() {
    let (d, root) = file_setup("file-esc", &hex::encode(PCR), None);
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("identity.json")).unwrap()).unwrap();
    let evil = format!("\x1b]0;pwned\x07\x1b[2J{}", "A".repeat(2000));
    v[evil.as_str()] = 1.into();
    std::fs::write(d.join("evil.json"), serde_json::to_vec(&v).unwrap()).unwrap();
    let mut r = FileRun::new(&d, &root, "identity");
    r.file = d.join("evil.json");
    let (code, out) = r.run();
    assert_eq!(code, 1, "{out:?}");
    assert!(out.contains("REFUSED"), "{out:?}");
    assert_clean(&out);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_cli_output_box_response_with_escape_is_cleaned() {
    let d = tmp("box-esc");
    let root = mirror(&d.join("log"), &hex::encode(PCR));
    let _ = nsm(&d);
    let port = serve_fn("200 OK", |_, _| {
        format!(
            "{{\"\\u001b]0;pwned\\u0007\\u001b[2J{}\":1}}",
            "B".repeat(2000)
        )
        .into_bytes()
    });
    let (code, out) = run(&d, &root, port, None);
    assert_eq!(code, 1, "{out:?}");
    assert!(out.contains("REFUSED: live box"), "{out:?}");
    assert_clean(&out);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_cli_output_mirror_key_with_escape_is_cleaned() {
    let d = tmp("mirror-esc");
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        None,
        None,
        false,
        0,
    );
    let idx = d.join("log/index.json");
    let mut rows: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&idx).unwrap()).unwrap();
    rows.push(serde_json::json!({"key": "entries/\u{1b}[2J\u{1b}]0;x\u{7}.txt", "stored_at": 1}));
    std::fs::write(&idx, serde_json::to_vec(&rows).unwrap()).unwrap();
    let (code, err) = allow_out(&d, &root, &d.join("allow.json"));
    // An odd key name is ignored: never read, never printed raw.
    assert_eq!(code, 0, "{err:?}");
    assert_clean(&err);
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify cert` (SPEC Watchers: keys-page certificate) ----------

/// A TLS certificate whose SPKI an attestation under a throwaway root binds; the box config naming
/// that root at `d/box-config.json`, named by the activated release.
fn cert_case(name: &str) -> (PathBuf, String) {
    let d = tmp(name);
    let n = nsm(&d);
    let (root, bc) = mirror_cfg(&d.join("log"), &hex::encode(PCR), true, None, None, |r| {
        dev_box_config(&d, r)
    });
    std::fs::write(d.join("box-config.json"), &bc).unwrap();
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let good = issued_in(2027, vec!["keys.capcore.dev".to_string()])
        .self_signed(&kp)
        .unwrap();
    let spki = caphub_verify::live::spki_sha256(good.der()).unwrap();
    std::fs::write(
        d.join("att.json"),
        serde_json::to_vec(&n.response(&[1u8; 32], &spki)).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(d.join("ct")).unwrap();
    std::fs::write(d.join("ct/good.der"), good.der()).unwrap();
    (d, root)
}

fn run_cert_with(d: &Path, root: &str, box_config: Option<&Path>) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_caphub"));
    c.args([
        "verify",
        "cert",
        "--host",
        "keys.capcore.dev",
        "--attestation",
    ])
    .arg(d.join("att.json"))
    .arg("--mirror")
    .arg(d.join("log"))
    .args(["--trust-root", root, "--ct-dir"])
    .arg(d.join("ct"));
    if let Some(p) = box_config {
        c.arg("--box-config").arg(p);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

fn run_cert(d: &Path, root: &str) -> (i32, String) {
    run_cert_with(d, root, None)
}

#[test]
fn spec_formats_71_193_cert_dev_root_config_off_the_devonly_log_exits_1() {
    let (d, root) = cert_case("cert-ok");
    let (code, out) = run_cert_with(&d, &root, Some(&d.join("box-config.json")));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("REFUSED: attestation root") && out.contains("box config refused"),
        "{out}"
    );
    assert!(!out.contains("checked against"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_watchers_cert_without_attested_key_cannot_judge_exits_2() {
    let (d, root) = cert_case("cert-noatt");
    // The release log activates another version: the attestation's box version is not allowed.
    let other_root = mirror(&d.join("log2"), &"7b".repeat(48));
    let _ = root;
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args([
            "verify",
            "cert",
            "--host",
            "keys.capcore.dev",
            "--attestation",
        ])
        .arg(d.join("att.json"))
        .arg("--mirror")
        .arg(d.join("log2"))
        .args(["--trust-root", &other_root, "--ct-dir"])
        .arg(d.join("ct"))
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_watchers_cert_bad_host_name_exits_2() {
    let (d, root) = cert_case("cert-badhost");
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args([
            "verify",
            "cert",
            "--host",
            "keys.capcore.dev&q=x",
            "--attestation",
        ])
        .arg(d.join("att.json"))
        .arg("--mirror")
        .arg(d.join("log"))
        .args(["--trust-root", &root, "--ct-dir"])
        .arg(d.join("ct"))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_watchers_cert_review_empty_or_unexpected_sources_cannot_pass() {
    // Empty directory: nothing logged means we did not look (exit 2, never 0).
    let (d, root) = cert_case("cert-empty");
    std::fs::remove_file(d.join("ct/good.der")).unwrap();
    assert_eq!(run_cert(&d, &root).0, 2);
    // A file of another type is an error, never silently skipped.
    std::fs::write(d.join("ct/rogue.txt"), b"x").unwrap();
    assert_eq!(run_cert(&d, &root).0, 2);
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- `verify rebuild` end to end ----------

fn build_manifest(root: &str, pcr_hex: &str) -> serde_json::Value {
    serde_json::json!({
        "v": 1, "image": "box", "log": "prod", "commit": REL_COMMIT,
        "trust_root_sha256": Hash32::of(format!("{root}\n").as_bytes()).0,
        "input_fingerprint": Hash32::of(b"inputs").0,
        "docker_image_id": rel_digest(),
        "pcrs": {"pcr0": pcr_hex, "pcr1": pcr_hex, "pcr2": pcr_hex},
        "tools": [{"name": "nitro-cli", "version": "x", "sha256": Hash32::of(b"t").0}],
        // (bound by PCR0; not compared by verify rebuild).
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
    let root = mirror13_aws(
        &d.join("log"),
        &hex::encode(PCR),
        true,
        Some(T_ACTIVATED + DAY), // the last entry: without it the release is still activated
        None,
        false,
        0,
    );
    let out = d.join("allow.json");
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 0, "{err}");
    let written = std::fs::read(&out).unwrap();
    // A v1 list (no root) written by an earlier caphub is checked too: newer, it stays; not newer,
    // it is replaced by v2 without an alarm.
    let v2 = pb_formats::releaselog::parse_pcr0_allow_list_v2(&written).unwrap();
    let v1 = |log_seq: u64| {
        canonical_bytes(&pb_formats::releaselog::Pcr0AllowList {
            v: 1,
            log_id: v2.log_id.clone(),
            log_seq,
            log_head_hash: v2.log_head_hash.clone(),
            entries: v2.entries.clone(),
        })
        .unwrap()
    };
    let newer = v1(v2.log_seq + 1);
    std::fs::write(&out, &newer).unwrap();
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("would go back from log seq"), "{err}");
    assert_eq!(std::fs::read(&out).unwrap(), newer);
    std::fs::write(&out, v1(v2.log_seq)).unwrap();
    let (code, err) = allow_out(&d, &root, &out);
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(&out).unwrap(), written, "v1 replaced by v2");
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

/// Certificate parameters issued at `y`-01-01 (judges a certificate by notBefore).
fn issued_in(y: i32, names: Vec<String>) -> rcgen::CertificateParams {
    let mut p = rcgen::CertificateParams::new(names).unwrap();
    p.not_before = rcgen::date_time_ymd(y, 1, 1);
    p.not_after = rcgen::date_time_ymd(2030, 1, 1);
    p
}

#[test]
fn spec_formats_71_pcr0_allow_list_written_despite_alarms_so_off_switches_propagate() {
    // A historical high-severity alarm (an equivocation) must never freeze the allow-list: the
    // off switch after it still reaches pb-ledger. The list is written whenever the chain
    // validates, except when it would go back.
    let d = tmp("allow-equiv-off");
    let pcr = hex::encode(PCR);
    let root = mirror13_aws(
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
    let root = mirror13_aws(&d.join("log"), &pcr, true, None, None, false, 1);
    let (code, err) = allow_out(&d, &root, &d.join("allow.json"));
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("signed entry refused"), "{err}");
    let e = tmp("signed-refused-replays");
    let root = mirror13_aws(&e.join("log"), &pcr, true, None, None, false, 3);
    let (code, err) = allow_out(&e, &root, &e.join("allow.json"));
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("replayed signed entry refused"), "{err}");
    for x in [d, e] {
        std::fs::remove_dir_all(x).unwrap();
    }
}

// ---------- a genuine log entry this build cannot read ----------

#[test]
fn a_log_this_caphub_is_too_old_to_read_has_its_own_exit_code_and_writes_no_allow_list() {
    for signers in [["engineer-1", "engineer-2"], ["manager-1", "manager-2"]] {
        let d = tmp("too-old");
        let root = mirror_later_format(&d.join("log"), &signers);
        std::fs::write(d.join("box-config.json"), aws_box_config(&root)).unwrap();
        let out = d.join("allow.json");
        std::fs::write(&out, b"previous list").unwrap();
        let (code, err) = allow_out(&d, &root, &out);
        assert_eq!(code, 6, "{err}");
        assert!(err.contains("STOP: release log: reader too old: "), "{err}");
        assert!(err.contains("seq 2"), "{err}");
        assert_eq!(std::fs::read(&out).unwrap(), b"previous list");
        // Every check that needs the log ends the same way, never as a pass or "could not run".
        assert_eq!(run(&d, &root, 1, None).0, 6);
        std::fs::remove_dir_all(d).unwrap();
    }
}

#[test]
fn an_unreadable_entry_signed_by_one_key_is_an_alarm_exit_3_never_a_no_op() {
    for (signers, want) in [
        (&["engineer-1"][..], 3),
        (&["engineer-1", "manager-1"], 3),
        (&[], 5), // unsigned: junk anyone can write
    ] {
        let d = tmp("one-key");
        let root = mirror_later_format(&d.join("log"), signers);
        let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
            .args(["verify", "release", "--mirror"])
            .arg(d.join("log"))
            .args(["--trust-root", &root])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(want), "{signers:?}: {err}");
        assert_eq!(err.contains("signed by a key in force"), want == 3, "{err}");
        std::fs::remove_dir_all(d).unwrap();
    }
}
