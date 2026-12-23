//! `caphub verify stream --dir` end to end: an honest download verifies with exit 3
//! here, because the only root key available to a test is `--root-key-pin-file` (always
//! a gap); exit 4 (only chain-dependent checks left) needs a root key built into the release, and
//! this build has none (`--env` exits 2). The on-chain anchor is never read: no exit 0.
//! Faults exit 1; an unusable download or invocation exits 2.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use base64::Engine;
use caphub_verify::ledger::boxevent::{box_event_id, format_time_ms};
use caphub_verify::ledger::core::*;
use caphub_verify::ledger::jcs;
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32};
use pb_formats::ledger::{EpochRoot, EpochRootStatement, LedgerRootKeyPin, ROOT_SIGNING_PREFIX};
use serde_json::{json, Value};
use sha2::Digest;

const P: Profile = Profile::V49;
const TAG_KEY: [u8; 32] = [7; 32];
const TENANT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const STREAM: &str = "tenant:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn ev(ty: &str, payload: Value) -> Value {
    json!({"v": 1, "event_id": "01K5P7ZJQ1KJ8S7GJNVV7T2X3A", "stream": STREAM, "type": ty,
           "occurred_at": "2026-12-07T20:00:00.000Z", "recorded_at": "2026-12-07T20:00:00.001Z",
           "actor": {"kind": "service", "key_id": "ledger"}, "source": "executed", "refs": {}, "payload": payload})
}

/// The box.record event pb-ledger writes for `record` in STREAM (b, c): payload
/// exactly {record, record_hash = hex SHA-256 of the canonical record}, occurred_at = record.at,
/// event_id = the keyed box event id, actor = {kind: service, key_id: record.record_key_id}.
fn box_ev(record: &Value) -> Value {
    let canonical = jcs::canonicalize(record.to_string().as_bytes()).unwrap();
    let hash = hex::encode(sha2::Sha256::digest(&canonical));
    let at = record["at"].as_i64().unwrap();
    let mut e = ev("box.record", json!({"record": record, "record_hash": hash}));
    e["occurred_at"] = json!(format_time_ms(at).unwrap());
    e["event_id"] = json!(box_event_id(at as u64, STREAM, &hash));
    if let Some(k) = record.get("record_key_id") {
        e["actor"] = json!({"kind": "service", "key_id": k});
    }
    e
}

fn tag_key_ev() -> Value {
    ev(
        "ledger.tag_key_committed",
        json!({"c": hex::encode(tag_key_commitment(&P, STREAM, &TAG_KEY)), "key_version": 1}),
    )
}

/// Writes an honest download of a 3-record stream, all in epoch 1, plus the root-key pin.
fn write_download(d: &Path, key: &PqdsaKeyPair) {
    write_download_of(
        d,
        key,
        &[
            tag_key_ev(),
            ev("rulebook.version", json!({"n": 2})),
            ev("rulebook.version", json!({"n": 3})),
        ],
    );
}

/// As `write_download`, for `events` (at least 2, at most 256) as seq 1.., all in epoch 1.
fn write_download_of(d: &Path, key: &PqdsaKeyPair, events: &[Value]) {
    for sub in ["pages", "roots", "leafsets"] {
        std::fs::create_dir_all(d.join(sub)).unwrap();
    }
    let head = events.len();
    let mut prev = [0u8; 32];
    let mut recs = Vec::new();
    let mut pairs = Vec::new();
    for (i, e) in events.iter().enumerate() {
        let seq = i as u64 + 1;
        let salt = [seq as u8; 32];
        let ej = jcs::canonicalize(serde_json::to_string(e).unwrap().as_bytes()).unwrap();
        let t = tag(&TAG_KEY, seq);
        let l = leaf(&P, &t, &commitment(&salt, &ej, seq, &prev));
        pairs.push((t, l));
        recs.push((e.clone(), ej, seq, prev, salt, t, l));
        prev = l;
    }
    let k = pad_key(b"padding", 1);
    for i in 0..(256 - head as u32) {
        pairs.push(pad_pair(&P, &k, i));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut file = b"LSET".to_vec();
    file.push(1);
    file.extend(1u64.to_be_bytes());
    file.extend(256u32.to_be_bytes());
    file.extend(300u32.to_be_bytes());
    file.push(1);
    file.extend(256u32.to_be_bytes());
    for (t, l) in &pairs {
        file.extend(t);
        file.extend(l);
    }
    std::fs::write(d.join("leafsets/1.lset"), &file).unwrap();
    let root = merkle_root(&pairs.iter().map(|p| p.1).collect::<Vec<_>>()).unwrap();
    let served: Vec<Value> = recs
        .iter()
        .map(|(e, ej, seq, prev, salt, t, l)| {
            json!({"event": e, "event_jcs_b64u": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ej), "seq": seq,
                   "prev": format!("0x{}", hex::encode(prev)), "salt": base64::engine::general_purpose::STANDARD.encode(salt),
                   "tag": format!("0x{}", hex::encode(t)), "leaf": format!("0x{}", hex::encode(l)), "epoch": 1,
                   "index": pairs.iter().position(|p| p.0 == *t).unwrap()})
        })
        .collect();
    // Two overlapping pages, written out of order.
    std::fs::write(
        d.join("pages/b.json"),
        serde_json::to_vec(
            &json!({"stream": STREAM, "head": head, "records": served[1..].to_vec()}),
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        d.join("pages/a.json"),
        serde_json::to_vec(
            &json!({"stream": STREAM, "head": head, "records": served[..2].to_vec()}),
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        d.join("tag-key.json"),
        serde_json::to_vec(
            &json!({"stream": STREAM, "tag_key": format!("0x{}", hex::encode(TAG_KEY))}),
        )
        .unwrap(),
    )
    .unwrap();
    let pk = key.public_key().as_ref().to_vec();
    let s = EpochRootStatement {
        v: 1,
        log_id: "pb-ledger-dev".into(),
        epoch: 1,
        epoch_root: Hash32(hex::encode(root)),
        anchor_hash: Hash32(hex::encode(anchor_hash(&[0; 32], &root, 1, 256))),
        leaf_count: 256,
        leaf_set_hash: Hash32(hex::encode(sha2::Sha256::digest(&file))),
        closed_at: 1,
        root_key_id: Hash32::of(&pk),
    };
    let mut sig = vec![0u8; 3309];
    let n = key
        .sign(
            &[ROOT_SIGNING_PREFIX, &canonical_bytes(&s).unwrap()].concat(),
            &mut sig,
        )
        .unwrap();
    sig.truncate(n);
    std::fs::write(
        d.join("roots/1.root.json"),
        serde_json::to_vec(&EpochRoot {
            statement: s,
            sig: B64u::encode(&sig),
        })
        .unwrap(),
    )
    .unwrap();
    let pin = LedgerRootKeyPin {
        v: 1,
        log_id: "pb-ledger-dev".into(),
        keys: vec![pb_formats::ledger::LedgerRootKey {
            from_epoch: 1,
            root_key_id: Hash32::of(&pk),
            public_key: B64u::encode(&pk),
            kms_key_arn: "arn".into(),
        }],
    };
    // l.538: canonical LedgerRootKeyPin bytes plus exactly one "\n".
    let mut pin_file = pb_formats::canonical::canonical_bytes(&pin).unwrap();
    pin_file.push(b'\n');
    std::fs::write(d.join("pin.json"), pin_file).unwrap();
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-stream-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs `caphub verify stream` on `d` with `args` after `--dir <d>`. No invocation may exit 0
/// while the on-chain anchor is not read, so every run here asserts it.
fn run_args(d: &Path, args: &[&str], box_config: Option<&Path>) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_caphub"));
    c.args(["verify", "stream", "--dir"]).arg(d).args(args);
    if let Some(p) = box_config {
        c.arg("--box-config").arg(p);
    }
    let o = c.output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    let code = o.status.code().unwrap();
    assert_ne!(code, 0, "verify stream must never pass: {out}");
    (code, out)
}

/// The expected stream with the root-key pin file.
fn run(d: &Path, pin: &Path) -> (i32, String) {
    run_args(
        d,
        &[
            "--stream",
            STREAM,
            "--root-key-pin-file",
            pin.to_str().unwrap(),
        ],
        None,
    )
}

/// The summary line for `n` records, `a` of them in `e` epochs with verified roots (R1 wording:
/// never "anchored" before the chain is read).
fn summary(n: usize, a: usize, e: usize) -> String {
    format!(
        "{n} record(s) chain-consistent; {a} in {e} epoch(s) with signed roots verified and \
         inclusion proven; chain anchoring NOT checked"
    )
}

/// Lines of the form "NOT CHECKED: …" (gaps other than the chain's).
fn plain_gaps(out: &str) -> Vec<&str> {
    out.lines()
        .filter(|l| l.starts_with("NOT CHECKED: "))
        .collect()
}

#[test]
fn spec_formats_49_cli_honest_download_verifies_but_never_claims_the_chain() {
    let d = tmp("ok");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    let (code, out) = run(&d, &d.join("pin.json"));
    // The pin file is always a gap, so 3, not 4.
    assert_eq!(code, 3, "{out}");
    assert!(out.contains(&summary(3, 3, 1)), "{out}");
    assert!(!out.contains("anchored in"), "{out}");
    assert!(
        out.contains("NOT CHECKED (needs the chain): on-chain anchor"),
        "{out}"
    );
    assert!(
        out.contains(
            "NOT CHECKED (needs the chain): completeness after epoch 1 (the latest epoch comes from the chain)"
        ),
        "{out}"
    );
    // R1/R2: the only gap that is not the chain's is the pin file; with a built-in root key this
    // download would be exactly the exit-4 case (not reachable end to end until one is built in).
    assert_eq!(
        plain_gaps(&out),
        vec![format!(
            "NOT CHECKED: ledger root key read from {}, not the key built into this release",
            d.join("pin.json").display()
        )],
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_cli_faults_exit_1() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    // A root signed by another key than the pinned one.
    let d = tmp("forged");
    write_download(&d, &key);
    let other = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let o = tmp("forged-other");
    write_download(&o, &other);
    std::fs::copy(o.join("roots/1.root.json"), d.join("roots/1.root.json")).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    // A tampered record.
    let t = tmp("tampered");
    write_download(&t, &key);
    let p = t.join("pages/b.json");
    let s = std::fs::read_to_string(&p)
        .unwrap()
        .replace("\"n\":3", "\"n\":4");
    std::fs::write(&p, s).unwrap();
    assert_eq!(run(&t, &t.join("pin.json")).0, 1);
    for x in [d, o, t] {
        std::fs::remove_dir_all(x).unwrap();
    }
}

#[test]
fn spec_formats_49_10_missing_root_is_not_available_never_passed() {
    let d = tmp("noroot");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    std::fs::remove_file(d.join("roots/1.root.json")).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("epoch 1: root authenticity not available"),
        "{out}"
    );
    assert!(
        out.contains("0 epoch(s) with signed roots verified"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_cli_unusable_download_exits_2() {
    let d = tmp("broken");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    std::fs::remove_file(d.join("tag-key.json")).unwrap();
    assert_eq!(run(&d, &d.join("pin.json")).0, 2);
    assert_eq!(run(&d, &d.join("no-such-pin.json")).0, 2);
    std::fs::remove_dir_all(d).unwrap();
}

/// l.538: the pin file is the canonical bytes plus exactly one "\n". The written file is
/// accepted (anchor); without its newline, with two, with CRLF or with a space it is refused,
/// exit 2, saying why.
#[test]
fn formats_l538_pin_file_bytes_are_exact() {
    let d = tmp("pinbytes");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    let good = std::fs::read(d.join("pin.json")).unwrap();
    // Exit 3 = verified with the dev-only file pin reported as a gap (this file's header).
    assert_eq!(
        run(&d, &d.join("pin.json")).0,
        3,
        "the exact file is accepted"
    );
    let body = &good[..good.len() - 1];
    let spaced = String::from_utf8(body.to_vec())
        .unwrap()
        .replacen(':', ": ", 1);
    for (why, bytes) in [
        ("no trailing newline", body.to_vec()),
        ("more than one trailing newline", [body, b"\n\n"].concat()),
        ("CRLF", [body, b"\r\n"].concat()),
        (
            "not the canonical bytes",
            [spaced.as_bytes(), b"\n"].concat(),
        ),
    ] {
        let p = d.join("bad-pin.json");
        std::fs::write(&p, &bytes).unwrap();
        let (code, out) = run(&d, &p);
        assert_eq!(code, 2, "{why}: {out}");
        assert!(out.contains(why), "{why}: {out}");
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// Re-signs `roots/1.root.json` after `edit`, written to `roots/<to>`.
fn resign(d: &Path, key: &PqdsaKeyPair, to: &str, edit: impl FnOnce(&mut EpochRootStatement)) {
    let mut r: EpochRoot =
        serde_json::from_slice(&std::fs::read(d.join("roots/1.root.json")).unwrap()).unwrap();
    edit(&mut r.statement);
    let mut sig = vec![0u8; 3309];
    let n = key
        .sign(
            &[ROOT_SIGNING_PREFIX, &canonical_bytes(&r.statement).unwrap()].concat(),
            &mut sig,
        )
        .unwrap();
    sig.truncate(n);
    r.sig = B64u::encode(&sig);
    std::fs::write(d.join("roots").join(to), serde_json::to_vec(&r).unwrap()).unwrap();
}

#[test]
fn spec_formats_49_cli_root_file_for_another_epoch_exits_1() {
    let d = tmp("other-epoch");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    // Correctly signed, but its statement is for epoch 2 while filed as epoch 1.
    resign(&d, &key, "1.root.json", |s| s.epoch = 2);
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("root file is for another epoch"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_cli_broken_anchor_chain_exits_1() {
    let d = tmp("chain");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    // Signed, leaf set and inclusion fine, but anchor_hash_1 does not start from zero.
    resign(&d, &key, "1.root.json", |s| {
        s.anchor_hash = Hash32("11".repeat(32));
    });
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("anchor hash does not follow"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_10_missing_leaf_set_or_earlier_roots_are_not_checked() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    // No leaf set for epoch 1: inclusion is not available, never passed.
    let d = tmp("nolset");
    write_download(&d, &key);
    std::fs::remove_file(d.join("leafsets/1.lset")).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("NOT CHECKED: epoch 1: leaf set not available"),
        "{out}"
    );
    assert!(
        out.contains("0 epoch(s) with signed roots verified"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
    // A root for epoch 3 without epoch 2's: the chain is not checked (and says so).
    let d = tmp("gap");
    write_download(&d, &key);
    resign(&d, &key, "3.root.json", |s| s.epoch = 3);
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("NOT CHECKED: anchor-hash chain not checked"),
        "{out}"
    );
    assert!(
        out.contains("1 epoch(s) with signed roots verified"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
    // A forged root for an epoch no record is in is still refused.
    let d = tmp("forged-unused");
    write_download(&d, &key);
    let other = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    resign(&d, &other, "2.root.json", |s| s.epoch = 2);
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_cli_tampered_leaf_set_exits_1() {
    let d = tmp("lset-flip");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    let p = d.join("leafsets/1.lset");
    let mut f = std::fs::read(&p).unwrap();
    *f.last_mut().unwrap() ^= 1;
    std::fs::write(&p, f).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("leaf-set file hash differs"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_cli_pending_records_are_reported_not_passed() {
    let d = tmp("pending");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    // Strip the epoch from every served record: none is in a published epoch yet.
    for f in ["pages/a.json", "pages/b.json"] {
        let p = d.join(f);
        let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        for r in v["records"].as_array_mut().unwrap() {
            r.as_object_mut().unwrap().remove("epoch");
        }
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    }
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("NOT CHECKED: 3 record(s) not yet in a published epoch"),
        "{out}"
    );
    assert!(
        out.contains("0 epoch(s) with signed roots verified"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_cli_profile_flag_and_unusable_inputs() {
    let d = tmp("profile");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    // A current-format download checked with the legacy formulas is refused (the flag really switches).
    let pin = d.join("pin.json");
    let (code, out) = run_args(
        &d,
        &[
            "--stream",
            STREAM,
            "--root-key-pin-file",
            pin.to_str().unwrap(),
            "--legacy-leaf-domain",
            "pb-ledger-leaf",
        ],
        None,
    );
    assert_eq!(code, 1, "{out}");
    // A symlinked page, and a pin that is not a LedgerRootKeyPin.
    std::os::unix::fs::symlink(d.join("pages/a.json"), d.join("pages/c.json")).unwrap();
    assert_eq!(run(&d, &d.join("pin.json")).0, 2);
    std::fs::remove_file(d.join("pages/c.json")).unwrap();
    std::fs::write(d.join("bad-pin.json"), b"{\"v\":1}").unwrap();
    assert_eq!(run(&d, &d.join("bad-pin.json")).0, 2);
    // Withholding: a page head beyond the records served.
    let p = d.join("pages/b.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["head"] = json!(4);
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("beyond the last record served"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

/// Rewrites the records of `pages/<f>` with `edit`.
fn edit_page(d: &Path, f: &str, edit: impl FnOnce(&mut Value)) {
    let p = d.join("pages").join(f);
    let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    edit(&mut v);
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
}

#[test]
fn spec_formats_49_4_anchored_but_unserved_record_is_withheld_exit_1() {
    let d = tmp("withheld");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    // Serve only seqs 1-2 (head 2) while epoch 1's leaf set holds seq 3's tag.
    std::fs::remove_file(d.join("pages/b.json")).unwrap();
    edit_page(&d, "a.json", |v| v["head"] = json!(2));
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("seq 3 is anchored in epoch 1 but was not served")
            && out.contains("download the pages again"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_served_epoch_must_be_the_one_holding_the_tag() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    // Record 3 served under epoch 2 while epoch 1's leaf set holds it.
    let d = tmp("equivocation");
    write_download(&d, &key);
    edit_page(&d, "b.json", |v| v["records"][1]["epoch"] = json!(2));
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("equivocation"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
    // Served as pending while the downloaded epoch already holds its exact leaf: an older page,
    // not a fault, but not counted as anchored either.
    let d = tmp("older-page");
    write_download(&d, &key);
    edit_page(&d, "b.json", |v| {
        v["records"][1].as_object_mut().unwrap().remove("epoch");
    });
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(out.contains(&summary(3, 2, 1)), "{out}");
    assert!(
        out.contains("NOT CHECKED: 1 record(s) not yet in a published epoch"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_tag_in_two_epochs_leaf_sets_is_equivocation() {
    let d = tmp("two-epochs");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    // Epoch 2: the same pairs under header n = 2, correctly signed and chained.
    let mut f = std::fs::read(d.join("leafsets/1.lset")).unwrap();
    f[5..13].copy_from_slice(&2u64.to_be_bytes());
    std::fs::write(d.join("leafsets/2.lset"), &f).unwrap();
    let r1: EpochRoot =
        serde_json::from_slice(&std::fs::read(d.join("roots/1.root.json")).unwrap()).unwrap();
    let a1: H = hex::decode(&r1.statement.anchor_hash.0)
        .unwrap()
        .try_into()
        .unwrap();
    let root: H = hex::decode(&r1.statement.epoch_root.0)
        .unwrap()
        .try_into()
        .unwrap();
    resign(&d, &key, "2.root.json", |s| {
        s.epoch = 2;
        s.leaf_set_hash = Hash32(hex::encode(sha2::Sha256::digest(&f)));
        s.anchor_hash = Hash32(hex::encode(anchor_hash(&a1, &root, 2, 256)));
    });
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("two epochs' leaf sets"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_10_completeness_and_tag_key_gaps_are_named() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let d = tmp("gaps-honest");
    write_download(&d, &key);
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(out.contains(&summary(3, 3, 1)), "{out}");
    assert!(
        out.contains(
            "NOT CHECKED (needs the chain): completeness after epoch 1 (the latest epoch comes from the chain)"
        ),
        "{out}"
    );
    assert!(!out.contains("NOT CHECKED: completeness"), "{out}");
    assert!(!out.contains("tag key not anchored"), "{out}");
    assert!(!out.contains("box record(s)"), "{out}");
    assert!(!out.contains("older formulas"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
    // A root but no leaf set: completeness up to that root is a plain gap naming the epoch, and
    // the tag key's anchoring is unchecked.
    let d = tmp("gaps-nolset");
    write_download(&d, &key);
    std::fs::remove_file(d.join("leafsets/1.lset")).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains(
            "NOT CHECKED: completeness: epoch(s) [1] have no verified root with its leaf set"
        ),
        "{out}"
    );
    assert!(
        out.contains("NOT CHECKED (needs the chain): completeness after epoch 1"),
        "{out}"
    );
    assert!(out.contains("NOT CHECKED: tag key not anchored"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
    // No root at all: nothing is known offline, and no epoch bound is claimed.
    let d = tmp("gaps-noroot");
    write_download(&d, &key);
    std::fs::remove_file(d.join("roots/1.root.json")).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains(
            "NOT CHECKED: completeness (withheld records) not checked: no verified leaf set downloaded"
        ),
        "{out}"
    );
    assert!(!out.contains("completeness after epoch"), "{out}");
    assert!(
        !out.contains("NOT CHECKED: completeness: epoch(s)"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_10_epoch_up_to_the_newest_root_without_a_leaf_set_is_a_plain_gap() {
    // The security reviewer's input (F3): records 1-5 in epoch 1; roots 1 and 2 downloaded and
    // verifying (chained); only epoch 1's leaf set. Records withheld in epoch 2 are not detected
    // and epoch 2 is known offline (its root is here), so this is NOT a chain-only gap.
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let d = tmp("f3-epoch2");
    let mut events = vec![tag_key_ev()];
    events.extend((2..=5).map(|n| ev("rulebook.version", json!({ "n": n }))));
    write_download_of(&d, &key, &events);
    let k = pad_key(b"epoch 2 padding", 2);
    let epoch2 = || (0..256).map(|i| pad_pair(&P, &k, i)).collect::<Vec<_>>();
    write_epoch(&d, &key, 2, epoch2(), &a1_of(&d));
    std::fs::remove_file(d.join("leafsets/2.lset")).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    // 3 (a plain gap), never 4: the pin-file gap is also plain here, so the discriminating
    // assertion is that the epoch-2 completeness gap is itself one of the plain gaps.
    assert_eq!(code, 3, "{out}");
    assert!(out.contains(&summary(5, 5, 1)), "{out}");
    let want =
        "NOT CHECKED: completeness: epoch(s) [2] have no verified root with its leaf set, so \
                records withheld there are not detected";
    assert!(plain_gaps(&out).contains(&want), "{out}");
    // Both roots verified and chained: the chain check ran, so no "anchor-hash chain" gap.
    assert!(!out.contains("anchor-hash chain not checked"), "{out}");
    assert!(
        out.contains(
            "NOT CHECKED (needs the chain): completeness after epoch 2 (the latest epoch comes from the chain)"
        ),
        "{out}"
    );
    assert!(!out.contains("completeness after epoch 1"), "{out}");
    // With epoch 2's leaf set downloaded too, the plain completeness gap is gone.
    let d2 = tmp("f3-epoch2-full");
    write_download_of(&d2, &key, &events);
    write_epoch(&d2, &key, 2, epoch2(), &a1_of(&d2));
    let (code, out) = run(&d2, &d2.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(!out.contains("NOT CHECKED: completeness"), "{out}");
    assert!(out.contains("completeness after epoch 2"), "{out}");
    for x in [d, d2] {
        std::fs::remove_dir_all(x).unwrap();
    }
}

/// Epoch 1's anchor hash from `d/roots/1.root.json`.
fn a1_of(d: &Path) -> H {
    let r1: EpochRoot =
        serde_json::from_slice(&std::fs::read(d.join("roots/1.root.json")).unwrap()).unwrap();
    hex::decode(&r1.statement.anchor_hash.0)
        .unwrap()
        .try_into()
        .unwrap()
}

/// Writes epoch `n`'s leaf set from `pairs` (sorted here) and its signed root chained to
/// `prev_anchor`; returns (anchor hash, sorted pairs).
fn write_epoch(
    d: &Path,
    key: &PqdsaKeyPair,
    n: u64,
    mut pairs: Vec<(H, H)>,
    prev_anchor: &H,
) -> (H, Vec<(H, H)>) {
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut file = b"LSET".to_vec();
    file.push(1);
    file.extend(n.to_be_bytes());
    file.extend((pairs.len() as u32).to_be_bytes());
    file.extend(300u32.to_be_bytes());
    file.push(1);
    file.extend((pairs.len() as u32).to_be_bytes());
    for (t, l) in &pairs {
        file.extend(t);
        file.extend(l);
    }
    std::fs::write(d.join(format!("leafsets/{n}.lset")), &file).unwrap();
    let root = merkle_root(&pairs.iter().map(|p| p.1).collect::<Vec<_>>()).unwrap();
    let a = anchor_hash(prev_anchor, &root, n, pairs.len() as u32);
    resign(d, key, &format!("{n}.root.json"), |s| {
        s.epoch = n;
        s.epoch_root = Hash32(hex::encode(root));
        s.anchor_hash = Hash32(hex::encode(a));
        s.leaf_count = pairs.len() as u32;
        s.leaf_set_hash = Hash32(hex::encode(sha2::Sha256::digest(&file)));
    });
    (a, pairs)
}

#[test]
fn spec_formats_49_older_page_path_still_checks_epoch_order() {
    // Seq 2 served (and verified) in epoch 2, seq 3 served as pending while epoch 1, which is
    // before epoch 2, holds seq 3's exact leaf: epochs go backwards along the stream (pb-ledger
    // verify: "epoch is before"), refused even though the pending page alone looks merely stale.
    let d = tmp("order-older-page");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    let f = std::fs::read(d.join("leafsets/1.lset")).unwrap();
    let all: Vec<(H, H)> = f[26..]
        .chunks(64)
        .map(|c| (c[..32].try_into().unwrap(), c[32..].try_into().unwrap()))
        .collect();
    let (t1, t2, t3) = (tag(&TAG_KEY, 1), tag(&TAG_KEY, 2), tag(&TAG_KEY, 3));
    let k = pad_key(b"other padding", 9);
    let mut e1: Vec<_> = all.iter().copied().filter(|p| p.0 != t2).collect();
    e1.push(pad_pair(&P, &k, 0));
    let mut e2: Vec<_> = all
        .iter()
        .copied()
        .filter(|p| p.0 != t1 && p.0 != t3)
        .collect();
    e2.push(pad_pair(&P, &k, 1));
    e2.push(pad_pair(&P, &k, 2));
    let (a1, e1) = write_epoch(&d, &key, 1, e1, &[0; 32]);
    let (_, e2) = write_epoch(&d, &key, 2, e2, &a1);
    let idx = |ps: &[(H, H)], t: &H| ps.iter().position(|p| p.0 == *t).unwrap();
    let (i1, i2) = (idx(&e1, &t1), idx(&e2, &t2));
    for f in ["a.json", "b.json"] {
        edit_page(&d, f, |v| {
            for r in v["records"].as_array_mut().unwrap() {
                match r["seq"].as_u64().unwrap() {
                    1 => r["index"] = json!(i1),
                    2 => {
                        r["epoch"] = json!(2);
                        r["index"] = json!(i2);
                    }
                    _ => {
                        r.as_object_mut().unwrap().remove("epoch");
                    }
                }
            }
        });
    }
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("seq 3: epoch 1 is before the previous record's epoch 2"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_1_out_of_range_integers_in_a_download_are_refused_at_parse() {
    // contracts-v0.27: contract JSON from outside is parsed with from_slice_checked, so an integer
    // beyond ±(2^53−1) (or a float) anywhere in a page is refused at parse time: malformed data the
    // ledger served is a refusal (1), never verified.
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    for (name, edit) in [
        ("seq", json!(9_007_199_254_740_992u64)),
        ("index", json!(9_007_199_254_740_992u64)),
        ("epoch", json!(1.0)),
    ] {
        let d = tmp(&format!("range-{name}"));
        write_download(&d, &key);
        edit_page(&d, "b.json", |v| v["records"][0][name] = edit.clone());
        let (code, out) = run(&d, &d.join("pin.json"));
        assert_eq!(code, 1, "{name}: {out}");
        assert!(
            out.contains("REFUSED: the ledger served malformed data"),
            "{out}"
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}

#[test]
fn spec_formats_49_6_malformed_served_root_or_tag_key_is_refused_exit_1() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    type Edit = (&'static str, &'static str, fn(&mut Value));
    let edits: [Edit; 3] = [
        ("root leaf_count 3", "roots/1.root.json", |v| {
            v["statement"]["leaf_count"] = json!(3)
        }),
        ("root epoch 2^53", "roots/1.root.json", |v| {
            v["statement"]["epoch"] = json!(9_007_199_254_740_992u64)
        }),
        ("tag key not hex", "tag-key.json", |v| {
            v["tag_key"] = json!("0xzz")
        }),
    ];
    for (name, file, edit) in edits {
        let d = tmp("malformed-served");
        write_download(&d, &key);
        let p = d.join(file);
        let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        edit(&mut v);
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        let (code, out) = run(&d, &d.join("pin.json"));
        assert_eq!(code, 1, "{name}: {out}");
        assert!(
            out.contains("REFUSED: the ledger served malformed data"),
            "{name}: {out}"
        );
        std::fs::remove_dir_all(d).unwrap();
    }
    // A served root padded past the 1 MiB maximum is malformed too, not "could not run".
    let d = tmp("root-over-cap");
    write_download(&d, &key);
    let p = d.join("roots/1.root.json");
    let mut b = std::fs::read(&p).unwrap();
    b.resize((1 << 20) + 1, b' ');
    std::fs::write(&p, b).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- R1/R2: where the ledger root key comes from ----------

#[test]
fn spec_formats_49_6_env_without_a_built_in_root_key_exits_2_nothing_verified() {
    let d = tmp("env");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    for env in ["prod", "dev"] {
        let (code, out) = run_args(&d, &["--stream", STREAM, "--env", env], None);
        assert_eq!(code, 2, "{env}: {out}");
        assert!(
            out.contains(&format!(
                "this caphub was built without a ledger root key for {env}"
            )),
            "{env}: {out}"
        );
        // Refused before anything was read: no summary, no gaps.
        assert!(!out.contains("chain-consistent"), "{env}: {out}");
        assert!(!out.contains("NOT CHECKED"), "{env}: {out}");
    }
    let pin = d.join("pin.json");
    let pin = pin.to_str().unwrap();
    for args in [
        // Exactly one root-key source (clap group): neither, or both.
        vec!["--stream", STREAM],
        vec![
            "--stream",
            STREAM,
            "--env",
            "prod",
            "--root-key-pin-file",
            pin,
        ],
        // --stream is required.
        vec!["--root-key-pin-file", pin],
        // Unknown environment, and the removed flag.
        vec!["--stream", STREAM, "--env", "staging"],
        vec!["--stream", STREAM, "--root-key-pin", pin],
    ] {
        let (code, out) = run_args(&d, &args, None);
        assert_eq!(code, 2, "{args:?}: {out}");
        assert!(!out.contains("chain-consistent"), "{args:?}: {out}");
    }
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_10_every_gap_is_named_in_one_of_two_forms_and_nothing_exits_0() {
    // Every scenario that gets as far as the summary exits 3 here (the pin-file gap is always
    // present) and prints each gap as either "NOT CHECKED:" or "NOT CHECKED (needs the chain):".
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let d = tmp("gap-forms");
    write_download(&d, &key);
    std::fs::remove_file(d.join("leafsets/1.lset")).unwrap();
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    // Without epoch 1's leaf set, completeness up to its root is a plain gap; only what comes
    // after the newest root is the chain's.
    assert!(
        out.contains(
            "NOT CHECKED: completeness: epoch(s) [1] have no verified root with its leaf set"
        ),
        "{out}"
    );
    assert!(
        out.contains("NOT CHECKED (needs the chain): completeness after epoch 1"),
        "{out}"
    );
    assert!(
        out.contains("NOT CHECKED (needs the chain): on-chain anchor"),
        "{out}"
    );
    for l in out.lines().filter(|l| l.contains("NOT CHECKED")) {
        assert!(
            l.starts_with("NOT CHECKED: ") || l.starts_with("NOT CHECKED (needs the chain): "),
            "{l}"
        );
    }
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- R5: the expected stream ----------

#[test]
fn spec_formats_49_cli_download_of_another_stream_is_refused() {
    let d = tmp("other-stream");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    let pin = d.join("pin.json");
    let other = format!("tenant:{}", "b".repeat(64));
    for expected in [other.as_str(), "box", &STREAM.to_uppercase(), "tenant:aaaa"] {
        let (code, out) = run_args(
            &d,
            &[
                "--stream",
                expected,
                "--root-key-pin-file",
                pin.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(code, 1, "{expected}: {out}");
        assert!(
            out.contains(&format!(
                "REFUSED: the download is for stream {STREAM}, not the expected {expected}"
            )),
            "{out}"
        );
        assert!(!out.contains("chain-consistent"), "{out}");
    }
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- R7: served shape ----------

#[test]
fn spec_formats_49_cli_unknown_served_fields_are_refused_anchor_block_is_not_trusted() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    type Edit = (&'static str, fn(&mut Value));
    let refused: [Edit; 2] = [
        ("unknown record field", |v| {
            v["records"][0]["anchored"] = json!(true)
        }),
        ("unknown page field", |v| v["next_cursor"] = json!("x")),
    ];
    for (name, edit) in refused {
        let d = tmp("unknown-field");
        write_download(&d, &key);
        edit_page(&d, "b.json", edit);
        let (code, out) = run(&d, &d.join("pin.json"));
        assert_eq!(code, 1, "{name}: {out}");
        assert!(
            out.contains("REFUSED: the ledger served malformed data"),
            "{name}: {out}"
        );
        std::fs::remove_dir_all(d).unwrap();
    }
    // The same anchor block on every copy: accepted, and the result is unchanged (it claims the
    // record is anchored on chain; that is never believed).
    let d = tmp("anchor-block");
    write_download(&d, &key);
    for f in ["a.json", "b.json"] {
        edit_page(&d, f, |v| {
            for r in v["records"].as_array_mut().unwrap() {
                r["anchor"] = json!({"chain_id": 8453, "tx_hash": format!("0x{}", "ab".repeat(32)), "confirmed": true});
            }
        });
    }
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(out.contains(&summary(3, 3, 1)), "{out}");
    assert!(
        out.contains("NOT CHECKED (needs the chain): on-chain anchor"),
        "{out}"
    );
    // Two copies of seq 2 that differ only in their anchor block: conflicting answers.
    edit_page(&d, "b.json", |v| {
        v["records"][0]["anchor"]["tx_hash"] = json!(format!("0x{}", "cd".repeat(32)))
    });
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("two different records served for seq 2"),
        "{out}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

// ---------- R3 (d): box records signed by an attested, activated box version (root) ----------

use common::devroot::{dev_box_config, mirror_cfg, nsm, PCR, T_ACTIVATED};
use pb_formats::record::BoxRecord;

/// A box record (a Startup) for TENANT at `box_pcr0`, naming `key_id` as its record key and signed
/// by `signer` over `BoxRecord::signing_bytes`.
fn signed_box_record(signer: &PqdsaKeyPair, key_id: &Hash32, box_pcr0: &str) -> Value {
    let unsigned = json!({
        "v": 1, "at": T_ACTIVATED + 3_600_123, "box_pcr0": box_pcr0,
        "boot_id": B64u::encode(&[3u8; 16]), "seq": 1, "record_key_id": key_id,
        "tenant": TENANT, "identity": null,
        "body": {"kind": "startup", "pcr0": box_pcr0, "activation_seq": 4,
                 "prev_boot_id": null, "prev_last_seq": null, "prev_verified": true},
        "sig": ""
    });
    let mut r: BoxRecord = serde_json::from_value(unsigned).unwrap();
    let mut sig = vec![0u8; 3309];
    let n = signer.sign(&r.signing_bytes().unwrap(), &mut sig).unwrap();
    sig.truncate(n);
    r.sig = B64u::encode(&sig);
    serde_json::to_value(&r).unwrap()
}

/// A download holding `record` as seq 2; a THROWAWAY root at `d/root.pem` and its box config at
/// `d/box-config.json`; a release-log mirror at `d/log` activating `log_pcr` in a release
/// naming that config; a stored attestation (PCR0 = PCR) under the throwaway root pinning
/// `record_key` at `d/att.json`. Returns the trust root. A test log is never the dev-only log, so
/// the CLI never pins under that root: the pin-dependent checks (signature, PCR0,
/// switched-off gap) are covered in caphub-verify, not here.
fn box_setup(d: &Path, record_key: &PqdsaKeyPair, record: &Value, log_pcr: &str) -> String {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download_of(
        d,
        &key,
        &[
            tag_key_ev(),
            box_ev(record),
            ev("rulebook.version", json!({"n": 3})),
        ],
    );
    let n = nsm(d);
    let (root, bc) = mirror_cfg(&d.join("log"), log_pcr, true, None, None, |r| {
        dev_box_config(d, r)
    });
    std::fs::write(d.join("box-config.json"), &bc).unwrap();
    let resp = n.response_with(
        &[1u8; 32],
        &Hash32::of(b"tls"),
        T_ACTIVATED as u64,
        record_key.public_key().as_ref(),
    );
    std::fs::write(d.join("att.json"), serde_json::to_vec(&resp).unwrap()).unwrap();
    root
}

fn run_box_with(d: &Path, root: &str, box_config: Option<&Path>) -> (i32, String) {
    let (pin, att, log) = (d.join("pin.json"), d.join("att.json"), d.join("log"));
    run_args(
        d,
        &[
            "--stream",
            STREAM,
            "--root-key-pin-file",
            pin.to_str().unwrap(),
            "--attestation",
            att.to_str().unwrap(),
            "--mirror",
            log.to_str().unwrap(),
            "--trust-root",
            root,
        ],
        box_config,
    )
}

/// `--attestation` without `--box-config`: the AWS root.
fn run_box(d: &Path, root: &str) -> (i32, String) {
    run_box_with(d, root, None)
}

#[test]
fn spec_formats_71_193_d_cli_dev_root_box_config_off_the_devonly_log_exits_1() {
    let d = tmp("box-signed");
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let pcr = hex::encode(PCR);
    let rec = signed_box_record(&k, &Hash32::of(k.public_key().as_ref()), &pcr);
    let root = box_setup(&d, &k, &rec, &pcr);
    // The activated release names this config, but its non-AWS root is refused on a test log.
    let (code, out) = run_box_with(&d, &root, Some(&d.join("box-config.json")));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("REFUSED: attestation root") && out.contains("box config refused"),
        "{out}"
    );
    assert!(!out.contains("signature and PCR0 verified"), "{out}");
    assert!(!out.contains("NOT AWS"), "{out}");
    // Without --box-config: the AWS root pins nothing, so the signed record is not pinned.
    let (code, out) = run_box(&d, &root);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("REFUSED: seq 2:")
            && out.contains("is not pinned from a verified attestation"),
        "{out}"
    );
    assert!(!out.contains("signature and PCR0 verified"), "{out}");
    // Without --attestation the same download names the box check as not done.
    let (code, out) = run(&d, &d.join("pin.json"));
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("NOT CHECKED: 1 box record(s): box signature and PCR0 pin (d)"),
        "{out}"
    );
    assert!(!out.contains("signature and PCR0 verified"), "{out}");
    // --attestation needs --mirror and --trust-root (clap).
    let (pin, att) = (d.join("pin.json"), d.join("att.json"));
    let (code, out) = run_args(
        &d,
        &[
            "--stream",
            STREAM,
            "--root-key-pin-file",
            pin.to_str().unwrap(),
            "--attestation",
            att.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code, 2, "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_5_d_cli_box_record_refusals_exit_1() {
    let pcr = hex::encode(PCR);
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let kid = Hash32::of(k.public_key().as_ref());
    let other = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let other_id = Hash32::of(other.public_key().as_ref());
    let mut not_a_box_record = signed_box_record(&k, &kid, &pcr);
    not_a_box_record.as_object_mut().unwrap().remove("body");
    // Only the cases that need no pin: the CLI never pins under a throwaway root. The
    // wrong-signature, changed-record and PCR0-mismatch refusals need a pin; caphub-verify owns them.
    let cases: [(&str, Value, &str, &str); 2] = [
        // Validly signed by a key no attestation pinned.
        (
            "unpinned record key",
            signed_box_record(&other, &other_id, &pcr),
            &pcr,
            "is not pinned from a verified attestation",
        ),
        // The attested PCR0 was never activated: the attestation pins nothing.
        (
            "attested version not activated",
            signed_box_record(&k, &kid, &pcr),
            &"6c".repeat(48),
            "is not pinned from a verified attestation",
        ),
    ];
    for (name, rec, log_pcr, want) in cases {
        let d = tmp("box-refused");
        let root = box_setup(&d, &k, &rec, log_pcr);
        let (code, out) = run_box(&d, &root);
        assert_eq!(code, 1, "{name}: {out}");
        assert!(
            out.contains("REFUSED: seq 2:") && out.contains(want),
            "{name}: {out}"
        );
        assert!(!out.contains("chain-consistent"), "{name}: {out}");
        std::fs::remove_dir_all(d).unwrap();
    }
    // Not a BoxRecord at all: refused by the stream check (F1) before any pin is looked at.
    let d = tmp("box-refused-shape");
    let root = box_setup(&d, &k, &not_a_box_record, &pcr);
    let (code, out) = run_box(&d, &root);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(&format!(
            "REFUSED: stream {STREAM}: seq 2: box record envelope: record is not a valid BoxRecord"
        )),
        "{out}"
    );
    assert!(!out.contains("chain-consistent"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

/// Runs `box_setup` + `run_box` for `rec` (pinned key `k`, log PCR0 = PCR) and expects a stream
/// refusal of seq 2's envelope naming `want`.
fn assert_box_envelope_refused(name: &str, k: &PqdsaKeyPair, rec: &Value, want: &str) {
    let d = tmp("box-envelope-refused");
    let root = box_setup(&d, k, rec, &hex::encode(PCR));
    let (code, out) = run_box(&d, &root);
    assert_eq!(code, 1, "{name}: {out}");
    assert!(
        out.contains(&format!(
            "REFUSED: stream {STREAM}: seq 2: box record envelope: {want}"
        )),
        "{name}: {out}"
    );
    assert!(!out.contains("chain-consistent"), "{name}: {out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_5_cli_signed_box_record_with_a_dropped_null_is_refused() {
    // F1: the same signed record with `"identity": null` dropped, under a recomputed record_hash
    // and event_id. It parses to the same BoxRecord (so the same signing bytes, and the box
    // signature verifies for it); with --attestation it must still be refused, by its encoding.
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let rec = signed_box_record(&k, &Hash32::of(k.public_key().as_ref()), &hex::encode(PCR));
    let mut stripped = rec.clone();
    stripped.as_object_mut().unwrap().remove("identity");
    let (a, b): (BoxRecord, BoxRecord) = (
        serde_json::from_value(rec.clone()).unwrap(),
        serde_json::from_value(stripped.clone()).unwrap(),
    );
    assert_eq!(a, b);
    assert_eq!(a.signing_bytes().unwrap(), b.signing_bytes().unwrap());
    assert_ne!(
        box_ev(&rec)["payload"]["record_hash"],
        box_ev(&stripped)["payload"]["record_hash"]
    );
    assert_box_envelope_refused(
        "identity null dropped",
        &k,
        &stripped,
        "record is not the canonical encoding of its BoxRecord",
    );
    // The tenant stream needs record.tenant, so a dropped tenant is a placement fault instead.
    let mut no_tenant = rec.clone();
    no_tenant.as_object_mut().unwrap().remove("tenant");
    let d = tmp("box-no-tenant");
    let root = box_setup(&d, &k, &no_tenant, &hex::encode(PCR));
    let (code, out) = run_box(&d, &root);
    assert_eq!(code, 1, "{out}");
    assert!(!out.contains("chain-consistent"), "{out}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_5_cli_box_record_actor_must_be_the_record_key() {
    // F6: pb-ledger's actor for a box record is {kind: service, key_id: record.record_key_id}.
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let rec = signed_box_record(&k, &Hash32::of(k.public_key().as_ref()), &hex::encode(PCR));
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    for (name, actor) in [
        (
            "generic ledger actor",
            json!({"kind": "service", "key_id": "ledger"}),
        ),
        (
            "another record key",
            json!({"kind": "service", "key_id": "5c".repeat(32)}),
        ),
        (
            "another kind",
            json!({"kind": "box", "key_id": rec["record_key_id"]}),
        ),
    ] {
        let mut e = box_ev(&rec);
        e["actor"] = actor;
        let d = tmp("box-actor");
        write_download_of(
            &d,
            &key,
            &[tag_key_ev(), e, ev("rulebook.version", json!({"n": 3}))],
        );
        let (code, out) = run(&d, &d.join("pin.json"));
        assert_eq!(code, 1, "{name}: {out}");
        assert!(
            out.contains("seq 2: box record envelope: actor is not the record's key"),
            "{name}: {out}"
        );
        assert!(!out.contains("chain-consistent"), "{name}: {out}");
        std::fs::remove_dir_all(d).unwrap();
    }
}

// ---------- R3 (b, c): the envelope end to end ----------

#[test]
fn spec_formats_49_5_cli_box_envelope_not_derived_from_the_record_exits_1() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let rec = signed_box_record(&k, &Hash32::of(k.public_key().as_ref()), &hex::encode(PCR));
    let at = rec["at"].as_i64().unwrap();
    let good = box_ev(&rec);
    let mut late = good.clone();
    late["occurred_at"] = json!(format_time_ms(at + 1).unwrap());
    let mut relabeled = good.clone();
    relabeled["event_id"] = json!(box_event_id(
        at as u64,
        "box",
        good["payload"]["record_hash"].as_str().unwrap()
    ));
    for (name, e, want) in [
        ("occurred_at", late, "occurred_at is not the record's at"),
        ("event_id", relabeled, "event_id is not derived"),
    ] {
        let d = tmp("box-envelope");
        write_download_of(
            &d,
            &key,
            &[tag_key_ev(), e, ev("rulebook.version", json!({"n": 3}))],
        );
        let (code, out) = run(&d, &d.join("pin.json"));
        assert_eq!(code, 1, "{name}: {out}");
        assert!(
            out.contains("seq 2: box record envelope") && out.contains(want),
            "{name}: {out}"
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}

/// A run with `--root-key-pin-file` names the file's exact
/// bytes first and last, on stdout and stderr, whether it passes or is refused; a run with a
/// built-in pin (`--env`) never prints it.
#[test]
fn formats_71_185_pin_file_is_named_first_and_last() {
    use sha2::{Digest, Sha256};
    let d = tmp("pin-line");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    write_download(&d, &key);
    let pin = d.join("pin.json");
    let want = format!(
        "pin: FILE {}, not the built-in pin",
        hex::encode(Sha256::digest(std::fs::read(&pin).unwrap()))
    );
    let streams = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
            .args(["verify", "stream", "--dir"])
            .arg(&d)
            .args(args)
            .output()
            .unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let p = pin.to_str().unwrap();
    // A passing run (3: the pin file is a gap) and a refused one (another stream: 1).
    for (stream, want_code) in [(STREAM, 3), ("tenant:other", 1)] {
        let (code, out, err) = streams(&["--stream", stream, "--root-key-pin-file", p]);
        assert_eq!(code, want_code, "{stream}: {out}{err}");
        for s in [&out, &err] {
            assert_eq!(s.lines().next(), Some(want.as_str()), "{stream} first: {s}");
            assert_eq!(s.lines().last(), Some(want.as_str()), "{stream} last: {s}");
        }
    }
    // A built-in pin: no FILE line (this build has none, so it stops before verifying).
    let (code, out, err) = streams(&["--stream", STREAM, "--env", "dev"]);
    assert_eq!(code, 2, "{out}{err}");
    assert!(
        !out.contains("pin: FILE") && !err.contains("pin: FILE"),
        "{out}{err}"
    );
    std::fs::remove_dir_all(d).unwrap();
}
